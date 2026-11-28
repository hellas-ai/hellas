//! Concrete edge terms and their deterministic commitment.
//!
//! No direct abstract counterpart — the L1 model treats terms as opaque
//! constants (`TimeoutHeight`, `MakerPayout`, `TakerPayout` in
//! `models/types.qnt`). The Rust kernel commits to a structured [`Terms`]
//! body and binds it via [`TermsHash`] so closes can carry only the
//! commitment, not the full payload.
//!
//! [`Terms`] computes its [`TermsHash`] at construction and stores it
//! alongside the body. Callers that need the hash get a field load; no
//! type that contains a `Terms` ever needs to cache `terms_hash`
//! separately.
//!
//! # Shapes
//!
//! Three shapes: `Basic` (tag 0), [`WorkPaymentTerms`] (tag 2), and
//! [`WorkStakeBondTerms`] (tag 4). Tags 1 and 3 decode to a rejection
//! and carry no promise. [`Terms::profile`] is the one classification,
//! and it is exhaustive, so a shape added later is a compile error at
//! every site that decides policy from the shape.

use crate::{
    canonical::{
        Decode, DecodeError, ENVELOPE_SIZE, Encode, Writer, decode_envelope, decode_field,
        encode_envelope, tag,
    },
    consts::{HASH_LENGTH, MAX_EDGE_OUTPUTS},
    context::BlockHeight,
    list::List,
    object::Parties,
    primitive::{EdgeId, ProtocolCode, TermsHash},
    tx::{CloseKindSet, Payout},
};

/// Concrete open terms committed by an edge.
///
/// `Terms` is the *body* + a precomputed [`TermsHash`] that binds it.
/// The two cannot drift because the only constructor computes the hash
/// once and stores it, and the body is immutable thereafter.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub struct Terms {
    body: TermsBody,
    hash: TermsHash,
}

/// Body of a [`Terms`] commitment. Variants enumerate the supported
/// protocol-mode shapes; the wrapping [`Terms`] adds the canonical
/// commitment over the body.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
enum TermsBody {
    /// Degenerate bilateral terms used until protocol-specific terms land.
    Basic {
        protocol: ProtocolCode,
        parties: Parties,
        timeout: BlockHeight,
        timeout_outputs: List<Payout, MAX_EDGE_OUTPUTS>,
    },

    /// Work-payment channel: the client (maker) funds capacity the
    /// provider (taker) earns against off-chain.
    WorkPayment(WorkPaymentTerms),

    /// Work-stake bond: the provider-funded stake a work channel leases.
    WorkStakeBond(WorkStakeBondTerms),
}

// Variant numbers are consensus assignments, not positions in this
// enum. 1 was the deleted legacy stake bond and 3 was never assigned;
// both decode to a rejection, and neither is reserved for anything.
const BASIC_TAG: u8 = 0;
const WORK_PAYMENT_TAG: u8 = 2;
const WORK_STAKE_BOND_TAG: u8 = 4;

/// Stake a work channel leases.
///
/// The provider funds the bond. Timeout recovers its committed payout
/// immediately when unleased, or at the lease's filing cutoff. A Violation
/// consumes the leased bond under its committed slash route.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub struct WorkStakeBondTerms {
    /// Maker = provider (stake funder), taker = client.
    pub parties: Parties,
    /// Bond expiry, and the admission horizon of the channel it
    /// insures.
    pub timeout: BlockHeight,
    /// Committed timeout payout shape. Checked at open to pay the
    /// provider and nobody else.
    pub timeout_outputs: List<Payout, MAX_EDGE_OUTPUTS>,
    /// Largest job price this bond may cover. At least 1 — a bond that
    /// can cover no job is not a bond.
    pub max_job_price: u64,
    /// Award and remainder payable for a proven violation.
    pub slash_route: WorkSlashRoute,
}

/// Ordered destinations and amounts distributed by a Violation close.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub struct WorkSlashRoute {
    /// Negotiated client award, including the payout destination.
    pub client_award: Option<Payout>,
    /// Destination of the remaining distributable stake.
    pub remainder: Payout,
}

impl WorkSlashRoute {
    /// Stake plus unused reserve after paying for a Violation close.
    #[must_use]
    pub fn distributable(values: crate::EdgeValues, output_count: usize) -> Option<u64> {
        values.close_value(crate::CloseKind::Violation.close_cost(output_count))
    }

    /// The client award, when present, precedes the remainder.
    #[must_use]
    pub fn outputs(&self) -> List<Payout, MAX_EDGE_OUTPUTS> {
        let mut outputs = [Payout::default(); MAX_EDGE_OUTPUTS];
        let mut count = 0;
        for (slot, payout) in outputs.iter_mut().zip(
            self.client_award
                .into_iter()
                .chain(core::iter::once(self.remainder)),
        ) {
            *slot = payout;
            count += 1;
        }
        List::take(outputs, count)
    }
}

/// Stake backing a work payment. Bonded parties and horizon come from the
/// committed bond. Unbonded channels commit those values directly.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
#[allow(
    clippy::large_enum_variant,
    reason = "bond terms are stored inline in the allocation-free kernel"
)]
pub enum WorkPaymentStake {
    /// The referenced provider bond must be live and available at open.
    Bonded {
        /// Edge funded by the provider.
        bond_edge: EdgeId,
        /// Canonical terms of that edge.
        bond_terms: WorkStakeBondTerms,
        /// Blocks after the horizon during which evidence may be filed.
        evidence_blocks: u64,
    },
    /// The parties accept work without provider stake.
    Unbonded {
        /// Client (maker) and provider (taker).
        parties: Parties,
        /// Exclusive upper bound for job payment deadlines.
        horizon: BlockHeight,
    },
}

/// Terms of the payment edge of a work channel.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub struct WorkPaymentTerms {
    /// Job margins and response window committed at open.
    pub timing: crate::WorkPaymentTiming,
    /// Stake and admission commitment.
    pub stake: WorkPaymentStake,
    /// Salted commitment to the bilateral risk and credit policy. The
    /// body stays private until a game reveals it.
    pub private_policy_commitment: [u8; HASH_LENGTH],
    /// Blocks a signed close start stays valid for inclusion.
    pub start_validity_blocks: u64,
    /// Amount the client forfeits to the provider when a close reveals
    /// the client understated the earned scalar.
    pub omission_bond: u64,
}

impl WorkPaymentTerms {
    /// First height at which a leased stake can be recovered.
    #[must_use]
    pub fn filing_cutoff(&self) -> Option<BlockHeight> {
        match &self.stake {
            WorkPaymentStake::Bonded {
                bond_terms,
                evidence_blocks,
                ..
            } if *evidence_blocks > 0 => bond_terms
                .timeout
                .get()
                .checked_add(*evidence_blocks)
                .map(BlockHeight::new),
            _ => None,
        }
    }

    /// Returns the bond backing this payment, when the channel is staked.
    #[must_use]
    pub const fn bond(&self) -> Option<(EdgeId, &WorkStakeBondTerms)> {
        match &self.stake {
            WorkPaymentStake::Bonded {
                bond_edge,
                bond_terms,
                ..
            } => Some((*bond_edge, bond_terms)),
            WorkPaymentStake::Unbonded { .. } => None,
        }
    }

    /// Client and provider keys in payment order.
    #[must_use]
    pub const fn parties(&self) -> Parties {
        match &self.stake {
            WorkPaymentStake::Bonded { bond_terms, .. } => {
                Parties::new(bond_terms.parties.taker(), bond_terms.parties.maker())
            }
            WorkPaymentStake::Unbonded { parties, .. } => *parties,
        }
    }

    /// Exclusive upper bound for the payment deadline of any admitted job.
    #[must_use]
    pub const fn admission_horizon(&self) -> BlockHeight {
        match &self.stake {
            WorkPaymentStake::Bonded { bond_terms, .. } => bond_terms.timeout,
            WorkPaymentStake::Unbonded { horizon, .. } => *horizon,
        }
    }

    /// Signing domain shared by a channel's job authorizations and results.
    #[must_use]
    pub fn channel_id(&self, network: crate::NetworkId, edge: EdgeId) -> hellas_xet::XetHash {
        self.channel_id_with_hash(network, edge, Terms::work_payment(self.clone()).hash())
    }

    pub(crate) fn channel_id_with_hash(
        &self,
        network: crate::NetworkId,
        edge: EdgeId,
        terms: TermsHash,
    ) -> hellas_xet::XetHash {
        const DOMAIN: &[u8] = b"hellas.work.channel.v3";
        const {
            assert!(
                DOMAIN.len()
                    + crate::NetworkId::MAX_ENCODED_SIZE
                    + 4 * HASH_LENGTH
                    + u8::MAX_ENCODED_SIZE
                    <= hellas_xet::MIN_CHUNK_SIZE
            );
        }
        let mut hash = hellas_xet::SingleChunkHasher::new();
        hash.update(DOMAIN);
        network.encode_to(&mut hash);
        hash.update(edge.as_bytes());
        hash.update(terms.as_bytes());
        if let Some((bond_edge, terms)) = self.bond() {
            hash.update(&[1]);
            hash.update(bond_edge.as_bytes());
            hash.update(terms.hash().as_bytes());
        } else {
            hash.update(&[0]);
        }
        hash.finalize()
    }
}

/// Borrowed profile-specific body of a [`Terms`] value.
///
/// This is the only classification of a terms shape the kernel has.
/// Guards match on it exhaustively, so adding a shape is a compile
/// error at every site that decides policy from the shape, instead of a
/// silently skipped check.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum TermsProfile<'a> {
    /// Basic bilateral terms. Every field is reachable through the
    /// shape-independent accessors, so this arm carries no body.
    Basic,
    /// Work-channel payment edge.
    WorkPayment(&'a WorkPaymentTerms),
    /// Work-channel stake bond.
    WorkStakeBond(&'a WorkStakeBondTerms),
}

impl Terms {
    /// Creates basic terms.
    #[must_use]
    pub fn basic(
        protocol: ProtocolCode,
        parties: Parties,
        timeout: BlockHeight,
        timeout_outputs: List<Payout, MAX_EDGE_OUTPUTS>,
    ) -> Self {
        Self::commit(TermsBody::Basic {
            protocol,
            parties,
            timeout,
            timeout_outputs,
        })
    }

    /// Creates work-payment terms.
    #[must_use]
    pub fn work_payment(payment: WorkPaymentTerms) -> Self {
        Self::commit(TermsBody::WorkPayment(payment))
    }

    /// Creates work-stake-bond terms.
    #[must_use]
    pub fn work_stake_bond(bond: WorkStakeBondTerms) -> Self {
        Self::commit(TermsBody::WorkStakeBond(bond))
    }

    fn commit(body: TermsBody) -> Self {
        let hash = body.compute_hash();
        Self { body, hash }
    }

    /// Returns the canonical Xet commitment for these terms.
    ///
    /// Computed once at construction; this is a field load.
    #[must_use]
    pub const fn hash(&self) -> TermsHash {
        self.hash
    }

    /// Returns the borrowed profile-specific body.
    #[must_use]
    pub const fn profile(&self) -> TermsProfile<'_> {
        match &self.body {
            TermsBody::Basic { .. } => TermsProfile::Basic,
            TermsBody::WorkPayment(payment) => TermsProfile::WorkPayment(payment),
            TermsBody::WorkStakeBond(bond) => TermsProfile::WorkStakeBond(bond),
        }
    }

    /// Returns the protocol code committed by basic bilateral terms.
    #[must_use]
    pub const fn basic_protocol(&self) -> Option<ProtocolCode> {
        match &self.body {
            TermsBody::Basic { protocol, .. } => Some(*protocol),
            TermsBody::WorkPayment(_) | TermsBody::WorkStakeBond(_) => None,
        }
    }

    /// Returns the committed parties.
    #[must_use]
    pub const fn parties(&self) -> Parties {
        match &self.body {
            TermsBody::Basic { parties, .. } => *parties,
            TermsBody::WorkPayment(payment) => payment.parties(),
            TermsBody::WorkStakeBond(bond) => bond.parties,
        }
    }

    /// Returns the committed lifetime horizon.
    ///
    /// For every shape but work payment this is the height a `Timeout`
    /// close becomes available. Work payment commits the same field as
    /// an admission and rent horizon with no refund attached.
    #[must_use]
    pub const fn timeout(&self) -> BlockHeight {
        match &self.body {
            TermsBody::Basic { timeout, .. } => *timeout,
            TermsBody::WorkPayment(payment) => payment.admission_horizon(),
            TermsBody::WorkStakeBond(bond) => bond.timeout,
        }
    }

    /// Returns the deterministic timeout payout shape, including any reserve
    /// surplus left after the open-time committed timeout close fee.
    ///
    /// `None` for work payment, the one shape with no timeout close: a
    /// fixed refund payable after the provider has earned against the
    /// channel would pay the wrong party. Callers that need a payout
    /// must handle the absence; none may substitute an empty list,
    /// which is a different commitment (pay nobody everything).
    #[must_use]
    pub const fn timeout_outputs(&self) -> Option<&List<Payout, MAX_EDGE_OUTPUTS>> {
        match &self.body {
            TermsBody::Basic {
                timeout_outputs, ..
            } => Some(timeout_outputs),
            TermsBody::WorkPayment(_) => None,
            TermsBody::WorkStakeBond(bond) => Some(&bond.timeout_outputs),
        }
    }

    /// Returns the close kinds this terms shape admits.
    ///
    /// Fixed structurally per shape — no field to misconfigure. Each
    /// shape names its set explicitly, so a newly assigned close kind
    /// joins a shape only when someone decides it should.
    #[must_use]
    pub const fn allowed_closes(&self) -> CloseKindSet {
        match &self.body {
            TermsBody::Basic { .. } => CloseKindSet::BASIC,
            TermsBody::WorkPayment(_) => CloseKindSet::WORK_PAYMENT,
            TermsBody::WorkStakeBond(_) => CloseKindSet::WORK_STAKE_BOND,
        }
    }
}

/// Returns the commitment a tag-4 bond body carries.
///
/// The preimage is the bond's standalone `Terms` encoding, which is
/// exactly the witness a work-payment body embeds; a payment can
/// therefore name its bond by the same hash the bond edge stores.
impl WorkStakeBondTerms {
    /// Scope retained by all of the bond's provider payouts. An unscoped payout
    /// leaves leasing to the owner. The bond open checks these bounds against every input.
    #[must_use]
    pub fn lease_scope(&self) -> Option<crate::LeaseScope> {
        let mut outputs = self.timeout_outputs.iter();
        let first = outputs.next()?.lease_scope()?;
        outputs.try_fold(first, |scope, payout| {
            let next = payout.lease_scope()?;
            Some(crate::LeaseScope {
                max_job_price: scope.max_job_price.min(next.max_job_price),
                expiry: scope.expiry.min(next.expiry),
            })
        })
    }

    /// Canonical terms hash carried by a bond edge.
    #[must_use]
    pub fn hash(&self) -> TermsHash {
        work_stake_bond_terms_hash(self)
    }
}

fn work_stake_bond_terms_hash(bond: &WorkStakeBondTerms) -> TermsHash {
    let mut hasher = hellas_xet::SingleChunkHasher::new();
    hasher.update(crate::consts::TERMS_WORK_STAKE_BOND);
    encode_work_stake_bond_witness(&mut hasher, bond);
    TermsHash::from_bytes(hasher.finalize().into_bytes())
}

/// Writes the complete tag-4 `Terms` bytes for `bond`.
///
/// Deliberately not a nested owned `Terms`: the payment body carries a
/// bond's canonical bytes, and nothing in the decoder recurses into a
/// second terms object.
fn encode_work_stake_bond_witness<W: Writer + ?Sized>(writer: &mut W, bond: &WorkStakeBondTerms) {
    encode_envelope(writer, tag::TERMS);
    WORK_STAKE_BOND_TAG.encode_to(writer);
    bond.encode_to(writer);
}

fn decode_work_stake_bond_witness(buf: &[u8]) -> Result<(WorkStakeBondTerms, usize), DecodeError> {
    let mut consumed = decode_envelope(buf, tag::TERMS)?;
    let variant = decode_field::<u8>(buf, &mut consumed)?;
    if variant != WORK_STAKE_BOND_TAG {
        return Err(DecodeError::InvalidTag { tag: variant });
    }
    let bond = decode_field(buf, &mut consumed)?;
    Ok((bond, consumed))
}

const WORK_STAKE_BOND_WITNESS_MAX_SIZE: usize =
    ENVELOPE_SIZE + u8::MAX_ENCODED_SIZE + WorkStakeBondTerms::MAX_ENCODED_SIZE;

fn work_stake_bond_witness_size(bond: &WorkStakeBondTerms) -> usize {
    ENVELOPE_SIZE + u8::MAX_ENCODED_SIZE + bond.encoded_size()
}

impl TermsBody {
    fn compute_hash(&self) -> TermsHash {
        // The hash domain is the structural tag for this body shape:
        // different semantics can never share the same canonical bytes.
        let domain = match self {
            Self::Basic { .. } => crate::consts::TERMS_BASIC,
            Self::WorkPayment(_) => crate::consts::TERMS_WORK_PAYMENT,
            Self::WorkStakeBond(_) => crate::consts::TERMS_WORK_STAKE_BOND,
        };
        TermsHash::from_bytes(crate::canonical::hash(domain, self).into_bytes())
    }
}

impl Encode for Terms {
    const MAX_ENCODED_SIZE: usize = TermsBody::MAX_ENCODED_SIZE;

    fn encoded_size(&self) -> usize {
        self.body.encoded_size()
    }

    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        self.body.encode_to(writer);
    }
}

impl Decode for Terms {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let (body, consumed) = TermsBody::decode(buf)?;
        let hash = body.compute_hash();
        Ok((Self { body, hash }, consumed))
    }
}

const BASIC_BODY_SIZE: usize = ProtocolCode::MAX_ENCODED_SIZE
    + Parties::MAX_ENCODED_SIZE
    + BlockHeight::MAX_ENCODED_SIZE
    + <List<Payout, MAX_EDGE_OUTPUTS> as Encode>::MAX_ENCODED_SIZE;

impl Encode for WorkStakeBondTerms {
    const MAX_ENCODED_SIZE: usize = Parties::MAX_ENCODED_SIZE
        + BlockHeight::MAX_ENCODED_SIZE
        + <List<Payout, MAX_EDGE_OUTPUTS> as Encode>::MAX_ENCODED_SIZE
        + u64::MAX_ENCODED_SIZE
        + Option::<Payout>::MAX_ENCODED_SIZE
        + Payout::MAX_ENCODED_SIZE;

    fn encoded_size(&self) -> usize {
        self.parties.encoded_size()
            + BlockHeight::MAX_ENCODED_SIZE
            + self.timeout_outputs.encoded_size()
            + u64::MAX_ENCODED_SIZE
            + self.slash_route.client_award.encoded_size()
            + self.slash_route.remainder.encoded_size()
    }

    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        self.parties.encode_to(writer);
        self.timeout.encode_to(writer);
        self.timeout_outputs.encode_to(writer);
        self.max_job_price.encode_to(writer);
        self.slash_route.client_award.encode_to(writer);
        self.slash_route.remainder.encode_to(writer);
    }
}

impl Decode for WorkStakeBondTerms {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut consumed = 0;
        let parties = decode_field(buf, &mut consumed)?;
        let timeout = decode_field(buf, &mut consumed)?;
        let timeout_outputs = decode_field(buf, &mut consumed)?;
        let max_job_price = decode_field(buf, &mut consumed)?;
        Ok((
            Self {
                parties,
                timeout,
                timeout_outputs,
                max_job_price,
                slash_route: WorkSlashRoute {
                    client_award: decode_field(buf, &mut consumed)?,
                    remainder: decode_field(buf, &mut consumed)?,
                },
            },
            consumed,
        ))
    }
}

impl Encode for WorkPaymentTerms {
    const MAX_ENCODED_SIZE: usize = 1
        + EdgeId::MAX_ENCODED_SIZE
        + WORK_STAKE_BOND_WITNESS_MAX_SIZE
        + u64::MAX_ENCODED_SIZE
        + HASH_LENGTH
        + crate::WorkPaymentTiming::MAX_ENCODED_SIZE
        + 2 * u64::MAX_ENCODED_SIZE;

    fn encoded_size(&self) -> usize {
        let stake_size = match &self.stake {
            WorkPaymentStake::Bonded { bond_terms, .. } => {
                EdgeId::MAX_ENCODED_SIZE
                    + work_stake_bond_witness_size(bond_terms)
                    + u64::MAX_ENCODED_SIZE
            }
            WorkPaymentStake::Unbonded { parties, horizon } => {
                parties.encoded_size() + horizon.encoded_size()
            }
        };
        1 + stake_size
            + HASH_LENGTH
            + crate::WorkPaymentTiming::MAX_ENCODED_SIZE
            + 2 * u64::MAX_ENCODED_SIZE
    }

    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        self.timing.encode_to(writer);
        match &self.stake {
            WorkPaymentStake::Bonded {
                bond_edge,
                bond_terms,
                evidence_blocks,
            } => {
                1u8.encode_to(writer);
                bond_edge.encode_to(writer);
                encode_work_stake_bond_witness(writer, bond_terms);
                evidence_blocks.encode_to(writer);
            }
            WorkPaymentStake::Unbonded { parties, horizon } => {
                0u8.encode_to(writer);
                parties.encode_to(writer);
                horizon.encode_to(writer);
            }
        }
        self.private_policy_commitment.encode_to(writer);
        self.start_validity_blocks.encode_to(writer);
        self.omission_bond.encode_to(writer);
    }
}

impl Decode for WorkPaymentTerms {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut consumed = 0;
        let timing = decode_field(buf, &mut consumed)?;
        let stake = match decode_field(buf, &mut consumed)? {
            0u8 => WorkPaymentStake::Unbonded {
                parties: decode_field(buf, &mut consumed)?,
                horizon: decode_field(buf, &mut consumed)?,
            },
            1 => {
                let bond_edge = decode_field(buf, &mut consumed)?;
                let rest = buf.get(consumed..).ok_or(DecodeError::InvalidConsumption {
                    consumed,
                    available: buf.len(),
                })?;
                let (bond_terms, size) = decode_work_stake_bond_witness(rest)?;
                consumed += size;
                WorkPaymentStake::Bonded {
                    bond_edge,
                    bond_terms,
                    evidence_blocks: decode_field(buf, &mut consumed)?,
                }
            }
            tag => return Err(DecodeError::InvalidTag { tag }),
        };
        let private_policy_commitment = decode_field(buf, &mut consumed)?;
        let start_validity_blocks = decode_field(buf, &mut consumed)?;
        let omission_bond = decode_field(buf, &mut consumed)?;
        Ok((
            Self {
                timing,
                stake,
                private_policy_commitment,
                start_validity_blocks,
                omission_bond,
            },
            consumed,
        ))
    }
}

impl Encode for TermsBody {
    const MAX_ENCODED_SIZE: usize = {
        // The widest body decides every buffer that holds a `Terms`,
        // and through `Tx` every chain transaction buffer.
        let mut max_body = BASIC_BODY_SIZE;
        if WorkStakeBondTerms::MAX_ENCODED_SIZE > max_body {
            max_body = WorkStakeBondTerms::MAX_ENCODED_SIZE;
        }
        if WorkPaymentTerms::MAX_ENCODED_SIZE > max_body {
            max_body = WorkPaymentTerms::MAX_ENCODED_SIZE;
        }
        ENVELOPE_SIZE + u8::MAX_ENCODED_SIZE + max_body
    };

    fn encoded_size(&self) -> usize {
        ENVELOPE_SIZE
            + u8::MAX_ENCODED_SIZE
            + match self {
                Self::Basic {
                    protocol,
                    parties,
                    timeout,
                    timeout_outputs,
                } => {
                    protocol.encoded_size()
                        + parties.encoded_size()
                        + timeout.encoded_size()
                        + timeout_outputs.encoded_size()
                }
                Self::WorkPayment(payment) => payment.encoded_size(),
                Self::WorkStakeBond(bond) => bond.encoded_size(),
            }
    }

    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        encode_envelope(writer, tag::TERMS);
        match self {
            Self::Basic {
                protocol,
                parties,
                timeout,
                timeout_outputs,
            } => {
                BASIC_TAG.encode_to(writer);
                protocol.encode_to(writer);
                parties.encode_to(writer);
                timeout.encode_to(writer);
                timeout_outputs.encode_to(writer);
            }
            Self::WorkPayment(payment) => {
                WORK_PAYMENT_TAG.encode_to(writer);
                payment.encode_to(writer);
            }
            Self::WorkStakeBond(bond) => {
                WORK_STAKE_BOND_TAG.encode_to(writer);
                bond.encode_to(writer);
            }
        }
    }
}

impl Decode for TermsBody {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut consumed = decode_envelope(buf, tag::TERMS)?;
        let variant = decode_field::<u8>(buf, &mut consumed)?;
        match variant {
            BASIC_TAG => {
                let protocol = decode_field(buf, &mut consumed)?;
                let parties = decode_field(buf, &mut consumed)?;
                let timeout = decode_field(buf, &mut consumed)?;
                let timeout_outputs = decode_field(buf, &mut consumed)?;
                Ok((
                    Self::Basic {
                        protocol,
                        parties,
                        timeout,
                        timeout_outputs,
                    },
                    consumed,
                ))
            }
            WORK_PAYMENT_TAG => {
                let payment = decode_field(buf, &mut consumed)?;
                Ok((Self::WorkPayment(payment), consumed))
            }
            WORK_STAKE_BOND_TAG => {
                let bond = decode_field(buf, &mut consumed)?;
                Ok((Self::WorkStakeBond(bond), consumed))
            }
            tag => Err(DecodeError::InvalidTag { tag }),
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, reason = "test constants are in-bounds")]
mod tests {
    use super::*;
    use crate::{
        canonical::{BufferWriter, hash},
        consts::{TERMS_BASIC, TERMS_WORK_PAYMENT, TERMS_WORK_STAKE_BOND},
        object::PartyKeys,
        primitive::Key,
        tx::CloseKind,
    };

    fn sample_work_bond() -> WorkStakeBondTerms {
        let provider = Key::from_bytes([1; Key::LENGTH]);
        let client = Key::from_bytes([2; Key::LENGTH]);
        let mut outputs = [Payout::default(); MAX_EDGE_OUTPUTS];
        outputs[0] = Payout::new(provider, 12);
        WorkStakeBondTerms {
            parties: Parties::new(PartyKeys::sole(provider), PartyKeys::sole(client)),
            timeout: BlockHeight::new(77),
            timeout_outputs: List::take(outputs, 1),
            slash_route: crate::WorkSlashRoute {
                client_award: None,
                remainder: crate::Payout::new(provider, 12),
            },
            max_job_price: 4,
        }
    }

    fn sample_payment() -> WorkPaymentTerms {
        WorkPaymentTerms {
            timing: crate::WorkPaymentTiming {
                admission_blocks: 1,
                dispatch_blocks: 1,
                delivery_blocks: 1,
                oracle_grace_blocks: 1,
                response_window_ms: crate::ResponseWindow::MIN,
            },
            stake: crate::WorkPaymentStake::Bonded {
                bond_edge: EdgeId::from_bytes([5; EdgeId::LENGTH]),
                bond_terms: sample_work_bond(),
                evidence_blocks: 1,
            },
            private_policy_commitment: [6; HASH_LENGTH],
            start_validity_blocks: 8,
            omission_bond: 3,
        }
    }

    fn round_trip(terms: &Terms) {
        let mut buf = [0; TermsBody::MAX_ENCODED_SIZE];
        let written = terms.write_to(&mut buf);
        assert_eq!(written, terms.encoded_size());
        let Ok((decoded, consumed)) = Terms::decode(&buf[..written]) else {
            panic!("terms decode");
        };
        assert_eq!(consumed, written);
        assert_eq!(&decoded, terms);
    }

    #[test]
    fn work_stake_bond_terms_round_trip_under_their_own_domain() {
        let bond = sample_work_bond();
        let terms = Terms::work_stake_bond(bond.clone());

        let expected = TermsHash::from_bytes(hash(TERMS_WORK_STAKE_BOND, &terms.body).into_bytes());
        assert_eq!(terms.hash(), expected);
        assert_eq!(terms.parties(), bond.parties);
        assert_eq!(terms.timeout(), bond.timeout);
        assert_eq!(terms.timeout_outputs(), Some(&bond.timeout_outputs));
        round_trip(&terms);
    }

    #[test]
    fn work_payment_terms_round_trip_under_their_own_domain() {
        let payment = sample_payment();
        let terms = Terms::work_payment(payment.clone());

        let expected = TermsHash::from_bytes(hash(TERMS_WORK_PAYMENT, &terms.body).into_bytes());
        assert_eq!(terms.hash(), expected);
        // Every one of these is derived from the embedded bond: there
        // is no second spelling to disagree with.
        let Some((_, bond)) = payment.bond() else {
            panic!("bonded fixture")
        };
        assert_eq!(
            terms.parties(),
            Parties::new(bond.parties.taker(), bond.parties.maker()),
        );
        assert_eq!(terms.timeout(), bond.timeout);
        assert_eq!(payment.admission_horizon(), bond.timeout);
        assert_eq!(bond.hash(), Terms::work_stake_bond(bond.clone()).hash());
        assert_eq!(terms.timeout_outputs(), None);
        round_trip(&terms);
    }

    /// The embedded witness is the bond's own canonical `Terms` bytes,
    /// so a payment names its bond by the hash the bond edge stores.
    #[test]
    fn embedded_bond_witness_hashes_as_a_standalone_bond() {
        let payment = sample_payment();
        let Some((_, bond)) = payment.bond() else {
            panic!("bonded fixture")
        };
        let standalone = Terms::work_stake_bond(bond.clone());

        assert_eq!(bond.hash(), standalone.hash());

        let mut witness = [0; WORK_STAKE_BOND_WITNESS_MAX_SIZE];
        let mut writer = BufferWriter::new(&mut witness);
        encode_work_stake_bond_witness(&mut writer, bond);
        let written = writer.position();
        let mut standalone_bytes = [0; TermsBody::MAX_ENCODED_SIZE];
        let standalone_written = standalone.write_to(&mut standalone_bytes);
        assert_eq!(written, standalone_written);
        assert_eq!(&witness[..written], &standalone_bytes[..standalone_written]);
    }

    /// Tags 1 and 3 are unassigned: 1 held the deleted legacy stake
    /// bond, 3 never held anything. Both are ordinary rejections, and
    /// neither is a promise about a future body.
    #[test]
    fn unassigned_terms_variants_are_rejected() {
        for tag in [1_u8, 3, 5, 255] {
            let mut buf = [0; TermsBody::MAX_ENCODED_SIZE];
            let terms = Terms::work_stake_bond(sample_work_bond());
            let written = terms.write_to(&mut buf);
            buf[ENVELOPE_SIZE] = tag;

            assert_eq!(
                Terms::decode(&buf[..written]).map(|(_, consumed)| consumed),
                Err(DecodeError::InvalidTag { tag }),
            );
        }
    }

    #[test]
    fn close_kind_sets_are_fixed_per_terms_shape() {
        let work_bond = Terms::work_stake_bond(sample_work_bond());
        assert!(!work_bond.allowed_closes().contains(CloseKind::Mutual));
        assert!(work_bond.allowed_closes().contains(CloseKind::Timeout));
        assert!(!work_bond.allowed_closes().contains(CloseKind::Freeze));
        assert!(!work_bond.allowed_closes().contains(CloseKind::Adjudicated));

        let payment = Terms::work_payment(sample_payment());
        assert!(payment.allowed_closes().contains(CloseKind::Freeze));
        assert!(payment.allowed_closes().contains(CloseKind::Adjudicated));
        assert!(!payment.allowed_closes().contains(CloseKind::Timeout));

        let maker = Key::from_bytes([1; Key::LENGTH]);
        let taker = Key::from_bytes([2; Key::LENGTH]);
        let basic = Terms::basic(
            ProtocolCode::new(1),
            Parties::new(PartyKeys::sole(maker), PartyKeys::sole(taker)),
            BlockHeight::new(99),
            List::take([Payout::default(); MAX_EDGE_OUTPUTS], 0),
        );
        for kind in [CloseKind::Mutual, CloseKind::Timeout] {
            assert!(basic.allowed_closes().contains(kind));
        }
        assert!(!basic.allowed_closes().contains(CloseKind::Freeze));
        assert!(!basic.allowed_closes().contains(CloseKind::Adjudicated));
    }

    /// Every shape is classified once, and exactly one of them — the
    /// payment edge — has no committed timeout payout. A shape added
    /// without an arm here fails to compile.
    #[test]
    fn every_shape_is_classified_once() {
        let maker = Key::from_bytes([1; Key::LENGTH]);
        let taker = Key::from_bytes([2; Key::LENGTH]);
        let basic = Terms::basic(
            ProtocolCode::new(1),
            Parties::new(PartyKeys::sole(maker), PartyKeys::sole(taker)),
            BlockHeight::new(99),
            List::take([Payout::default(); MAX_EDGE_OUTPUTS], 0),
        );
        let cases = [
            basic,
            Terms::work_payment(sample_payment()),
            Terms::work_stake_bond(sample_work_bond()),
        ];

        let mut seen = [false; 3];
        for terms in &cases {
            let index = match terms.profile() {
                TermsProfile::Basic => 0,
                TermsProfile::WorkPayment(_) => 1,
                TermsProfile::WorkStakeBond(_) => 2,
            };
            seen[index] = true;
            assert_eq!(terms.timeout_outputs().is_none(), index == 1);
        }
        assert_eq!(seen, [true; 3]);
    }

    #[test]
    fn basic_terms_hash_is_bound_to_basic_terms_domain() {
        let maker = Key::from_bytes([1; Key::LENGTH]);
        let taker = Key::from_bytes([2; Key::LENGTH]);
        let mut outputs = [Payout::default(); MAX_EDGE_OUTPUTS];
        outputs[0] = Payout::new(maker, 7);
        outputs[1] = Payout::new(taker, 8);
        let outputs = List::take(outputs, 2);
        let terms = Terms::basic(
            ProtocolCode::new(1),
            Parties::new(PartyKeys::sole(maker), PartyKeys::sole(taker)),
            BlockHeight::new(99),
            outputs,
        );

        let expected = TermsHash::from_bytes(hash(TERMS_BASIC, &terms.body).into_bytes());
        assert_eq!(terms.hash(), expected);
    }

    #[test]
    fn basic_terms_body_size_matches_canonical_encoding() {
        let maker = Key::from_bytes([1; Key::LENGTH]);
        let taker = Key::from_bytes([2; Key::LENGTH]);
        let outputs = List::all([Payout::new(maker, 7); MAX_EDGE_OUTPUTS]);
        let body = TermsBody::Basic {
            protocol: ProtocolCode::new(1),
            parties: Parties::new(PartyKeys::sole(maker), PartyKeys::sole(taker)),
            timeout: BlockHeight::new(99),
            timeout_outputs: outputs,
        };
        let mut buf = [0; TermsBody::MAX_ENCODED_SIZE];
        let mut writer = BufferWriter::new(&mut buf);

        body.encode_to(&mut writer);

        assert_eq!(body.encoded_size(), writer.position());
        assert!(body.encoded_size() <= TermsBody::MAX_ENCODED_SIZE);
        // Each party is `owner ‖ signer ‖ payout_delegate`, the absent
        // delegate one zero byte.
        let maker_start =
            ENVELOPE_SIZE + u8::MAX_ENCODED_SIZE + ProtocolCode::MAX_ENCODED_SIZE + ENVELOPE_SIZE;
        let taker_start = maker_start + 2 * Key::LENGTH + 1;
        let parties_end = taker_start + 2 * Key::LENGTH + 1;

        assert_eq!(&buf[..4], &[1, tag::TERMS, BASIC_TAG, 1]);
        assert_eq!(&buf[4..maker_start], &[1, tag::PARTIES]);
        assert_eq!(
            &buf[maker_start..maker_start + Key::LENGTH],
            maker.as_bytes()
        );
        assert_eq!(
            &buf[maker_start + Key::LENGTH..maker_start + 2 * Key::LENGTH],
            maker.as_bytes()
        );
        assert_eq!(buf[taker_start - 1], 0);
        assert_eq!(
            &buf[taker_start..taker_start + Key::LENGTH],
            taker.as_bytes()
        );
        assert_eq!(buf[parties_end - 1], 0);
    }

    /// The widest body is the work payment, and it is what every buffer
    /// sized by `Terms::MAX_ENCODED_SIZE` must hold.
    #[test]
    fn declared_body_bounds_match_the_widest_encoding() {
        assert_eq!(
            Parties::MAX_ENCODED_SIZE
                + BlockHeight::MAX_ENCODED_SIZE
                + <List<Payout, MAX_EDGE_OUTPUTS> as Encode>::MAX_ENCODED_SIZE
                + u64::MAX_ENCODED_SIZE
                + Option::<Payout>::MAX_ENCODED_SIZE
                + Payout::MAX_ENCODED_SIZE,
            WorkStakeBondTerms::MAX_ENCODED_SIZE,
        );
        assert_eq!(
            TermsBody::MAX_ENCODED_SIZE,
            ENVELOPE_SIZE + u8::MAX_ENCODED_SIZE + WorkPaymentTerms::MAX_ENCODED_SIZE,
        );

        let maker = Key::from_bytes([1; Key::LENGTH]);
        let node = Key::from_bytes([3; Key::LENGTH]);
        let scope = crate::LeaseScope {
            max_job_price: 1,
            expiry: BlockHeight::new(99),
        };
        let delegate = Some(node);
        let mut widest = sample_payment();
        let WorkPaymentStake::Bonded { bond_terms, .. } = &mut widest.stake else {
            panic!("bonded fixture")
        };
        bond_terms.slash_route = WorkSlashRoute {
            client_award: Some(Payout::lease_delegated(maker, node, scope, 1)),
            remainder: Payout::lease_delegated(maker, node, scope, 2),
        };
        bond_terms.parties = Parties::new(
            PartyKeys::new(maker, Key::from_bytes([4; Key::LENGTH]), delegate),
            PartyKeys::new(Key::from_bytes([2; Key::LENGTH]), maker, delegate),
        );
        bond_terms.timeout_outputs =
            List::all([Payout::lease_delegated(maker, node, scope, 7); MAX_EDGE_OUTPUTS]);
        let terms = Terms::work_payment(widest);
        assert_eq!(terms.encoded_size(), Terms::MAX_ENCODED_SIZE);
        round_trip(&terms);
    }
}
