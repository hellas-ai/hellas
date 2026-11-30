//! Transaction vocabulary, events, and the validate-then-fold transition machinery.

mod action;
mod auth;
mod funding;
mod open;
mod payout;
mod proof;
mod reshape;
mod work;

use hellas_xet::SingleChunkHasher;

pub use self::{
    action::{ChannelAction, Move},
    auth::{Auth, Authority, PartyAuth, WebAuthnAssertion, WebAuthnData},
    funding::Funding,
    open::{OpenFunding, OpenProjection, open_projection},
    payout::Payout,
    proof::{CloseKind, CloseKindSet, Proof},
    reshape::Reshape,
};

use self::open::{check_channel_funding, check_timeout_payout, open_cost, open_debits};
use crate::{
    canonical::{
        Decode, DecodeError, ENVELOPE_SIZE, Encode, Writer, decode_envelope, decode_field,
        encode_envelope, tag,
    },
    consts::{MAX_EDGE_INPUTS, MAX_EDGE_OUTPUTS, MAX_PARTY_INPUTS},
    context::{Context, Cost},
    error::{ApplyError, InvalidCloseReason, InvalidOpenReason, InvalidProofReason, KernelResult},
    event::Change,
    list::List,
    network::NetworkId,
    object::{Coin, PartyKeys},
    primitive::{CoinId, EdgeId, PayloadHash, TermsHash},
    registry::{RegistryDiff, RegistryMutation},
    store::Batch,
    terms::{Terms, TermsProfile},
    verifier::SigVerifier,
};

const OPEN_TAG: u8 = 0;
const CLOSE_TAG: u8 = 1;
const MOVE_TAG: u8 = 2;
const OWNER_TAG: u8 = 3;

type PartyCoins = List<CoinId, MAX_PARTY_INPUTS>;
type OpenCoins = List<(CoinId, Coin), MAX_EDGE_INPUTS>;
type Payouts = List<Payout, MAX_EDGE_OUTPUTS>;
type CloseCoins = List<(CoinId, Coin), MAX_EDGE_OUTPUTS>;

/// A protocol transaction submitted to the Hellas kernel.
#[allow(
    clippy::large_enum_variant,
    reason = "Opens and mutual closes may carry two inline WebAuthn assertions in this no-alloc kernel"
)]
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub enum Tx {
    /// Open one edge by locking bounded bilateral funding under both
    /// parties' authorization.
    Open {
        /// Bilateral funding consumed by the open. Each list's coins
        /// must be owned by the matching party's committed owner from
        /// `terms.parties()`.
        funding: Funding,
        /// Concrete terms committing the produced edge.
        terms: Terms,
        /// Consents in side order, including any side contributing no input.
        auth: [PartyAuth; 2],
    },

    /// Close one edge into bounded coin payouts.
    Close {
        /// Edge consumed by the close.
        input: EdgeId,
        /// Close proof witness.
        proof: Proof,
        /// Coin payouts produced by the close.
        outputs: Payouts,
    },

    /// Advance the consensus state of a live edge without consuming it.
    ///
    /// The third shape, and the one that owns no coin: a move settles
    /// nothing and produces nothing spendable. It stages the registry
    /// state a later close reads — which is why it announces no public
    /// event, and why the whole of it is bounded by the registry diff a
    /// single operation may write.
    Move {
        /// The action this move performs.
        action: Move,
    },

    /// An owner reshapes coins it owns: the one transaction that sets or
    /// clears a coin's delegate, and the one that pays a third party.
    Owner(Reshape),
}

impl Tx {
    /// Creates an open transaction from concrete terms and party-key
    /// authorization witnesses.
    ///
    /// `a_auth` and `b_auth` are each checked against the one key
    /// their [`Authority`] names among that party's committed keys, even
    /// when that party contributes no funding input.
    #[must_use]
    pub const fn open(
        funding: Funding,
        terms: Terms,
        a_auth: PartyAuth,
        b_auth: PartyAuth,
    ) -> Self {
        Self::Open {
            funding,
            terms,
            auth: [a_auth, b_auth],
        }
    }

    /// Creates a close transaction.
    #[must_use]
    pub const fn close(input: EdgeId, proof: Proof, outputs: Payouts) -> Self {
        Self::Close {
            input,
            proof,
            outputs,
        }
    }

    /// Creates a move transaction.
    #[must_use]
    pub const fn move_action(action: Move) -> Self {
        Self::Move { action }
    }

    /// Creates the unilateral timeout close of `edge` under `terms`:
    /// a `Timeout` proof paying the terms' own committed
    /// `timeout_outputs`.
    ///
    /// The only close whose payload is fixed at open, so it is the one
    /// close that needs no negotiation and no signature — either party
    /// may submit it once the committed height has passed.
    ///
    /// `None` for a terms shape that commits no timeout payout: there
    /// is no payload to construct, and inventing one (an empty payout
    /// list, say) would burn the edge's whole value.
    #[must_use]
    pub fn timeout_close(edge: EdgeId, terms: &Terms) -> Option<Self> {
        let outputs = terms.timeout_outputs()?.clone();
        Some(Self::close(edge, Proof::timeout(terms.clone()), outputs))
    }

    /// Predicts the edge id that [`Tx::open`] would produce for `funding` and
    /// `terms`.
    ///
    /// Useful when callers need to know the id before constructing or
    /// applying the transaction.
    #[must_use]
    pub fn edge_id_of(funding: &Funding, terms: &Terms) -> EdgeId {
        edge_id(funding, terms.hash())
    }

    /// Returns the canonical hash both parties must sign to authorize an
    /// open of the edge that `funding` + `terms` would produce on
    /// `network`.
    ///
    /// Bound to the canonical [`EdgeId`] derived from the open inputs
    /// under a distinct domain separator, so an open signature can never
    /// be replayed as anything else (a close signature, a different
    /// edge's open, etc.) — and bound to [`NetworkId`], so it can never
    /// be replayed as the same open on another network. The id alone
    /// does not carry that: nothing stops two deployments deriving
    /// identical coin ids from identical genesis allocations, and then
    /// identical edge ids from them.
    #[must_use]
    pub fn open_hash(network: NetworkId, funding: &Funding, terms: &Terms) -> PayloadHash {
        let mut hasher = SingleChunkHasher::new();
        hasher.update(crate::consts::OPEN);
        network.encode_to(&mut hasher);
        Self::edge_id_of(funding, terms).encode_to(&mut hasher);
        PayloadHash::from_bytes(hasher.finalize().into_bytes())
    }

    /// Returns the canonical ids of the payout coins a close would produce.
    #[must_use]
    pub fn close_output_ids(
        edge: EdgeId,
        outputs: &List<Payout, MAX_EDGE_OUTPUTS>,
    ) -> List<CoinId, MAX_EDGE_OUTPUTS> {
        let mut ids = [CoinId::ZERO; MAX_EDGE_OUTPUTS];

        for (index, (slot, payout)) in ids.iter_mut().zip(outputs).enumerate() {
            *slot = payout.id(edge, index);
        }

        List::take(ids, outputs.len())
    }

    /// Returns the commitment signed or proven by a close witness on
    /// `network`.
    ///
    /// Network-bound for the same reason as [`Self::open_hash`]: a
    /// mutual close is a signature over a payout, and a payout that is
    /// legitimate on one network must not authorize the identical
    /// payout on another.
    #[must_use]
    pub fn payload_hash(
        network: NetworkId,
        input: EdgeId,
        kind: CloseKind,
        terms: TermsHash,
        outputs: &List<Payout, MAX_EDGE_OUTPUTS>,
    ) -> PayloadHash {
        let mut hasher = SingleChunkHasher::new();
        hasher.update(crate::consts::CLOSE);
        network.encode_to(&mut hasher);
        input.encode_to(&mut hasher);
        kind.tag().encode_to(&mut hasher);
        terms.encode_to(&mut hasher);
        outputs.encode_to(&mut hasher);
        PayloadHash::from_bytes(hasher.finalize().into_bytes())
    }

    /// Returns the deterministic resource cost of this transaction.
    #[must_use]
    pub fn cost(&self) -> Cost {
        match self {
            Self::Open { funding, .. } => open_cost(funding.len()),
            Self::Close { proof, outputs, .. } => close_cost(outputs.len(), proof),
            Self::Move { action } => action.cost(),
            Self::Owner(reshape) => reshape.cost(),
        }
    }

    pub(crate) fn apply<B, V>(
        &self,
        context: Context,
        verifier: &V,
        batch: &B,
    ) -> KernelResult<Change>
    where
        B: Batch,
        V: SigVerifier + ?Sized,
    {
        match self {
            Self::Open {
                funding,
                terms,
                auth: [a_auth, b_auth],
            } => apply_open(funding, terms, a_auth, b_auth, context, verifier, batch),
            Self::Close {
                input,
                proof,
                outputs,
            } => apply_close(*input, proof, outputs, context, verifier, batch),
            Self::Move { action } => work::apply_move(action, context, verifier, batch),
            Self::Owner(reshape) => reshape.apply(context, verifier, batch),
        }
    }
}

impl Encode for Tx {
    const MAX_ENCODED_SIZE: usize = {
        let open =
            Funding::MAX_ENCODED_SIZE + Terms::MAX_ENCODED_SIZE + 2 * PartyAuth::MAX_ENCODED_SIZE;
        let close = EdgeId::MAX_ENCODED_SIZE + Proof::MAX_ENCODED_SIZE + Payouts::MAX_ENCODED_SIZE;
        let mut max_body = if open > close { open } else { close };
        if Move::MAX_ENCODED_SIZE > max_body {
            max_body = Move::MAX_ENCODED_SIZE;
        }
        if Reshape::MAX_ENCODED_SIZE > max_body {
            max_body = Reshape::MAX_ENCODED_SIZE;
        }
        ENVELOPE_SIZE + u8::MAX_ENCODED_SIZE + max_body
    };

    fn encoded_size(&self) -> usize {
        ENVELOPE_SIZE
            + u8::MAX_ENCODED_SIZE
            + match self {
                Self::Open {
                    funding,
                    terms,
                    auth: [a_auth, b_auth],
                } => {
                    funding.encoded_size()
                        + terms.encoded_size()
                        + a_auth.encoded_size()
                        + b_auth.encoded_size()
                }
                Self::Close {
                    input,
                    proof,
                    outputs,
                } => input.encoded_size() + proof.encoded_size() + outputs.encoded_size(),
                Self::Move { action } => action.encoded_size(),
                Self::Owner(reshape) => reshape.encoded_size(),
            }
    }

    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        encode_envelope(writer, tag::TX);
        match self {
            Self::Open {
                funding,
                terms,
                auth: [a_auth, b_auth],
            } => {
                OPEN_TAG.encode_to(writer);
                funding.encode_to(writer);
                terms.encode_to(writer);
                a_auth.encode_to(writer);
                b_auth.encode_to(writer);
            }
            Self::Close {
                input,
                proof,
                outputs,
            } => {
                CLOSE_TAG.encode_to(writer);
                input.encode_to(writer);
                proof.encode_to(writer);
                outputs.encode_to(writer);
            }
            Self::Move { action } => {
                MOVE_TAG.encode_to(writer);
                action.encode_to(writer);
            }
            Self::Owner(reshape) => {
                OWNER_TAG.encode_to(writer);
                reshape.encode_to(writer);
            }
        }
    }
}

impl Decode for Tx {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut consumed = decode_envelope(buf, tag::TX)?;
        let variant = decode_field::<u8>(buf, &mut consumed)?;
        match variant {
            OPEN_TAG => {
                let funding = decode_field(buf, &mut consumed)?;
                let terms = decode_field(buf, &mut consumed)?;
                let a_auth = decode_field(buf, &mut consumed)?;
                let b_auth = decode_field(buf, &mut consumed)?;
                Ok((Self::open(funding, terms, a_auth, b_auth), consumed))
            }
            CLOSE_TAG => {
                let input = decode_field(buf, &mut consumed)?;
                let proof = decode_field(buf, &mut consumed)?;
                let outputs = decode_field(buf, &mut consumed)?;
                Ok((Self::close(input, proof, outputs), consumed))
            }
            MOVE_TAG => {
                let action = decode_field(buf, &mut consumed)?;
                Ok((Self::move_action(action), consumed))
            }
            OWNER_TAG => {
                let reshape = decode_field(buf, &mut consumed)?;
                Ok((Self::Owner(reshape), consumed))
            }
            tag => Err(DecodeError::InvalidTag { tag }),
        }
    }
}

fn close_cost(outputs: usize, proof: &Proof) -> Cost {
    proof.kind().close_cost(outputs)
}
impl CloseKind {
    pub(crate) fn close_cost(self, outputs: usize) -> Cost {
        match self {
            Self::Agreed | Self::Contested => Cost::new(1, 6, self.proofs()),
            Self::Mutual | Self::Timeout => {
                Cost::new(1, units(outputs).saturating_add(1), self.proofs())
            }
        }
    }
}

fn apply_open<B, V>(
    funding: &Funding,
    terms: &Terms,
    a_auth: &PartyAuth,
    b_auth: &PartyAuth,
    context: Context,
    verifier: &V,
    batch: &B,
) -> KernelResult<Change>
where
    B: Batch,
    V: SigVerifier + ?Sized,
{
    let output = edge_id(funding, terms.hash());

    if let Some(id) = duplicate(open_inputs(funding).as_slice()) {
        return Err(ApplyError::DuplicateInput { id });
    }
    if batch.edge(output).is_some() {
        return Err(ApplyError::EdgeExists { id: output });
    }

    let coins = open_coins(funding, batch)?;
    let parties = terms.parties();
    // Run every cheap structural / arithmetic check before the
    // signature verifier. The verifier is the most expensive piece of
    // the open path (Xet hash + two SigVerifier calls, potentially real
    // ECDSA); under DoS pressure we don't want a tx that fails
    // cheaply on owner-match or insufficient funding to also pay for
    // crypto.
    check_funding_ownership(output, &coins, funding.get(crate::Side::A).len(), &parties)?;
    // The same arithmetic `open_projection` performs for an endpoint
    // holding no store, and the only implementation of it.
    let debits = open_debits(
        context.block_height(),
        context.fees(),
        funding.len(),
        coins.checked_sum(|(_, coin)| coin.value()),
        terms,
    )
    .map_err(|reason| invalid_open(output, reason))?;
    let edge = debits.edge;
    check_timeout_payout(&debits, terms).map_err(|reason| invalid_open(output, reason))?;
    check_open_authority(
        terms,
        (&coins, funding.get(crate::Side::A).len()),
        a_auth,
        b_auth,
        context.block_height(),
    )
    .map_err(|reason| invalid_open(output, reason))?;
    let (a, b) = coins.as_slice().split_at(funding.get(crate::Side::A).len());
    let sum = |xs: &[(CoinId, Coin)]| {
        xs.iter()
            .try_fold(0u64, |n, (_, c)| n.checked_add(c.value()))
    };
    check_channel_funding(terms, &debits, [sum(a), sum(b)]).map_err(|r| invalid_open(output, r))?;
    check_open_auth(
        context.network(),
        output,
        funding,
        terms,
        a_auth,
        b_auth,
        verifier,
    )?;
    Ok(Change::open(&coins, &(output, edge)))
}

/// Each supplied coin must belong to the owner committed for its funding slot.
fn check_funding_ownership(
    output: EdgeId,
    coins: &OpenCoins,
    first_count: usize,
    parties: &crate::object::Parties,
) -> KernelResult<()> {
    for (index, (_, coin)) in coins.as_slice().iter().enumerate() {
        let expected = if index < first_count {
            parties.get(crate::Side::A)
        } else {
            parties.get(crate::Side::B)
        };
        if coin.owner() != expected.owner() {
            return Err(invalid_open(output, InvalidOpenReason::FundingUnauthorized));
        }
    }
    Ok(())
}

fn check_open_authority(
    terms: &Terms,
    funding: (&OpenCoins, usize),
    a: &PartyAuth,
    b: &PartyAuth,
    now: crate::BlockHeight,
) -> Result<(), InvalidOpenReason> {
    use crate::{CoinDelegation, Side};
    let TermsProfile::Channel(channel) = terms.profile() else {
        return if a.is_owner() && b.is_owner() {
            Ok(())
        } else {
            Err(InvalidOpenReason::BasicAuthNotOwner)
        };
    };
    let (left, right) = funding.0.as_slice().split_at(funding.1);
    for (side, auth, coins) in [(Side::A, a, left), (Side::B, b, right)] {
        let party = channel.parties.get(side);
        if coins.is_empty() && party.payout_delegation() != CoinDelegation::None {
            return Err(InvalidOpenReason::UnfundedPayoutDelegation);
        }
        if auth.is_owner() {
            continue;
        }
        let common = coins
            .first()
            .map_or(CoinDelegation::None, |(_, coin)| coin.delegation());
        for (_, coin) in coins {
            if coin.delegate() != Some(party.signer()) {
                return Err(InvalidOpenReason::FundingNotDelegated);
            }
            if coin.delegation() != common {
                return Err(InvalidOpenReason::MixedDelegation);
            }
        }
        if party.payout_delegation() != CoinDelegation::None && party.payout_delegation() != common
        {
            return Err(InvalidOpenReason::PayoutDelegationMismatch);
        }
        let t = *side.get(&channel.side);
        if t.deposit > 0
            && !common
                .scope()
                .zip(channel.rent_until())
                .is_some_and(|(scope, end)| scope.admits(&t, now, end))
        {
            return Err(InvalidOpenReason::DepositScopeMismatch);
        }
    }
    Ok(())
}

fn check_open_auth<V: SigVerifier + ?Sized>(
    network: NetworkId,
    output: EdgeId,
    funding: &Funding,
    terms: &Terms,
    a_auth: &PartyAuth,
    b_auth: &PartyAuth,
    verifier: &V,
) -> KernelResult<()> {
    let hash = Tx::open_hash(network, funding, terms);
    let parties = terms.parties();
    for (side, auth) in [(crate::Side::A, a_auth), (crate::Side::B, b_auth)] {
        let digest = match terms.profile() {
            TermsProfile::Channel(_) => {
                crate::consent_digest(network, hash, side, auth.authority())
            }
            TermsProfile::Basic => hash,
        };
        if !verify_party(verifier, auth, parties.get(side), digest) {
            return Err(invalid_open(output, InvalidOpenReason::BadSignature));
        }
    }
    Ok(())
}

/// Verifies `auth` against exactly the one key its authority names
/// among `party`'s committed keys.
pub fn verify_party<V: SigVerifier + ?Sized>(
    verifier: &V,
    auth: &PartyAuth,
    party: PartyKeys,
    hash: PayloadHash,
) -> bool {
    verifier.verify_auth(auth.auth(), party.key(auth.authority()), hash)
}

fn apply_close<B, V>(
    input: EdgeId,
    proof: &Proof,
    outputs: &Payouts,
    context: Context,
    verifier: &V,
    batch: &B,
) -> KernelResult<Change>
where
    B: Batch,
    V: SigVerifier + ?Sized,
{
    check_close_outputs(input, outputs, batch)?;

    let coins = close_coins(input, outputs);
    let edge = batch
        .edge(input)
        .ok_or(ApplyError::MissingEdge { id: input })?;
    if !edge.allows(proof.kind()) {
        return Err(invalid_close(input, InvalidCloseReason::KindForbidden));
    }
    // Cheap structural checks first: output freshness and value conservation.
    // Close has no marginal monetary fee: the reserve was committed when the
    // edge opened, while `Tx::cost()` still counts close resources for block
    // admission. Signature verification comes last so a close that fails a
    // trivial check never pays for it.
    edge.closes(&coins, close_cost(outputs.len(), proof))
        .map_err(|reason| invalid_close(input, reason))?;
    let staged = check_proof(input, &edge, outputs, proof, context, verifier, batch)
        .map_err(|reason| ApplyError::InvalidProof { input, reason })?;
    Ok(Change::close(&(input, edge), &coins).with_registry(&RegistryDiff::from(staged)))
}

fn check_proof<B: Batch, V: SigVerifier + ?Sized>(
    input: EdgeId,
    edge: &crate::Edge,
    outputs: &Payouts,
    proof: &Proof,
    context: Context,
    verifier: &V,
    batch: &B,
) -> Result<Option<RegistryMutation>, InvalidProofReason> {
    match proof {
        Proof::Mutual { auth } => {
            if context.block_height() >= edge.timeout() {
                return Err(InvalidProofReason::ProofExpired);
            }
            let parties = edge.parties();
            // Both parties sign these outputs, but a cooperative close
            // is not a way to pay anyone the terms did not name: that is
            // a reshape's job, and a delegate co-signing with a colluding
            // counterparty must not get a third destination out of it.
            if !outputs.iter().all(|payout| {
                crate::Side::ALL.into_iter().any(|side| {
                    parties
                        .get(side)
                        .is_destination(*payout, side.get(auth).is_owner())
                })
            }) {
                return Err(InvalidProofReason::PayoutNotCommitted);
            }
            let hash = Tx::payload_hash(
                context.network(),
                input,
                CloseKind::Mutual,
                edge.terms(),
                outputs,
            );
            if crate::Side::ALL
                .into_iter()
                .all(|side| verify_party(verifier, side.get(auth), parties.get(side), hash))
            {
                Ok(None)
            } else {
                Err(InvalidProofReason::BadSignature)
            }
        }
        Proof::Timeout { terms } => {
            if terms.hash() != edge.terms() {
                return Err(InvalidProofReason::TermsMismatch);
            }
            if context.block_height() < edge.timeout() {
                return Err(InvalidProofReason::TimeoutNotReached);
            }
            if terms.timeout_outputs() != Some(outputs) {
                return Err(InvalidProofReason::PayoutMismatch);
            }
            Ok(None)
        }
        Proof::Agreed {
            terms,
            contest,
            lanes,
            validity,
            auth,
        } => work::check_close(
            input,
            edge,
            outputs,
            work::ChannelClose {
                terms,
                commitment: *contest,
                resolution: work::Resolution::Agreed {
                    lanes: *lanes,
                    validity: *validity,
                    auth,
                },
            },
            context,
            verifier,
            batch,
        ),
        Proof::Contested { terms, contest } => work::check_close(
            input,
            edge,
            outputs,
            work::ChannelClose {
                terms,
                commitment: *contest,
                resolution: work::Resolution::Contested,
            },
            context,
            verifier,
            batch,
        ),
    }
}

fn open_inputs(funding: &Funding) -> List<CoinId, MAX_EDGE_INPUTS> {
    let mut ids = [CoinId::ZERO; MAX_EDGE_INPUTS];

    for (slot, id) in ids.iter_mut().zip(funding.iter()) {
        *slot = id;
    }

    List::take(ids, funding.len())
}

fn open_coins<B: Batch>(funding: &Funding, batch: &B) -> KernelResult<OpenCoins> {
    let mut coins = [(CoinId::ZERO, Coin::ZERO); MAX_EDGE_INPUTS];
    for (slot, id) in coins.iter_mut().zip(funding.iter()) {
        let coin = batch.coin(id).ok_or(ApplyError::MissingCoin { id })?;
        *slot = (id, coin);
    }
    Ok(List::take(coins, funding.len()))
}

fn check_close_outputs<B: Batch>(input: EdgeId, outputs: &Payouts, batch: &B) -> KernelResult<()> {
    for (index, output) in outputs.iter().enumerate() {
        let id = output.id(input, index);
        if batch.coin(id).is_some() {
            return Err(ApplyError::OutputExists { id });
        }
    }
    Ok(())
}

fn close_coins(input: EdgeId, outputs: &Payouts) -> CloseCoins {
    let mut coins = [(CoinId::ZERO, Coin::ZERO); MAX_EDGE_OUTPUTS];
    for (index, (slot, output)) in coins.iter_mut().zip(outputs).enumerate() {
        *slot = output.close_coin(input, index);
    }
    List::take(coins, outputs.len())
}

fn edge_id(funding: &Funding, terms_hash: TermsHash) -> EdgeId {
    let mut hasher = SingleChunkHasher::new();
    hasher.update(crate::consts::EDGE_OPEN);
    terms_hash.encode_to(&mut hasher);
    funding.get(crate::Side::A).encode_to(&mut hasher);
    funding.get(crate::Side::B).encode_to(&mut hasher);
    EdgeId::from_bytes(hasher.finalize().into_bytes())
}

const fn invalid_open(output: EdgeId, reason: InvalidOpenReason) -> ApplyError {
    ApplyError::InvalidOpen { output, reason }
}

const fn invalid_close(input: EdgeId, reason: InvalidCloseReason) -> ApplyError {
    ApplyError::InvalidClose { input, reason }
}

fn units(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn duplicate<T: Copy + Eq>(items: &[T]) -> Option<T> {
    let mut rest = items;
    while let Some((head, tail)) = rest.split_first() {
        if tail.contains(head) {
            return Some(*head);
        }
        rest = tail;
    }
    None
}

// The RPC transport bounds complete encoded transactions, including both WebAuthn witnesses.
const _: () = assert!(Tx::MAX_ENCODED_SIZE <= 65_536);
