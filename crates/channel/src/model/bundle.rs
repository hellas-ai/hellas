//! Signed revisions of a paid payment open and its optional stake open.

use hellas_kernel::{
    BlockHeight, EdgeId, Funding, NetworkId, Parties, PartyAuth, PartyKeys, PayloadHash,
    SigVerifier, Terms, TermsProfile, Tx, WorkPaymentStake, WorkPaymentTerms, WorkStakeBondTerms,
    verify_party,
};
use hellas_xet::XetFileHasher;

use hellas_auth::Digest;

/// Domain of the bundle digest. An endpoint records the revision it
/// exported by this digest, so it must not collide with any other body
/// this crate hashes.
const SETUP_BUNDLE: &[u8] = b"hellas.work.channel-setup-bundle.v3";

/// First byte of every encoded bundle.
const FORMAT_VERSION: u8 = 3;

/// Stable route and journal identity assigned by the first setup revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetupId(Digest);

impl SetupId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Digest::from_bytes(bytes))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0.into_bytes()
    }
}

impl From<EdgeId> for SetupId {
    fn from(edge: EdgeId) -> Self {
        Self::from_bytes(edge.to_bytes())
    }
}

/// Why a setup bundle is not one this endpoint may act on.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetupBundleError {
    /// The envelope's first byte was not the current format version.
    #[error("setup bundle format version {actual} is not {FORMAT_VERSION}")]
    UnknownFormatVersion {
        /// Version byte carried.
        actual: u8,
    },
    /// The revision byte is not one of the three this handshake has.
    #[error("setup bundle revision {actual} is not 1, 2, or 3")]
    UnknownRevision {
        /// Revision byte carried.
        actual: u8,
    },
    /// A nested kernel body did not decode, or bytes were left over.
    #[error("setup bundle is not canonical")]
    Malformed,
    /// A terms slot carried a body of the wrong shape.
    #[error("the {slot} slot does not carry {expected} terms")]
    WrongTermsShape {
        /// Which slot disagreed.
        slot: &'static str,
        /// Shape that slot must carry.
        expected: &'static str,
    },
    /// The payment terms embed a different bond than the one signed.
    #[error("the payment terms embed other bond terms than the bundle's own")]
    BondWitnessMismatch,
    #[error("payment terms differ from the unstaked offer")]
    UnbondedTermsMismatch,
    #[error("the client stake signature must match the offer's stake shape")]
    BondAuthorizationMismatch,
    /// The offered filing window must be positive and fit at the horizon.
    #[error("the bond evidence window is invalid")]
    InvalidEvidenceWindow,
    /// The payment cannot replace the bond's offered filing window.
    #[error("the payment terms change the bond evidence window")]
    EvidenceWindowMismatch,
    /// The node needs a funding scope covering the agreed job price and filing cutoff.
    #[error("the provider owner or a scoped delegate must authorize a bonded payment open")]
    BondLeaseRequiresOwner,
    /// The payment terms name a different bond edge than the signed
    /// bond funding and terms produce.
    #[error("the payment terms name bond edge {named:?}, not the derived {derived:?}")]
    BondEdgeMismatch {
        /// Edge id the payment terms name.
        named: EdgeId,
        /// Edge id the bond's own funding and terms derive.
        derived: EdgeId,
    },
    /// One coin id appears more than once across the two openings.
    #[error("coin {coin:?} funds more than one input of this setup")]
    DuplicateFunding {
        /// The repeated coin.
        coin: hellas_kernel::CoinId,
    },
    /// A carried signature is not this party's over these bytes.
    #[error("the {slot} authorization is not {party}'s signature over this open")]
    BadAuthorization {
        /// Which signature failed.
        slot: &'static str,
        /// Party the terms say must have made it.
        party: &'static str,
    },
    /// An imported revision does not extend the one this endpoint
    /// holds.
    #[error("the imported bundle is revision {actual}, not the expected {expected}")]
    NotTheNextRevision {
        /// Revision that must come next.
        expected: u8,
        /// Revision that arrived.
        actual: u8,
    },
    /// An imported revision changed a field an earlier revision fixed.
    #[error("the imported bundle changed bytes an earlier revision fixed")]
    Rewritten,
    /// A step was attempted from the wrong revision.
    #[error("revision {actual} cannot take this step")]
    WrongStage {
        /// Revision the bundle is at.
        actual: u8,
    },
}

/// A revision of the paid setup exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkChannelSetupBundleV3 {
    network: NetworkId,
    stake: SetupStake,
    stage: SetupStage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SetupStake {
    Bonded {
        funding: Funding,
        terms: Box<WorkStakeBondTerms>,
        evidence_blocks: u64,
        provider_auth: Box<PartyAuth>,
    },
    Unbonded {
        parties: Parties,
        horizon: BlockHeight,
        nonce: Digest,
    },
}

/// How far the handshake has got, and what that revision added.
///
/// The payment leg is boxed because a `WebAuthn` authorization is
/// kilobytes wide, and an unboxed leg would make every revision-1
/// bundle as large as a revision-3 one.
#[derive(Clone, Debug, PartialEq, Eq)]
enum SetupStage {
    /// Revision 1: the provider offers a payment, with an optional signed bond.
    Offered,
    /// Revision 2: the client has signed the payment and any offered bond.
    PaymentProposed(Box<PaymentLeg>),
    /// Revision 3: the provider has countersigned that payment.
    Complete(Box<PaymentLeg>, Box<PartyAuth>),
}

/// What the client's revision adds.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PaymentLeg {
    client_bond_auth: Option<PartyAuth>,
    funding: Funding,
    terms: WorkPaymentTerms,
    client_auth: PartyAuth,
}

impl SetupStage {
    /// Returns the revision number this stage is.
    ///
    /// The one place the three numbers are written. The stage is what
    /// the number means, so a caller that has moved the stage out of a
    /// bundle can still name it.
    const fn revision(&self) -> u8 {
        match self {
            Self::Offered => 1,
            Self::PaymentProposed(_) => 2,
            Self::Complete(..) => 3,
        }
    }
}

impl WorkChannelSetupBundleV3 {
    /// Starts the handshake: the provider's staked funding, the bond
    /// terms, and the provider's signature over that open.
    ///
    /// # Errors
    ///
    /// [`SetupBundleError::DuplicateFunding`] when one coin appears
    /// twice among the bond's own inputs.
    pub fn propose_bond(
        network: NetworkId,
        bond_funding: Funding,
        bond_terms: WorkStakeBondTerms,
        evidence_blocks: u64,
        provider_bond_auth: PartyAuth,
    ) -> Result<Self, SetupBundleError> {
        check_funding_disjoint(Some(&bond_funding), None)?;
        if evidence_blocks == 0
            || bond_terms
                .timeout
                .get()
                .checked_add(evidence_blocks)
                .is_none()
        {
            return Err(SetupBundleError::InvalidEvidenceWindow);
        }
        Ok(Self {
            network,
            stake: SetupStake::Bonded {
                funding: bond_funding,
                terms: Box::new(bond_terms),
                evidence_blocks,
                provider_auth: Box::new(provider_bond_auth),
            },
            stage: SetupStage::Offered,
        })
    }

    /// Starts an unstaked offer over these payment parties and horizon.
    #[must_use]
    pub const fn propose_unbonded(
        network: NetworkId,
        parties: Parties,
        horizon: BlockHeight,
        nonce: Digest,
    ) -> Self {
        Self {
            network,
            stake: SetupStake::Unbonded {
                parties,
                horizon,
                nonce,
            },
            stage: SetupStage::Offered,
        }
    }

    /// Advances the offer with client's payment signature and any bond countersignature.
    pub fn propose_payment(
        mut self,
        client_bond_auth: Option<PartyAuth>,
        payment_funding: Funding,
        payment_terms: WorkPaymentTerms,
        client_payment_auth: PartyAuth,
    ) -> Result<Self, SetupBundleError> {
        if !matches!(self.stage, SetupStage::Offered) {
            return Err(SetupBundleError::WrongStage {
                actual: self.revision(),
            });
        }
        self.check_payment_terms(&payment_terms, client_bond_auth.is_some())?;
        check_funding_disjoint(self.bond_funding(), Some(&payment_funding))?;
        self.stage = SetupStage::PaymentProposed(Box::new(PaymentLeg {
            client_bond_auth,
            funding: payment_funding,
            terms: payment_terms,
            client_auth: client_payment_auth,
        }));
        Ok(self)
    }

    /// Countersigns the payment. Both opens become executable.
    ///
    /// # Errors
    ///
    /// [`SetupBundleError::WrongStage`] from any revision but the
    /// second.
    pub fn countersign_payment(
        mut self,
        provider_payment_auth: PartyAuth,
    ) -> Result<Self, SetupBundleError> {
        if matches!(self.stage, SetupStage::PaymentProposed(_)) {
            self.check_provider_payment_authority(&provider_payment_auth)?;
        }
        self.stage = match self.stage {
            SetupStage::PaymentProposed(payment) => {
                SetupStage::Complete(payment, Box::new(provider_payment_auth))
            }
            stage => {
                return Err(SetupBundleError::WrongStage {
                    actual: stage.revision(),
                });
            }
        };
        Ok(self)
    }

    /// Returns which of the three revisions this is.
    #[must_use]
    pub const fn revision(&self) -> u8 {
        self.stage.revision()
    }

    const fn payment(&self) -> Option<&PaymentLeg> {
        match &self.stage {
            SetupStage::Offered => None,
            SetupStage::PaymentProposed(leg) | SetupStage::Complete(leg, _) => Some(leg),
        }
    }

    const fn provider_payment_auth(&self) -> Option<&PartyAuth> {
        match &self.stage {
            SetupStage::Complete(_, auth) => Some(auth),
            _ => None,
        }
    }

    /// Returns the network both opens are bound to.
    #[must_use]
    pub const fn network(&self) -> NetworkId {
        self.network
    }

    /// Returns the identity used to route all setup revisions.
    #[must_use]
    pub fn setup_id(&self) -> SetupId {
        if let Some(edge) = self.bond_edge() {
            return edge.into();
        }
        let mut hasher = XetFileHasher::new();
        hasher.update(b"hellas.work.unbonded-setup.v1");
        hasher.update(&self.initial_bytes());
        SetupId(hasher.finalize())
    }

    /// Returns the stake edge, if the offer commits one.
    #[must_use]
    pub fn bond_edge(&self) -> Option<EdgeId> {
        match &self.stake {
            SetupStake::Bonded { funding, terms, .. } => Some(Tx::edge_id_of(
                funding,
                &Terms::work_stake_bond(terms.as_ref().clone()),
            )),
            SetupStake::Unbonded { .. } => None,
        }
    }

    /// Returns the signed stake terms when the offer is staked.
    #[must_use]
    pub fn bond_terms(&self) -> Option<&WorkStakeBondTerms> {
        self.bond_parameters().map(|(terms, _)| terms)
    }

    /// Returns the committed bond terms and its evidence margin.
    #[must_use]
    pub fn bond_parameters(&self) -> Option<(&WorkStakeBondTerms, u64)> {
        match &self.stake {
            SetupStake::Bonded {
                terms,
                evidence_blocks,
                ..
            } => Some((terms, *evidence_blocks)),
            SetupStake::Unbonded { .. } => None,
        }
    }

    /// Returns the funding committed in a staked offer.
    #[must_use]
    pub const fn bond_funding(&self) -> Option<&Funding> {
        match &self.stake {
            SetupStake::Bonded { funding, .. } => Some(funding),
            SetupStake::Unbonded { .. } => None,
        }
    }

    /// Returns the offer parties in payment order.
    #[must_use]
    pub fn payment_parties(&self) -> Parties {
        match &self.stake {
            SetupStake::Bonded { terms, .. } => {
                Parties::new(terms.parties.taker(), terms.parties.maker())
            }
            SetupStake::Unbonded { parties, .. } => *parties,
        }
    }

    /// Returns the client offered this payment channel.
    #[must_use]
    pub fn client(&self) -> PartyKeys {
        self.payment_parties().maker()
    }

    /// Returns the provider offering this payment channel.
    #[must_use]
    pub fn provider(&self) -> PartyKeys {
        self.payment_parties().taker()
    }

    /// Returns the common cutoff for admitting work.
    #[must_use]
    pub fn admission_horizon(&self) -> BlockHeight {
        match &self.stake {
            SetupStake::Bonded { terms, .. } => terms.timeout,
            SetupStake::Unbonded { horizon, .. } => *horizon,
        }
    }

    /// Returns the stake commitment for the payment terms.
    #[must_use]
    pub fn payment_stake(&self) -> WorkPaymentStake {
        match &self.stake {
            SetupStake::Bonded {
                funding,
                terms,
                evidence_blocks,
                ..
            } => WorkPaymentStake::Bonded {
                bond_edge: Tx::edge_id_of(funding, &Terms::work_stake_bond(terms.as_ref().clone())),
                bond_terms: terms.as_ref().clone(),
                evidence_blocks: *evidence_blocks,
            },
            SetupStake::Unbonded {
                parties, horizon, ..
            } => WorkPaymentStake::Unbonded {
                parties: *parties,
                horizon: *horizon,
            },
        }
    }

    /// Returns the payment edge this setup will create, once the client
    /// has named its terms.
    #[must_use]
    pub fn payment_edge(&self) -> Option<EdgeId> {
        let payment = self.payment()?;
        Some(Tx::edge_id_of(
            &payment.funding,
            &Terms::work_payment(payment.terms.clone()),
        ))
    }

    /// Returns the payment terms the client has proposed, once it has
    /// proposed them.
    ///
    /// Reachable a revision earlier than [`Self::payment_open`], and
    /// that gap is the whole reason it exists: the provider has to
    /// decide whether it will work over these terms *before* it
    /// countersigns them, and the open they belong to is not executable
    /// until it has.
    #[must_use]
    pub fn payment_terms(&self) -> Option<&WorkPaymentTerms> {
        Some(&self.payment()?.terms)
    }

    pub fn payment_funding(&self) -> Option<&Funding> {
        Some(&self.payment()?.funding)
    }

    /// Returns the hash both parties sign to authorize the bond open.
    #[must_use]
    pub fn bond_open_hash(&self) -> Option<PayloadHash> {
        let SetupStake::Bonded { funding, terms, .. } = &self.stake else {
            return None;
        };
        Some(Tx::open_hash(
            self.network,
            funding,
            &Terms::work_stake_bond(terms.as_ref().clone()),
        ))
    }

    /// Returns the hash both parties sign to authorize the payment
    /// open.
    #[must_use]
    pub fn payment_open_hash(&self) -> Option<PayloadHash> {
        Some(self.leg_open_hash(self.payment()?))
    }

    /// Returns the hash that authorizes `leg`'s payment open.
    ///
    /// Takes the leg rather than reading it back off `self`, so a caller
    /// that already holds one is not handed an `Option` whose `None` its
    /// own binding has already ruled out.
    fn leg_open_hash(&self, leg: &PaymentLeg) -> PayloadHash {
        Tx::open_hash(
            self.network,
            &leg.funding,
            &Terms::work_payment(leg.terms.clone()),
        )
    }

    /// Returns the executable bond open, once both parties have signed
    /// it.
    ///
    /// Maker is the provider: tag-4 terms name the stake funder first,
    /// and the transaction's two authorizations are in that order.
    #[must_use]
    pub fn bond_open(&self) -> Option<Tx> {
        let SetupStake::Bonded {
            funding,
            terms,
            provider_auth,
            ..
        } = &self.stake
        else {
            return None;
        };
        let payment = self.payment()?;
        Some(Tx::open(
            funding.clone(),
            Terms::work_stake_bond(terms.as_ref().clone()),
            provider_auth.as_ref().clone(),
            payment.client_bond_auth.clone()?,
        ))
    }

    /// Returns the executable payment open, once both parties have
    /// signed it.
    ///
    /// Maker is the client: the payment parties are the bond's
    /// mirrored, so the client funds and signs first.
    #[must_use]
    pub fn payment_open(&self) -> Option<Tx> {
        let SetupStage::Complete(payment, provider_auth) = &self.stage else {
            return None;
        };
        Some(Tx::open(
            payment.funding.clone(),
            Terms::work_payment(payment.terms.clone()),
            payment.client_auth.clone(),
            (**provider_auth).clone(),
        ))
    }

    /// Checks the signatures and funding bindings carried by this revision.
    pub fn check<V: SigVerifier>(&self, verifier: &V) -> Result<(), SetupBundleError> {
        let provider = self.provider();
        let client = self.client();
        check_funding_disjoint(self.bond_funding(), self.payment_funding())?;
        if let SetupStake::Bonded {
            funding,
            terms,
            provider_auth,
            ..
        } = &self.stake
        {
            let hash = Tx::open_hash(
                self.network,
                funding,
                &Terms::work_stake_bond(terms.as_ref().clone()),
            );
            if !verify_party(verifier, provider_auth, provider, hash) {
                return Err(SetupBundleError::BadAuthorization {
                    slot: "bond open",
                    party: "the provider",
                });
            }
            if let Some(auth) = self
                .payment()
                .and_then(|payment| payment.client_bond_auth.as_ref())
                && !verify_party(verifier, auth, client, hash)
            {
                return Err(SetupBundleError::BadAuthorization {
                    slot: "bond open",
                    party: "the client",
                });
            }
        }

        let Some(payment) = self.payment() else {
            return Ok(());
        };
        self.check_payment_terms(&payment.terms, payment.client_bond_auth.is_some())?;
        let payment_hash = self.leg_open_hash(payment);
        if !verify_party(verifier, &payment.client_auth, client, payment_hash) {
            return Err(SetupBundleError::BadAuthorization {
                slot: "payment open",
                party: "the client",
            });
        }
        if let Some(provider_auth) = self.provider_payment_auth() {
            self.check_provider_payment_authority(provider_auth)?;
            if !verify_party(verifier, provider_auth, provider, payment_hash) {
                return Err(SetupBundleError::BadAuthorization {
                    slot: "payment open",
                    party: "the provider",
                });
            }
        }
        Ok(())
    }

    fn check_provider_payment_authority(&self, auth: &PartyAuth) -> Result<(), SetupBundleError> {
        if let Some((bond, evidence)) = self.bond_parameters()
            && !auth.is_owner()
            && !bond.lease_scope().is_some_and(|scope| {
                bond.timeout
                    .get()
                    .checked_add(evidence)
                    .is_some_and(|cutoff| {
                        scope.covers(bond.max_job_price, BlockHeight::new(cutoff))
                    })
            })
        {
            return Err(SetupBundleError::BondLeaseRequiresOwner);
        }
        Ok(())
    }

    fn check_payment_terms(
        &self,
        terms: &WorkPaymentTerms,
        has_bond_auth: bool,
    ) -> Result<(), SetupBundleError> {
        if has_bond_auth != self.bond_terms().is_some() {
            return Err(SetupBundleError::BondAuthorizationMismatch);
        }
        match &self.stake {
            SetupStake::Bonded {
                funding,
                terms: bond,
                evidence_blocks,
                ..
            } => check_payment_over_bond(funding, bond, *evidence_blocks, terms),
            SetupStake::Unbonded { .. } if terms.stake == self.payment_stake() => Ok(()),
            SetupStake::Unbonded { .. } => Err(SetupBundleError::UnbondedTermsMismatch),
        }
    }

    /// Checks that `self` is the next revision of `previous`, changing
    /// nothing `previous` fixed.
    ///
    /// This is what makes a bundle a conversation rather than a
    /// suggestion. The comparison is over the encoding of the shared
    /// prefix, so a field silently retyped or reordered is a
    /// disagreement and not a coincidence.
    ///
    /// A replayed stale revision fails on the revision number; an
    /// altered body fails on the prefix; and a bundle that skips a
    /// revision fails on the number too, so no endpoint can be handed a
    /// complete setup it never took part in.
    ///
    /// # Errors
    ///
    /// [`SetupBundleError::NotTheNextRevision`] and
    /// [`SetupBundleError::Rewritten`].
    pub fn check_extends(&self, previous: &Self) -> Result<(), SetupBundleError> {
        let expected = previous.revision().saturating_add(1);
        if self.revision() != expected {
            return Err(SetupBundleError::NotTheNextRevision {
                expected,
                actual: self.revision(),
            });
        }
        // Both encodings are `version || revision || body`. The version
        // byte is written by `encode` and is the same constant on both
        // sides, and the revision byte is the one that legally differs
        // and has just been checked — so the body is what is left to
        // compare.
        const HEAD: usize = 2;
        let held = previous.encode();
        let arrived = self.encode();
        if !arrived[HEAD..].starts_with(&held[HEAD..]) {
            return Err(SetupBundleError::Rewritten);
        }
        Ok(())
    }

    /// Returns the canonical bytes of this revision.
    ///
    /// The nested bodies are the kernel's own encodings, so the bytes a
    /// party hashes here contain the bytes it will sign and submit.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![FORMAT_VERSION, self.revision()];
        out.extend_from_slice(&self.initial_bytes());
        if let Some(payment) = self.payment() {
            if let Some(auth) = &payment.client_bond_auth {
                push(&mut out, auth);
            }
            push(&mut out, &payment.funding);
            push(&mut out, &Terms::work_payment(payment.terms.clone()));
            push(&mut out, &payment.client_auth);
        }
        if let Some(provider_auth) = self.provider_payment_auth() {
            push(&mut out, provider_auth);
        }
        out
    }

    fn initial_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push(&mut out, &self.network);
        match &self.stake {
            SetupStake::Bonded {
                funding,
                terms,
                evidence_blocks,
                provider_auth,
            } => {
                out.push(1);
                push(&mut out, funding);
                push(&mut out, &Terms::work_stake_bond(terms.as_ref().clone()));
                out.extend_from_slice(&evidence_blocks.to_be_bytes());
                push(&mut out, provider_auth.as_ref());
            }
            SetupStake::Unbonded {
                parties,
                horizon,
                nonce,
            } => {
                out.push(0);
                push(&mut out, parties);
                push(&mut out, horizon);
                out.extend_from_slice(nonce.as_bytes());
            }
        }
        out
    }

    /// Reads one revision from its canonical bytes.
    ///
    /// Exact: trailing bytes are refused rather than ignored, because
    /// the digest an endpoint records covers every byte it was handed.
    ///
    /// # Errors
    ///
    /// [`SetupBundleError::UnknownFormatVersion`],
    /// [`SetupBundleError::UnknownRevision`],
    /// [`SetupBundleError::Malformed`],
    /// [`SetupBundleError::WrongTermsShape`], and the structural errors
    /// the revision's own constructor raises.
    pub fn decode(bytes: &[u8]) -> Result<Self, SetupBundleError> {
        let mut cursor = hellas_kernel::Cursor::new(bytes);
        match cursor.byte().ok_or(SetupBundleError::Malformed)? {
            FORMAT_VERSION => {}
            actual => return Err(SetupBundleError::UnknownFormatVersion { actual }),
        }
        let revision = cursor.byte().ok_or(SetupBundleError::Malformed)?;
        if !matches!(revision, 1..=3) {
            return Err(SetupBundleError::UnknownRevision { actual: revision });
        }

        let network = cursor.network().ok_or(SetupBundleError::Malformed)?;
        let proposal = match cursor.byte().ok_or(SetupBundleError::Malformed)? {
            1 => {
                let funding: Funding = cursor.field().ok_or(SetupBundleError::Malformed)?;
                let terms = match cursor
                    .field::<Terms>()
                    .ok_or(SetupBundleError::Malformed)?
                    .profile()
                {
                    TermsProfile::WorkStakeBond(terms) => terms.clone(),
                    _ => {
                        return Err(SetupBundleError::WrongTermsShape {
                            slot: "bond",
                            expected: "work-stake bond",
                        });
                    }
                };
                let evidence_blocks = cursor.u64().ok_or(SetupBundleError::Malformed)?;
                let auth: PartyAuth = cursor.field().ok_or(SetupBundleError::Malformed)?;
                Self::propose_bond(network, funding, terms, evidence_blocks, auth)?
            }
            0 => Self::propose_unbonded(
                network,
                cursor.field().ok_or(SetupBundleError::Malformed)?,
                cursor.field().ok_or(SetupBundleError::Malformed)?,
                Digest::from_bytes(cursor.array().ok_or(SetupBundleError::Malformed)?),
            ),
            _ => return Err(SetupBundleError::Malformed),
        };
        let bundle = if revision == 1 {
            proposal
        } else {
            let client_bond_auth = if proposal.bond_terms().is_some() {
                Some(
                    cursor
                        .field::<PartyAuth>()
                        .ok_or(SetupBundleError::Malformed)?,
                )
            } else {
                None
            };
            let payment_funding: Funding = cursor.field().ok_or(SetupBundleError::Malformed)?;
            let payment_terms = match cursor
                .field::<Terms>()
                .ok_or(SetupBundleError::Malformed)?
                .profile()
            {
                TermsProfile::WorkPayment(terms) => terms.clone(),
                _ => {
                    return Err(SetupBundleError::WrongTermsShape {
                        slot: "payment",
                        expected: "work-payment",
                    });
                }
            };
            let client_payment_auth: PartyAuth =
                cursor.field().ok_or(SetupBundleError::Malformed)?;
            let proposed = proposal.propose_payment(
                client_bond_auth,
                payment_funding,
                payment_terms,
                client_payment_auth,
            )?;
            if revision == 2 {
                proposed
            } else {
                proposed.countersign_payment(cursor.field().ok_or(SetupBundleError::Malformed)?)?
            }
        };

        if cursor.is_empty() {
            Ok(bundle)
        } else {
            Err(SetupBundleError::Malformed)
        }
    }

    /// Returns the digest of this exact revision.
    ///
    /// Streamed, because a bundle carries two fundings, two terms
    /// bodies, and up to four authorizations — a `WebAuthn` assertion
    /// alone can be kilobytes — and the single-chunk hasher panics
    /// rather than errors past its limit.
    #[must_use]
    pub fn digest(&self) -> Digest {
        let mut hasher = XetFileHasher::new();
        hasher.update(SETUP_BUNDLE);
        hasher.update(&self.encode());
        hasher.finalize()
    }
}

/// Checks that the payment terms are over exactly this bundle's bond.
///
/// Two checks, not one. The embedded witness is what the payment's own
/// terms hash covers; the derived edge id is what the kernel will look
/// the bond up by, and it is a function of the *funding* as well as the
/// terms. Equal witnesses with different funding are two different
/// bonds, and only the second check sees that.
fn check_payment_over_bond(
    bond_funding: &Funding,
    bond_terms: &WorkStakeBondTerms,
    evidence_blocks: u64,
    payment_terms: &WorkPaymentTerms,
) -> Result<(), SetupBundleError> {
    let WorkPaymentStake::Bonded {
        bond_edge: named,
        bond_terms: witness,
        evidence_blocks: margin,
    } = &payment_terms.stake
    else {
        return Err(SetupBundleError::BondWitnessMismatch);
    };
    if *margin != evidence_blocks {
        return Err(SetupBundleError::EvidenceWindowMismatch);
    }
    if witness != bond_terms {
        return Err(SetupBundleError::BondWitnessMismatch);
    }
    let derived = Tx::edge_id_of(bond_funding, &Terms::work_stake_bond(bond_terms.clone()));
    if *named != derived {
        return Err(SetupBundleError::BondEdgeMismatch {
            named: *named,
            derived,
        });
    }
    Ok(())
}

/// Checks that no coin funds two inputs of this setup.
///
/// Across both openings and both sides of each: a coin spent by the bond
/// cannot also fund the payment, and the kernel would refuse the second
/// transaction after all four signatures had been exchanged.
fn check_funding_disjoint(
    bond: Option<&Funding>,
    payment: Option<&Funding>,
) -> Result<(), SetupBundleError> {
    let mut seen = std::collections::BTreeSet::new();
    for funding in bond.into_iter().chain(payment) {
        for coin in funding.maker().iter().chain(funding.taker().iter()) {
            if !seen.insert(*coin) {
                return Err(SetupBundleError::DuplicateFunding { coin: *coin });
            }
        }
    }
    Ok(())
}

fn push<E: hellas_kernel::Encode>(out: &mut Vec<u8>, value: &E) {
    out.extend_from_slice(&crate::model::work::encode_kernel(value));
}
