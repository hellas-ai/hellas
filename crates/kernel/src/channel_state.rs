//! Canonical bilateral contest record and its height-derived turn status.
use crate::{
    Authority, BlockHeight, ChannelTerms, Decode, DecodeError, EdgeId, EdgeValues, Encode,
    InvalidMoveReason as M, InvalidProofReason as K, InvalidProofReason, List, MAX_EDGE_OUTPUTS,
    NetworkId, PartyAuth, PayloadHash, Payout, Side, SigVerifier, StartId, TermsHash, Validity,
    Writer,
    canonical::channel_digest as digest,
    canonical::{decode_envelope, decode_field, encode_envelope, tag},
    channel::fields,
    channel_job::WorkViolation,
    verify_party,
};
/// Move that created the contest.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum StartKind {
    /// A party claimed its own debt.
    By(Side),
    /// Permissionless expiry start.
    Expiry,
    /// First accepted evidence started the contest.
    Evidence,
}
impl StartKind {
    const fn tag(self) -> u8 {
        match self {
            Self::By(Side::A) => 0,
            Self::By(Side::B) => 1,
            Self::Expiry => 2,
            Self::Evidence => 3,
        }
    }
}
/// Status derived at the including block.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum TurnStatus {
    /// Statement or concession is recorded.
    Spoke,
    /// The mover may still speak.
    Open,
    /// The turn reached its deadline without an answer.
    Defaulted,
}
/// One record per live contest. Only the first move sets its clock.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub struct ChannelRecord {
    /// Edge in this registry slot.
    pub edge: EdgeId,
    /// Identity bound to the first move's inclusion height.
    pub start_id: StartId,
    /// Finalized height of the first move.
    pub start_height: u64,
    /// Cause of the first record.
    pub kind: StartKind,
    /// Own debt claimed by a signed opener.
    pub claim: u64,
    /// Proven debt floors, in side order.
    pub lanes: [u64; 2],
    /// Whether each side has spoken.
    pub spoke: [bool; 2],
    /// Whether a violation has been proved against each side.
    pub slashed: [bool; 2],
    /// Recorded owner exits.
    pub exit: [bool; 2],
}
impl ChannelRecord {
    pub(crate) fn new(
        network: NetworkId,
        edge: EdgeId,
        th: TermsHash,
        kind: StartKind,
        cause: PayloadHash,
        now: BlockHeight,
    ) -> Self {
        let start_height = now.get();

        Self {
            edge,
            start_id: StartId::derive(network, edge, th, kind, cause, now),
            start_height,
            kind,
            claim: 0,
            lanes: [0; 2],
            spoke: [false; 2],
            slashed: [false; 2],
            exit: [false; 2],
        }
    }

    /// Turn under the height committed when the record was created.
    #[must_use]
    pub const fn turn(&self, side: Side, now: BlockHeight, response: u64) -> TurnStatus {
        if *side.get(&self.spoke) {
            TurnStatus::Spoke
        } else if now.get().saturating_sub(self.start_height) < response {
            TurnStatus::Open
        } else {
            TurnStatus::Defaulted
        }
    }
}
impl Encode for ChannelRecord {
    const MAX_ENCODED_SIZE: usize = 101;
    fn encoded_size(&self) -> usize {
        Self::MAX_ENCODED_SIZE
    }
    fn encode_to<W: Writer + ?Sized>(&self, w: &mut W) {
        encode_envelope(w, tag::CHANNEL_RECORD);
        1u8.encode_to(w);
        self.edge.encode_to(w);
        self.start_id.encode_to(w);
        self.start_height.encode_to(w);
        self.kind.tag().encode_to(w);
        self.claim.encode_to(w);
        self.lanes.encode_to(w);
        let pair = |v: [bool; 2]| u8::from(v[0]) | (u8::from(v[1]) << 1);
        (pair(self.spoke) | (pair(self.slashed) << 2) | (pair(self.exit) << 4)).encode_to(w);
    }
}
impl Decode for ChannelRecord {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut n = decode_envelope(buf, tag::CHANNEL_RECORD)?;
        if decode_field::<u8>(buf, &mut n)? != 1 {
            return Err(DecodeError::NonCanonical {
                field: "channel_record_version",
            });
        }
        let edge = decode_field(buf, &mut n)?;
        let start_id = decode_field(buf, &mut n)?;
        let start_height = decode_field(buf, &mut n)?;
        let kind = match decode_field::<u8>(buf, &mut n)? {
            0 => StartKind::By(Side::A),
            1 => StartKind::By(Side::B),
            2 => StartKind::Expiry,
            3 => StartKind::Evidence,
            tag => return Err(DecodeError::InvalidTag { tag }),
        };
        let claim = decode_field(buf, &mut n)?;
        let lanes: [u64; 2] = decode_field(buf, &mut n)?;
        let flags = decode_field::<u8>(buf, &mut n)?;
        let pair = |bits: u8| [bits & 1 != 0, bits & 2 != 0];
        let spoke = pair(flags);
        let slashed = pair(flags >> 2);
        let invalid = match kind {
            StartKind::By(x) => !*x.get(&spoke) || *x.get(&lanes) < claim,
            StartKind::Expiry => claim != 0,
            StartKind::Evidence => claim != 0 || slashed == [false; 2],
        };
        if flags >= 64 || invalid {
            return Err(DecodeError::NonCanonical {
                field: "channel_record",
            });
        }
        Ok((
            Self {
                edge,
                start_id,
                start_height,
                kind,
                claim,
                lanes,
                spoke,
                slashed,
                exit: pair(flags >> 4),
            },
            n,
        ))
    }
}

impl StartId {
    /// Binds the first accepted move to its finalized height and edge.
    #[must_use]
    pub fn derive(
        network: NetworkId,
        edge: EdgeId,
        th: TermsHash,
        kind: StartKind,
        cause: PayloadHash,
        height: BlockHeight,
    ) -> Self {
        Self::from_bytes(
            digest(b"hellas.channel.start-id.v1", network, edge, th, |h| {
                kind.tag().encode_to(h);
                cause.encode_to(h);
                height.get().encode_to(h);
            })
            .to_bytes(),
        )
    }
}
/// Cumulative debt authorized only by its payer.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub struct LaneCert {
    /// Edge containing the lane.
    pub edge: EdgeId,
    /// Policy commitment.
    pub terms_hash: TermsHash,
    /// Side that owes the amount.
    pub payer: Side,
    /// Total authorized debt, including earlier transfers.
    pub cumulative: u64,
}
fields!(LaneCert {
    edge: EdgeId,
    terms_hash: TermsHash,
    payer: Side,
    cumulative: u64
});
impl LaneCert {
    /// Payload the payer signs.
    #[must_use]
    pub fn digest(&self, network: NetworkId) -> PayloadHash {
        digest(
            b"hellas.channel.lane-cert.v1",
            network,
            self.edge,
            self.terms_hash,
            |h| {
                self.payer.encode_to(h);
                self.cumulative.encode_to(h);
            },
        )
    }
}
/// Authenticated cumulative debt.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub struct SignedLane {
    /// Statement of the debt.
    pub cert: LaneCert,
    /// Payer's witness.
    pub auth: PartyAuth,
}
fields!(SignedLane {
    cert: LaneCert,
    auth: PartyAuth
});
/// Commitment used when a start carries no incoming certificate.
#[must_use]
pub fn absent_lane_digest(
    network: NetworkId,
    edge: EdgeId,
    th: TermsHash,
    payer: Side,
) -> PayloadHash {
    digest(b"hellas.channel.no-lane-cert.v1", network, edge, th, |h| {
        payer.encode_to(h);
    })
}
/// Hash of a signed start body.
#[must_use]
pub fn start_digest(
    network: NetworkId,
    edge: EdgeId,
    th: TermsHash,
    opener: Side,
    own: u64,
    owed: Option<&LaneCert>,
    validity: Validity,
) -> PayloadHash {
    let owed = owed.map_or_else(
        || absent_lane_digest(network, edge, th, opener.other()),
        |c| c.digest(network),
    );
    digest(b"hellas.channel.start.v1", network, edge, th, |h| {
        opener.encode_to(h);
        own.encode_to(h);
        owed.encode_to(h);
        validity.encode_to(h);
    })
}
/// Hash of a response carrying the counterparty's certificate.
#[must_use]
pub fn respond_digest(
    network: NetworkId,
    edge: EdgeId,
    th: TermsHash,
    id: StartId,
    side: Side,
    cert: &LaneCert,
) -> PayloadHash {
    digest(b"hellas.channel.respond.v1", network, edge, th, |h| {
        id.encode_to(h);
        side.encode_to(h);
        cert.digest(network).encode_to(h);
    })
}
/// Hash of an on-time concession.
#[must_use]
pub fn concede_digest(
    network: NetworkId,
    edge: EdgeId,
    th: TermsHash,
    id: StartId,
    side: Side,
) -> PayloadHash {
    digest(b"hellas.channel.concede.v1", network, edge, th, |h| {
        id.encode_to(h);
        side.encode_to(h);
    })
}
/// Hash of an owner exit.
#[must_use]
pub fn exit_digest(
    network: NetworkId,
    edge: EdgeId,
    th: TermsHash,
    id: StartId,
    side: Side,
) -> PayloadHash {
    digest(b"hellas.channel.exit.v1", network, edge, th, |h| {
        id.encode_to(h);
        side.encode_to(h);
    })
}
/// Cooperative close body. Each side signs its slot's consent over this digest.
#[must_use]
pub fn agreed_digest(
    network: NetworkId,
    edge: EdgeId,
    th: TermsHash,
    contest: PayloadHash,
    lanes: [u64; 2],
    validity: Validity,
) -> PayloadHash {
    digest(b"hellas.channel.agreed.v1", network, edge, th, |h| {
        contest.encode_to(h);
        lanes.encode_to(h);
        validity.encode_to(h);
    })
}

/// Commitment to all settlement-relevant facts at the including height.
#[must_use]
pub fn contest_digest(
    network: NetworkId,
    edge: EdgeId,
    th: TermsHash,
    record: Option<&ChannelRecord>,
    now: BlockHeight,
    response: u64,
) -> PayloadHash {
    let Some(r) = record else {
        return digest(b"hellas.channel.no-contest.v1", network, edge, th, |_| {});
    };
    digest(b"hellas.channel.contest.v1", network, edge, th, |h| {
        r.start_id.encode_to(h);
        r.start_height.encode_to(h);
        r.kind.tag().encode_to(h);
        r.claim.encode_to(h);
        r.lanes.encode_to(h);
        for side in Side::ALL {
            (r.turn(side, now, response) as u8).encode_to(h);
        }
        for flag in r.slashed.into_iter().chain(r.exit) {
            u8::from(flag).encode_to(h);
        }
    })
}

crate::canonical::tagged_codec! {
/// Registry transition requested by a channel transaction.
#[allow(
    clippy::large_enum_variant,
    reason = "consensus witnesses are bounded and stored inline in the allocation-free kernel"
)]
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub enum ChannelAction, envelope = None::<u8>; {
    /// Open the contest with a statement of both lanes.
    0 => Start {
        /// Side claiming its debt.
        opener: Side,
        /// Debt the opener admits.
        own: u64,
        /// Highest incoming certificate presented.
        owed: Option<SignedLane>,
        /// Inclusive signed height interval.
        validity: Validity,
        /// Witness from the moving side.
        auth: PartyAuth,
    },
    /// Start without a statement at or after the horizon.
    1 => Expire,
    /// Raise the opposite lane and discharge this side's turn.
    2 => Respond {
        /// Record identity.
        start_id: StartId,
        /// Side making the statement.
        side: Side,
        /// Payer's certificate raising the floor.
        cert: SignedLane,
        /// Witness from the moving side.
        auth: PartyAuth,
    },
    /// Discharge this side's turn without raising a lane.
    3 => Concede {
        /// Record identity.
        start_id: StartId,
        /// Side making the statement.
        side: Side,
        /// Witness from the moving side.
        auth: PartyAuth,
    },
    /// Strip the delegation from the owner's payout.
    4 => Exit {
        /// Record identity.
        start_id: StartId,
        /// Side making the statement.
        side: Side,
        /// Witness from the moving side.
        auth: PartyAuth,
    },
    /// Record a first covered violation against a worker.
    5 => Violate {
        /// Accused worker.
        against: Side,
        /// Authenticated evidence.
        evidence: WorkViolation,
    },
}
}

impl ChannelAction {
    /// Applies one signed statement or expiry to the supplied finalized record.
    ///
    /// # Errors
    /// Returns the first timing, binding or signature rejection for this action.
    pub fn next_record<V: SigVerifier + ?Sized>(
        &self,
        network: NetworkId,
        edge: EdgeId,
        terms: &ChannelTerms,
        now: BlockHeight,
        current: Option<ChannelRecord>,
        verifier: &V,
    ) -> Result<ChannelRecord, M> {
        Contest {
            input: edge,
            th: terms.hash(),
            terms,
            network,
            now,
            verifier,
        }
        .advance(current, self)
    }
}
struct Contest<'a, V: ?Sized> {
    input: EdgeId,
    th: TermsHash,
    terms: &'a ChannelTerms,
    network: NetworkId,
    now: BlockHeight,
    verifier: &'a V,
}
impl<V: SigVerifier + ?Sized> Contest<'_, V> {
    fn new_record(&self, kind: StartKind, cause: PayloadHash) -> Result<ChannelRecord, M> {
        let t = self.terms.timing;
        self.now
            .get()
            .checked_add(t.response.max(t.evidence))
            .ok_or(M::DeadlineOverflow)?;
        Ok(ChannelRecord::new(
            self.network,
            self.input,
            self.th,
            kind,
            cause,
            self.now,
        ))
    }
    fn certificate(&self, signed: &SignedLane, payer: Side) -> Result<u64, M> {
        let cert = &signed.cert;
        if cert.edge != self.input || cert.terms_hash != self.th || cert.payer != payer {
            return Err(M::CertificateNotBound);
        }
        if cert.cumulative > payer.get(&self.terms.side).cap {
            return Err(M::CertificateOverCapacity);
        }
        if !verify_party(
            self.verifier,
            &signed.auth,
            self.terms.parties.get(payer),
            cert.digest(self.network),
        ) {
            return Err(M::BadCertificateSignature);
        }
        Ok(cert.cumulative)
    }
    fn statement(&self, side: Side, auth: &PartyAuth, body: PayloadHash) -> Result<(), M> {
        let party = self.terms.parties.get(side);
        // With identical keys only Owner is canonical on an exit-bearing statement.
        // Relabelling its witness can never preserve signature validity and change exit.
        if (party.owner() == party.signer() && !auth.is_owner())
            || !verify_party(self.verifier, auth, party, body)
        {
            return Err(M::BadSignature);
        }
        Ok(())
    }
    fn advance(
        &self,
        current: Option<ChannelRecord>,
        action: &ChannelAction,
    ) -> Result<ChannelRecord, M> {
        let net = self.network;
        let edge = self.input;
        let th = self.th;
        match action {
            ChannelAction::Start {
                opener,
                own,
                owed,
                validity,
                auth,
            } => self.start(current, *opener, *own, owed.as_ref(), *validity, auth),
            ChannelAction::Expire => {
                if current.is_some() {
                    return Err(M::RecordExists);
                }
                if self.now < self.terms.horizon {
                    return Err(M::HorizonNotReached);
                }
                self.new_record(StartKind::Expiry, PayloadHash::default())
            }
            ChannelAction::Respond {
                start_id,
                side,
                cert,
                auth,
            } => {
                let mut r = self.open_turn(current, *start_id, *side)?;
                let payer = side.other();
                let value = self.certificate(cert, payer)?;
                if value <= *payer.get(&r.lanes) {
                    return Err(M::CertificateNotIncreasing);
                }
                self.statement(
                    *side,
                    auth,
                    respond_digest(net, edge, th, *start_id, *side, &cert.cert),
                )?;
                *payer.get_mut(&mut r.lanes) = value;
                *side.get_mut(&mut r.spoke) = true;
                *side.get_mut(&mut r.exit) |= auth.is_owner();
                Ok(r)
            }
            ChannelAction::Concede {
                start_id,
                side,
                auth,
            } => {
                let mut r = self.open_turn(current, *start_id, *side)?;
                self.statement(*side, auth, concede_digest(net, edge, th, *start_id, *side))?;
                *side.get_mut(&mut r.spoke) = true;
                *side.get_mut(&mut r.exit) |= auth.is_owner();
                Ok(r)
            }
            ChannelAction::Exit {
                start_id,
                side,
                auth,
            } => {
                let mut r = matching(current, *start_id)?;
                if *side.get(&r.exit) {
                    return Err(M::AlreadyExited);
                }
                if !auth.is_owner() {
                    return Err(M::BadSignature);
                }
                self.statement(*side, auth, exit_digest(net, edge, th, *start_id, *side))?;
                *side.get_mut(&mut r.exit) = true;
                Ok(r)
            }
            ChannelAction::Violate { against, evidence } => {
                self.violate(current, *against, evidence)
            }
        }
    }
    fn start(
        &self,
        current: Option<ChannelRecord>,
        opener: Side,
        own: u64,
        owed: Option<&SignedLane>,
        validity: crate::Validity,
        auth: &PartyAuth,
    ) -> Result<ChannelRecord, M> {
        let net = self.network;
        let edge = self.input;
        let th = self.th;
        if current.is_some() {
            return Err(M::RecordExists);
        }
        if !validity.contains(self.now) {
            return Err(M::OutsideValidityWindow);
        }
        if own > opener.get(&self.terms.side).cap {
            return Err(M::ClaimOverCap);
        }
        let debt = owed
            .map(|c| self.certificate(c, opener.other()))
            .transpose()?
            .unwrap_or(0);
        let cause = start_digest(net, edge, th, opener, own, owed.map(|s| &s.cert), validity);
        self.statement(opener, auth, cause)?;
        let mut r = self.new_record(StartKind::By(opener), cause)?;
        r.claim = own;
        *opener.get_mut(&mut r.lanes) = own;
        *opener.other().get_mut(&mut r.lanes) = debt;
        *opener.get_mut(&mut r.spoke) = true;
        *opener.get_mut(&mut r.exit) = auth.is_owner();
        Ok(r)
    }
    fn violate(
        &self,
        current: Option<ChannelRecord>,
        against: Side,
        evidence: &WorkViolation,
    ) -> Result<ChannelRecord, M> {
        let net = self.network;
        let edge = self.input;
        let th = self.th;
        let t = *against.get(&self.terms.side);
        if current.is_some_and(|r| *against.get(&r.slashed)) {
            return Err(M::AlreadySlashed);
        }
        let job = &evidence.authorization;
        let anchor = job.anchor.height;
        let start = current.map_or_else(|| self.now.get(), |r| r.start_height);
        if t.penalty.violation == 0
            || job.worker != against
            || job.price == 0
            || job.price > t.job_price_max
            || anchor > self.now
            || anchor.get() >= start
            || self
                .terms
                .timing
                .deadlines(anchor, self.terms.horizon)
                .is_none()
        {
            return Err(M::UncoveredJob);
        }
        evidence
            .verify(
                self.verifier,
                net,
                crate::channel_id(net, edge, self.th),
                self.terms.parties,
            )
            .map_err(|e| {
                if e == K::BadSignature {
                    M::BadSignature
                } else {
                    M::InvalidViolation
                }
            })?;
        let mut r = if let Some(r) = current {
            r
        } else {
            let cause = violation_cause(net, edge, th, against, evidence);
            self.new_record(StartKind::Evidence, cause)?
        };
        *against.get_mut(&mut r.slashed) = true;
        Ok(r)
    }
    fn open_turn(
        &self,
        current: Option<ChannelRecord>,
        id: StartId,
        side: Side,
    ) -> Result<ChannelRecord, M> {
        let r = matching(current, id)?;
        if r.turn(side, self.now, self.terms.timing.response) != TurnStatus::Open {
            return Err(M::TurnClosed);
        }
        Ok(r)
    }
}
fn matching(current: Option<ChannelRecord>, id: StartId) -> Result<ChannelRecord, M> {
    let r = current.ok_or(M::NoRecord)?;
    if r.start_id != id {
        return Err(M::StartIdMismatch);
    }
    Ok(r)
}

/// Exact outputs for either paid close. Pass the two witness authorities for an
/// agreed close or no authorities for a contested close.
///
/// # Errors
/// Returns the exact invalid lane or settlement arithmetic reason.
pub fn settle(
    terms: &ChannelTerms,
    values: EdgeValues,
    record: Option<&ChannelRecord>,
    now: BlockHeight,
    lanes: [u64; 2],
    auth: Option<[Authority; 2]>,
) -> Result<List<Payout, MAX_EDGE_OUTPUTS>, InvalidProofReason> {
    struct SideSettlement {
        keep: u64,
        award: u64,
        remainder: u64,
        exit: bool,
    }

    use InvalidProofReason::{LaneOutOfRange, PayoutOverCapacity};
    let fee = values
        .close_fees()
        .charge(crate::Cost::new(1, 6, if auth.is_some() { 2 } else { 0 }))
        .ok_or(PayoutOverCapacity)?;
    let refund = values
        .reserve()
        .checked_sub(fee)
        .ok_or(PayoutOverCapacity)?;
    let assess = |side: Side| -> Result<SideSettlement, InvalidProofReason> {
        let t = *side.get(&terms.side);
        let floor = record.map_or(0, |r| *side.get(&r.lanes));
        if *side.get(&lanes) < floor || *side.get(&lanes) > t.cap {
            return Err(LaneOutOfRange);
        }
        let mut left = t.deposit;
        if let Some(r) = record {
            if *side.get(&r.slashed) {
                left = left.saturating_sub(t.penalty.violation);
            }
            if r.kind == StartKind::By(side) && floor > r.claim {
                left = left.saturating_sub(t.penalty.understate);
            }
            if r.turn(side, now, terms.timing.response) == TurnStatus::Defaulted {
                left = left.saturating_sub(t.penalty.miss);
            }
        }
        let lost = t.deposit - left;
        let award = lost.min(t.route.award);
        Ok(SideSettlement {
            keep: (t.cap - *side.get(&lanes))
                .checked_add(left)
                .ok_or(PayoutOverCapacity)?,
            award,
            remainder: lost - award,
            exit: record.is_some_and(|r| *side.get(&r.exit))
                || auth.is_some_and(|a| *side.get(&a) == Authority::Owner),
        })
    };
    let settled = [assess(Side::A)?, assess(Side::B)?];
    let mut outputs = [Payout::default(); MAX_EDGE_OUTPUTS];
    let mut n = 0;
    for side in Side::ALL {
        let my = side.get(&settled);
        let other = side.other();
        let pay = my
            .keep
            .checked_add(*other.get(&lanes))
            .and_then(|v| v.checked_add(other.get(&settled).award))
            .and_then(|v| v.checked_add(if side == terms.fee_payer { refund } else { 0 }))
            .ok_or(PayoutOverCapacity)?;
        if pay > 0 {
            *outputs.get_mut(n).ok_or(PayoutOverCapacity)? =
                terms.parties.get(side).payout(pay, my.exit);
            n += 1;
        }
    }
    for side in Side::ALL {
        let remainder = side.get(&settled).remainder;
        if remainder > 0 {
            *outputs.get_mut(n).ok_or(PayoutOverCapacity)? = side
                .get(&terms.side)
                .route
                .remainder
                .ok_or(PayoutOverCapacity)?
                .payout(remainder);
            n += 1;
        }
    }
    Ok(List::take(outputs, n))
}

#[cfg(all(test, feature = "secp256k1"))]
mod tests {
    use super::*;
    use crate::{
        Authority, ChannelTiming, Parties, PartyKeys, Secp256k1Signer, Secp256k1Verifier, SideTerms,
    };

    #[test]
    #[allow(
        clippy::expect_used,
        reason = "fixtures must construct valid keys and admit the canonical proof"
    )]
    fn aliased_key_concede_requires_owner_and_sets_exit() {
        let signer = Secp256k1Signer::from_secret_scalar([1; 32]).expect("valid scalar");
        let sole = PartyKeys::sole(signer.party_key());
        let channel = ChannelTerms {
            parties: Parties::new(
                sole,
                PartyKeys::sole(crate::Key::from_bytes([2; crate::Key::LENGTH])),
            ),
            horizon: BlockHeight::new(10),
            timing: ChannelTiming {
                admission: 1,
                dispatch: 1,
                delivery: 1,
                grace: 1,
                response: 3,
                evidence: 0,
                filing: 0,
            },
            side: [SideTerms::default(); 2],
            fee_payer: Side::A,
            private_policy_commitment: [0; 32],
        };
        let network = NetworkId::new("aliased-key-test").expect("valid network");
        let input = EdgeId::from_bytes([3; 32]);
        let th = channel.hash();
        let now = BlockHeight::new(2);
        let verifier = Secp256k1Verifier::new();
        let contest = Contest {
            input,
            th,
            terms: &channel,
            network,
            now,
            verifier: &verifier,
        };
        let record = ChannelRecord::new(
            network,
            input,
            th,
            StartKind::Expiry,
            PayloadHash::default(),
            BlockHeight::new(1),
        );
        let start_id = record.start_id;
        let signature = signer.sign(concede_digest(network, input, th, start_id, Side::A));
        let concede = |authority| {
            contest.advance(
                Some(record),
                &ChannelAction::Concede {
                    start_id,
                    side: Side::A,
                    auth: PartyAuth::new(authority, crate::Auth::native(signature)),
                },
            )
        };
        assert_eq!(concede(Authority::Signer), Err(M::BadSignature));
        let after = concede(Authority::Owner).expect("canonical owner consent");
        assert_eq!(after.exit, [true, false]);
        assert_eq!(after.spoke, [true, false]);
    }
}
/// Hash of the evidence that created a contest record.
#[must_use]
pub fn violation_cause(
    network: NetworkId,
    edge: EdgeId,
    th: TermsHash,
    against: Side,
    evidence: &WorkViolation,
) -> PayloadHash {
    digest(VIOLATION_DOMAIN, network, edge, th, |h| {
        against.encode_to(h);
        evidence.encode_to(h);
    })
}
const VIOLATION_DOMAIN: &[u8] = b"hellas.channel.violate.v1";
const _: () = assert!(
    VIOLATION_DOMAIN.len()
        + NetworkId::MAX_ENCODED_SIZE
        + EdgeId::MAX_ENCODED_SIZE
        + TermsHash::MAX_ENCODED_SIZE
        + Side::MAX_ENCODED_SIZE
        + WorkViolation::MAX_ENCODED_SIZE
        < hellas_xet::MIN_CHUNK_SIZE
);
