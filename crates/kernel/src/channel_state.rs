//! Signed statements, registry state and settlement for bilateral paid edges.
use crate::{
    Authority, BlockHeight, ChannelTerms, ChannelTiming, CloseKind, Decode, DecodeError, EdgeId,
    EdgeValues, Encode, InvalidProofReason, List, MAX_EDGE_OUTPUTS, NetworkId, PartyAuth,
    PayloadHash, Payout, RecordFault, RegistryChunk, RegistryChunkId, RegistryNamespace,
    RegistryRecordTag, Side, TermsHash, Validity, Writer,
    canonical::channel_digest as digest,
    canonical::{decode_envelope, decode_field, encode_envelope, tag},
    channel::fields,
};

/// Inclusion-bound contest identity.
#[derive(Debug, Clone, Copy, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StartId([u8; 32]);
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
    /// Canonical identity width.
    pub const LENGTH: usize = 32;
    /// Constructs an identifier from the committed bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    /// Canonical identifier bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}
impl Encode for StartId {
    const MAX_ENCODED_SIZE: usize = 32;
    fn encoded_size(&self) -> usize {
        32
    }
    fn encode_to<W: Writer + ?Sized>(&self, w: &mut W) {
        self.0.encode_to(w);
    }
}
impl Decode for StartId {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let (v, n) = <[u8; 32]>::decode(buf)?;
        Ok((Self(v), n))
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
/// Hash of the evidence that created a contest record.
#[must_use]
pub fn violation_cause(
    network: NetworkId,
    edge: EdgeId,
    th: TermsHash,
    against: Side,
    evidence: &crate::WorkViolation,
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
        + crate::WorkViolation::MAX_ENCODED_SIZE
        < hellas_xet::MIN_CHUNK_SIZE
);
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
/// Hash of a signed raise of the opposite payer's recorded lane.
#[must_use]
pub fn raise_digest(
    network: NetworkId,
    edge: EdgeId,
    th: TermsHash,
    id: StartId,
    side: Side,
    cert: &LaneCert,
) -> PayloadHash {
    digest(b"hellas.channel.raise.v1", network, edge, th, |h| {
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
    /// Whether a strictly higher incoming certificate can still be included.
    #[must_use]
    pub const fn can_raise(&self, now: BlockHeight, response: u64) -> bool {
        now.get().saturating_sub(self.start_height) < response
    }

    /// Whether both the certificate and evidence windows have elapsed.
    #[must_use]
    pub const fn can_settle(&self, now: BlockHeight, timing: ChannelTiming) -> bool {
        let elapsed = now.get().saturating_sub(self.start_height);
        elapsed >= timing.response && elapsed >= timing.evidence
    }

    /// Turn under the height committed when the record was created.
    #[must_use]
    pub const fn turn(&self, side: Side, now: BlockHeight, response: u64) -> TurnStatus {
        if *side.get(&self.spoke) {
            TurnStatus::Spoke
        } else if self.can_raise(now, response) {
            TurnStatus::Open
        } else {
            TurnStatus::Defaulted
        }
    }
    /// Packs the record into its sole registry chunk.
    #[must_use]
    pub fn to_chunk(&self) -> Option<RegistryChunk> {
        let mut data = [0u8; Self::MAX_ENCODED_SIZE];
        self.write_to(&mut data);
        RegistryChunk::split(
            RegistryNamespace::Channel,
            RegistryRecordTag::ChannelRecord,
            &data,
            0,
        )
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
/// Derives the only registry slot touched by a channel.
#[must_use]
pub fn channel_record_slot(network: NetworkId, edge: EdgeId) -> RegistryChunkId {
    RegistryChunkId::derive(network, RegistryNamespace::Channel, edge.to_bytes(), 0)
}
/// Parses a finalized registry read and verifies the slot's identity.
///
/// # Errors
/// Returns a distinct malformed-chunk, malformed-record or wrong-edge fault.
pub fn parse_channel_record(
    chunk: Option<RegistryChunk>,
    edge: EdgeId,
) -> Result<Option<ChannelRecord>, RecordFault> {
    let Some(chunk) = chunk else { return Ok(None) };
    if chunk.namespace() != RegistryNamespace::Channel
        || chunk.record_tag() != RegistryRecordTag::ChannelRecord
        || chunk.chunk_count() != 1
        || chunk.chunk_index() != 0
        || usize::from(chunk.value_len()) != ChannelRecord::MAX_ENCODED_SIZE
    {
        return Err(RecordFault::Shape);
    }
    let record = ChannelRecord::decode_exact(chunk.data()).map_err(|_| RecordFault::Body)?;
    if record.edge != edge {
        return Err(RecordFault::Edge);
    }
    Ok(Some(record))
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
    let close = if auth.is_some() {
        CloseKind::Agreed
    } else {
        CloseKind::Contested
    };
    let fee = values
        .close_fees()
        .charge(close.close_cost(MAX_EDGE_OUTPUTS))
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
const _: () = assert!(ChannelRecord::MAX_ENCODED_SIZE <= crate::REGISTRY_CHUNK_DATA_CAPACITY);
