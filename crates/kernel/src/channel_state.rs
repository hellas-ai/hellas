//! Canonical bilateral contest record and its height-derived turn status.
use crate::{
    BlockHeight, Decode, DecodeError, EdgeId, Encode, Side, StartId, Writer,
    canonical::{decode_envelope, decode_field, encode_envelope, tag},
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
