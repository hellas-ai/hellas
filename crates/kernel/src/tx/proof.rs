//! Basic and channel close proofs.
use crate::{
    Cost, Decode, DecodeError, Encode, PartyAuth, PayloadHash, Terms, Validity, Writer,
    canonical::tag,
};
/// Committed close policy discriminator.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum CloseKind {
    /// Bilateral Basic close.
    Mutual,
    /// Basic timeout.
    Timeout,
    /// Bilateral paid settlement.
    Agreed,
    /// Mature contest settlement.
    Contested,
}
impl CloseKind {
    /// Every admitted close kind.
    pub const ALL: [Self; 4] = [Self::Mutual, Self::Timeout, Self::Agreed, Self::Contested];
    /// Canonical tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }
    pub(crate) const fn proofs(self) -> u64 {
        match self {
            Self::Mutual | Self::Agreed => 2,
            Self::Timeout => 1,
            Self::Contested => 0,
        }
    }
}
/// Policy under which an edge may be consumed.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub struct CloseKindSet(u8);
impl CloseKindSet {
    pub(crate) const BASIC: Self = Self::empty()
        .with(CloseKind::Mutual)
        .with(CloseKind::Timeout);
    pub(crate) const CHANNEL: Self = Self::empty()
        .with(CloseKind::Agreed)
        .with(CloseKind::Contested);
    /// Empty set.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }
    /// Adds one kind.
    #[must_use]
    pub const fn with(self, kind: CloseKind) -> Self {
        Self(self.0 | (1 << kind.tag()))
    }
    /// Whether this kind is admitted.
    #[must_use]
    pub const fn contains(self, kind: CloseKind) -> bool {
        self.0 & (1 << kind.tag()) != 0
    }
}
impl Encode for CloseKindSet {
    const MAX_ENCODED_SIZE: usize = 1;
    fn encoded_size(&self) -> usize {
        1
    }
    fn encode_to<W: Writer + ?Sized>(&self, w: &mut W) {
        self.0.encode_to(w);
    }
}
impl Decode for CloseKindSet {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let (v, n) = u8::decode(buf)?;
        let set = Self(v);
        if set == Self::BASIC || set == Self::CHANNEL {
            Ok((set, n))
        } else {
            Err(DecodeError::InvalidTag { tag: v })
        }
    }
}
crate::canonical::tagged_codec! {
/// Complete proof for a close transaction.
#[allow(
    clippy::large_enum_variant,
    reason = "consensus witnesses are bounded and stored inline in the allocation-free kernel"
)]
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub enum Proof, envelope = Some(tag::PROOF); {
    /// Cooperative Basic close.
    0 => Mutual {
        /// Both owners' witnesses in slot order.
        auth: [PartyAuth; 2],
    },
    /// Permissionless Basic timeout.
    1 => Timeout {
        /// Revealed terms.
        terms: Terms,
    } trailer(0, "basic_timeout_witness"),
    /// Bilateral channel settlement.
    2 => Agreed {
        /// Revealed terms.
        terms: Terms,
        /// Commitment to the inclusion-time contest.
        contest: PayloadHash,
        /// Final debt of each payer.
        lanes: [u64; 2],
        /// Inclusive signed height interval.
        validity: Validity,
        /// Both parties' slot-bound consents.
        auth: [PartyAuth; 2],
    },
    /// Permissionless settlement of a mature contest.
    3 => Contested {
        /// Revealed terms.
        terms: Terms,
        /// Commitment to the inclusion-time contest.
        contest: PayloadHash,
    },
}
}

impl Proof {
    /// Builds a Basic cooperative proof.
    #[must_use]
    pub const fn mutual(a: PartyAuth, b: PartyAuth) -> Self {
        Self::Mutual { auth: [a, b] }
    }
    /// Builds a Basic timeout proof.
    #[must_use]
    pub const fn timeout(terms: Terms) -> Self {
        Self::Timeout { terms }
    }
    /// Committed proof kind.
    #[must_use]
    pub const fn kind(&self) -> CloseKind {
        match self {
            Self::Mutual { .. } => CloseKind::Mutual,
            Self::Timeout { .. } => CloseKind::Timeout,
            Self::Agreed { .. } => CloseKind::Agreed,
            Self::Contested { .. } => CloseKind::Contested,
        }
    }
    /// Verification work for the witnesses alone.
    #[must_use]
    pub const fn cost(&self) -> Cost {
        Cost::new(0, 0, self.kind().proofs())
    }
}
