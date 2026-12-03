//! Canonically committed Basic and bilateral paid-channel terms.

use crate::{
    canonical::{
        Decode, DecodeError, ENVELOPE_SIZE, Encode, Writer, decode_envelope, decode_field,
        encode_envelope, tag,
    },
    consts::MAX_EDGE_OUTPUTS,
    context::BlockHeight,
    list::List,
    object::Parties,
    primitive::{ProtocolCode, TermsHash},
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

    /// Bilateral paid channel.
    Channel(crate::ChannelTerms),
}

const BASIC_TAG: u8 = 0;
const CHANNEL_TAG: u8 = 5;

/// Committed settlement profile.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum TermsProfile<'a> {
    /// Generic bilateral edge with committed timeout outputs.
    Basic,
    /// Two-lane paid channel with per-side collateral.
    Channel(&'a crate::ChannelTerms),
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

    /// Creates the terms commitment for a symmetric paid channel.
    #[must_use]
    pub fn channel(channel: crate::ChannelTerms) -> Self {
        Self::commit(TermsBody::Channel(channel))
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
            TermsBody::Channel(c) => TermsProfile::Channel(c),
        }
    }

    /// Returns the protocol code committed by basic bilateral terms.
    #[must_use]
    pub const fn basic_protocol(&self) -> Option<ProtocolCode> {
        match &self.body {
            TermsBody::Basic { protocol, .. } => Some(*protocol),
            TermsBody::Channel(_) => None,
        }
    }

    /// Returns the committed parties.
    #[must_use]
    pub const fn parties(&self) -> Parties {
        match &self.body {
            TermsBody::Basic { parties, .. } => *parties,
            TermsBody::Channel(c) => c.parties,
        }
    }

    /// Returns the committed lifetime horizon.
    ///
    /// For every shape but work payment this is the height a `Timeout`
    /// close becomes available. Work payment commits the same field as
    /// an admission and rent horizon with no refund attached.
    #[must_use]
    pub fn timeout(&self) -> BlockHeight {
        match &self.body {
            TermsBody::Basic { timeout, .. } => *timeout,
            // Invalid pre-open terms can overflow; validate rejects them before any lock.
            TermsBody::Channel(c) => c.rent_until().unwrap_or(BlockHeight::new(u64::MAX)),
        }
    }

    /// Returns the timeout outputs committed by Basic terms.
    #[must_use]
    pub const fn timeout_outputs(&self) -> Option<&List<Payout, MAX_EDGE_OUTPUTS>> {
        match &self.body {
            TermsBody::Basic {
                timeout_outputs, ..
            } => Some(timeout_outputs),
            TermsBody::Channel(_) => None,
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
            TermsBody::Channel(_) => CloseKindSet::CHANNEL,
        }
    }
}

impl TermsBody {
    fn compute_hash(&self) -> TermsHash {
        match self {
            Self::Basic { .. } => TermsHash::from_bytes(
                crate::canonical::hash(crate::consts::TERMS_BASIC, self).into_bytes(),
            ),
            Self::Channel(channel) => channel.hash(),
        }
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

impl Encode for TermsBody {
    const MAX_ENCODED_SIZE: usize = ENVELOPE_SIZE
        + 1
        + if BASIC_BODY_SIZE > crate::ChannelTerms::MAX_ENCODED_SIZE {
            BASIC_BODY_SIZE
        } else {
            crate::ChannelTerms::MAX_ENCODED_SIZE
        };
    fn encoded_size(&self) -> usize {
        ENVELOPE_SIZE
            + 1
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
                Self::Channel(c) => c.encoded_size(),
            }
    }
    fn encode_to<W: Writer + ?Sized>(&self, w: &mut W) {
        encode_envelope(w, tag::TERMS);
        match self {
            Self::Basic {
                protocol,
                parties,
                timeout,
                timeout_outputs,
            } => {
                BASIC_TAG.encode_to(w);
                protocol.encode_to(w);
                parties.encode_to(w);
                timeout.encode_to(w);
                timeout_outputs.encode_to(w);
            }
            Self::Channel(c) => {
                CHANNEL_TAG.encode_to(w);
                c.encode_to(w);
            }
        }
    }
}
impl Decode for TermsBody {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut n = decode_envelope(buf, tag::TERMS)?;
        let value = match decode_field::<u8>(buf, &mut n)? {
            BASIC_TAG => Self::Basic {
                protocol: decode_field(buf, &mut n)?,
                parties: decode_field(buf, &mut n)?,
                timeout: decode_field(buf, &mut n)?,
                timeout_outputs: decode_field(buf, &mut n)?,
            },
            CHANNEL_TAG => Self::Channel(decode_field(buf, &mut n)?),
            tag => return Err(DecodeError::InvalidTag { tag }),
        };
        Ok((value, n))
    }
}
