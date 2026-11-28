//! Optional leasing authority attached to an owner's coin delegation.

use crate::canonical::decode_field;
use crate::{BlockHeight, Decode, DecodeError, Encode, Key, Writer};

/// Price and lock bounds on a node's delegated stake.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct LeaseScope {
    /// Highest job price the node may cover with this stake.
    pub max_job_price: u64,
    /// Last permissible filing cutoff. No new lease may start at this height.
    pub expiry: BlockHeight,
}

impl LeaseScope {
    /// Whether this scope permits the requested price and filing cutoff.
    #[must_use]
    pub fn covers(self, max_job_price: u64, cutoff: BlockHeight) -> bool {
        max_job_price <= self.max_job_price && cutoff <= self.expiry
    }
}

/// The authority attached to a coin or payout.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum CoinDelegation {
    /// Only the owner can spend the coin.
    #[default]
    None,
    /// The node can fund work edges.
    Plain(Key),
    /// The node can also lease its owner's stake within the signed bounds.
    Scoped(Key, LeaseScope),
}

impl CoinDelegation {
    /// Ordinary funding delegation, without lease authority.
    #[must_use]
    pub const fn plain(key: Option<Key>) -> Self {
        match key {
            Some(key) => Self::Plain(key),
            None => Self::None,
        }
    }

    /// Delegated node key, for either scope.
    #[must_use]
    pub const fn key(self) -> Option<Key> {
        match self {
            Self::None => None,
            Self::Plain(key) | Self::Scoped(key, _) => Some(key),
        }
    }

    /// The owner's price and expiry limits, if granted.
    #[must_use]
    pub const fn scope(self) -> Option<LeaseScope> {
        match self {
            Self::Scoped(_, scope) => Some(scope),
            _ => None,
        }
    }
}

impl Encode for CoinDelegation {
    const MAX_ENCODED_SIZE: usize =
        1 + Key::MAX_ENCODED_SIZE + u64::MAX_ENCODED_SIZE + BlockHeight::MAX_ENCODED_SIZE;

    fn encoded_size(&self) -> usize {
        match self {
            Self::None => 1,
            Self::Plain(_) => 1 + Key::MAX_ENCODED_SIZE,
            Self::Scoped(..) => Self::MAX_ENCODED_SIZE,
        }
    }

    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        match self {
            Self::None => 0u8.encode_to(writer),
            Self::Plain(key) => {
                1u8.encode_to(writer);
                key.encode_to(writer);
            }
            Self::Scoped(key, scope) => {
                2u8.encode_to(writer);
                key.encode_to(writer);
                scope.max_job_price.encode_to(writer);
                scope.expiry.encode_to(writer);
            }
        }
    }
}

impl Decode for CoinDelegation {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut n = 0;
        let value = match decode_field::<u8>(buf, &mut n)? {
            0 => Self::None,
            1 => Self::Plain(decode_field(buf, &mut n)?),
            2 => Self::Scoped(
                decode_field(buf, &mut n)?,
                LeaseScope {
                    max_job_price: decode_field(buf, &mut n)?,
                    expiry: decode_field(buf, &mut n)?,
                },
            ),
            tag => return Err(DecodeError::InvalidTag { tag }),
        };
        Ok((value, n))
    }
}
