//! Optional deposit authority attached to an owner's coin delegation.

use crate::canonical::decode_field;
use crate::{BlockHeight, Decode, DecodeError, Encode, Key, Writer};

/// Price and lock bounds on a node's delegated collateral.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DepositScope {
    /// Maximum collateral committed by a delegated open.
    pub max_deposit: u64,
    /// Maximum portion of a forfeiture paid to the counterparty.
    pub max_award: u64,
    /// Commitment to the full optional payout destination.
    pub remainder: crate::PayloadHash,
    /// Highest job price the node may cover with this collateral.
    pub max_job_price: u64,
    /// Last permissible prepaid height. A delegated deposit must open strictly before it.
    pub expiry: BlockHeight,
}

crate::channel::fields!(DepositScope {
    max_deposit: u64,
    max_award: u64,
    remainder: crate::PayloadHash,
    max_job_price: u64,
    expiry: BlockHeight
});

impl DepositScope {
    /// Whether a delegated open at `now`, locked until `rent_until`, may
    /// commit `side`'s deposit.
    #[must_use]
    pub fn admits(
        &self,
        side: &crate::SideTerms,
        now: BlockHeight,
        rent_until: BlockHeight,
    ) -> bool {
        side.deposit <= self.max_deposit
            && side.route.award <= self.max_award
            && crate::PayoutDestination::commitment(side.route.remainder) == self.remainder
            && side.job_price_max <= self.max_job_price
            && now < self.expiry
            && rent_until <= self.expiry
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
    /// The node can also commit its owner's collateral within the signed bounds.
    Scoped(Key, DepositScope),
}

impl CoinDelegation {
    /// Ordinary funding delegation, without deposit authority.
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
    pub const fn scope(self) -> Option<DepositScope> {
        match self {
            Self::Scoped(_, scope) => Some(scope),
            _ => None,
        }
    }
}

impl Encode for CoinDelegation {
    const MAX_ENCODED_SIZE: usize = 1 + Key::MAX_ENCODED_SIZE + DepositScope::MAX_ENCODED_SIZE;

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
                scope.encode_to(writer);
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
            2 => Self::Scoped(decode_field(buf, &mut n)?, decode_field(buf, &mut n)?),
            tag => return Err(DecodeError::InvalidTag { tag }),
        };
        Ok((value, n))
    }
}

impl crate::ChannelTerms {
    /// Checks the funding and payout authority committed for one signed slot.
    ///
    /// # Errors
    /// Returns the first violated delegation or deposit limit.
    pub fn check_funding_authority(
        &self,
        side: crate::Side,
        auth: &crate::PartyAuth,
        coins: &[(crate::CoinId, crate::Coin)],
        now: BlockHeight,
    ) -> Result<(), crate::InvalidOpenReason> {
        use crate::InvalidOpenReason;
        let party = self.parties.get(side);
        if coins.is_empty() && party.payout_delegation() != CoinDelegation::None {
            return Err(InvalidOpenReason::UnfundedPayoutDelegation);
        }
        if auth.is_owner() {
            return Ok(());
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
        let t = *side.get(&self.side);
        if t.deposit > 0
            && !common
                .scope()
                .zip(self.rent_until())
                .is_some_and(|(scope, end)| scope.admits(&t, now, end))
        {
            return Err(InvalidOpenReason::DepositScopeMismatch);
        }
        Ok(())
    }
}
