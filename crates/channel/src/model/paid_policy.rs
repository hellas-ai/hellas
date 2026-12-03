//! Owner-approved bounds for automatic paid-channel offers.
use super::{setup::ProviderChannelPolicy, work::*};
use hellas_auth::authority::Revision;
use hellas_kernel::{
    BlockHeight, ChannelTiming, NetworkId, PayoutDestination, Penalty, PenaltyRoute, Side,
    SideTerms,
};
use hellas_rpc::protocol::invocation::InvocationPolicy;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaidPolicy {
    pub channel_policy: PaidChannelPolicy,
    pub invocation_policy: InvocationPolicy,
    pub fixed_price: u64,
    pub timing: OfferTiming,
    pub offers: OfferPolicy,
}

/// Owner timing policy. Only offers and consents carry the resolved block counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferTiming {
    pub admission: u64,
    pub dispatch: u64,
    pub delivery: u64,
    pub grace: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filing: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<u64>,
}

impl From<ChannelTiming> for OfferTiming {
    fn from(t: ChannelTiming) -> Self {
        Self {
            admission: t.admission,
            dispatch: t.dispatch,
            delivery: t.delivery,
            grace: t.grace,
            response: Some(t.response),
            filing: Some(t.filing),
            evidence: Some(t.evidence),
        }
    }
}

impl OfferTiming {
    const RESPONSE_TARGET_MS: u64 = 600_000;
    const FILING_TARGET_MS: u64 = 3_600_000;

    /// Refuse samples outside 10 ms to one minute per finalized block. The
    /// default budget never assumes blocks take longer than a watcher poll.
    pub fn planning_interval_ms(measured_ms: u64) -> Option<u64> {
        (10..=60_000)
            .contains(&measured_ms)
            .then(|| measured_ms.min(crate::work::OBSERVATION_POLL_MS))
    }

    /// Fewest response blocks in which a watcher that sees a Start up to
    /// `wait` after its block can still answer it: the blocks finalized
    /// meanwhile, then inclusion after the block it saw.
    pub fn response_blocks_spanning(wait: std::time::Duration, measured_ms: u64) -> Option<u64> {
        let interval = Self::planning_interval_ms(measured_ms)?;
        let blocks = wait.as_millis().div_ceil(u128::from(interval))
            + u128::from(ChannelTiming::MIN_RESPONSE_BLOCKS);
        Some(u64::try_from(blocks).unwrap_or(u64::MAX))
    }

    pub fn resolve(self, staked: bool, observed_block_ms: Option<u64>) -> Option<ChannelTiming> {
        let interval = observed_block_ms.and_then(Self::planning_interval_ms);
        let blocks = |ms: u64| interval.map(|n| ms.div_ceil(n));
        let response = self.response.or_else(|| blocks(Self::RESPONSE_TARGET_MS))?;
        if response < ChannelTiming::MIN_RESPONSE_BLOCKS {
            return None;
        }
        let filing = if staked {
            self.filing.or_else(|| blocks(Self::FILING_TARGET_MS))?
        } else {
            self.filing.unwrap_or(0)
        };
        let evidence = if staked {
            self.evidence.or_else(|| {
                self.admission
                    .checked_add(self.dispatch)?
                    .checked_add(self.delivery)?
                    .checked_add(filing)
            })?
        } else {
            self.evidence.unwrap_or(0)
        };
        Some(ChannelTiming {
            admission: self.admission,
            dispatch: self.dispatch,
            delivery: self.delivery,
            grace: self.grace,
            response,
            filing,
            evidence,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferPolicy {
    pub channel_lifetime_blocks: u64,
    pub max_open_offers: u32,
    /// Shortest real time an offered response window must span at the
    /// latest certified block rate: the longest this provider's watcher
    /// takes to see a Start. Defaults to the watcher poll.
    #[serde(default = "watcher_poll_ms")]
    pub min_response_wait_ms: u64,
    #[serde(default = "default_fee_payer", with = "SideName")]
    pub fee_payer: Side,
    #[serde(with = "side_policy")]
    pub a: SideTerms,
    #[serde(with = "side_policy")]
    pub b: SideTerms,
    #[serde(default = "redelegate")]
    pub redelegate_payout: bool,
}

/// What one side of a one-way channel posts: a deposit, all of which its
/// proven fault awards the other side, and the penalties it backs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stake {
    pub deposit: u64,
    pub understate: u64,
    pub miss: u64,
}

/// A one-way paid channel: A pays the fees and buys up to `jobs` jobs at
/// `price`; B does those jobs, buys none, and alone can forfeit
/// `violation` for a proven violation. No forfeit names a remainder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OneWayTerms {
    pub price: u64,
    pub jobs: u64,
    pub buyer: Stake,
    pub provider: Stake,
    pub violation: u64,
}

impl OneWayTerms {
    pub const FEE_PAYER: Side = Side::A;

    /// Side A's terms, then B's. `None` when `price × jobs` overflows.
    pub fn sides(self) -> Option<[SideTerms; 2]> {
        let side = |stake: Stake, cap, violation, job_price_max| SideTerms {
            cap,
            deposit: stake.deposit,
            penalty: Penalty {
                understate: stake.understate,
                miss: stake.miss,
                violation,
            },
            route: PenaltyRoute {
                award: stake.deposit,
                remainder: None,
            },
            job_price_max,
        };
        Some([
            side(self.buyer, self.price.checked_mul(self.jobs)?, 0, 0),
            side(self.provider, 0, self.violation, self.price),
        ])
    }
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Side")]
pub(super) enum SideName {
    A,
    B,
}

const fn watcher_poll_ms() -> u64 {
    crate::work::OBSERVATION_POLL_MS
}
const fn redelegate() -> bool {
    true
}
const fn default_fee_payer() -> Side {
    Side::A
}

mod side_policy {
    use super::*;
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        cap: u64,
        #[serde(default)]
        deposit: Option<u64>,
        #[serde(with = "Penalties")]
        penalty: Penalty,
        job_price_max: u64,
        #[serde(default)]
        route: RouteInput,
    }
    #[derive(Serialize, Deserialize, Default)]
    #[serde(deny_unknown_fields)]
    struct RouteInput {
        #[serde(default)]
        award: Option<u64>,
        #[serde(default, with = "destination")]
        remainder: Option<PayoutDestination>,
    }
    pub fn serialize<S: serde::Serializer>(x: &SideTerms, s: S) -> Result<S::Ok, S::Error> {
        Input {
            cap: x.cap,
            deposit: Some(x.deposit),
            penalty: x.penalty,
            job_price_max: x.job_price_max,
            route: RouteInput {
                award: Some(x.route.award),
                remainder: x.route.remainder,
            },
        }
        .serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<SideTerms, D::Error> {
        let x = Input::deserialize(d)?;
        let deposit = x
            .deposit
            .or_else(|| {
                x.penalty
                    .understate
                    .max(x.penalty.miss)
                    .checked_add(x.penalty.violation)
            })
            .ok_or_else(|| serde::de::Error::custom("deposit overflow"))?;
        Ok(SideTerms {
            cap: x.cap,
            deposit,
            penalty: x.penalty,
            job_price_max: x.job_price_max,
            route: PenaltyRoute {
                award: x.route.award.unwrap_or(deposit),
                remainder: x.route.remainder,
            },
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Penalty", deny_unknown_fields)]
struct Penalties {
    understate: u64,
    violation: u64,
    miss: u64,
}
mod destination {
    use super::*;
    use hellas_kernel::Decode as _;
    pub fn serialize<S: serde::Serializer>(
        d: &Option<PayoutDestination>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        d.map(|d| hex::encode(encode_kernel(&d))).serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Option<PayoutDestination>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| {
                let bytes = hex::decode(s).map_err(serde::de::Error::custom)?;
                PayoutDestination::decode_exact(&bytes)
                    .map_err(|_| serde::de::Error::custom("invalid payout destination"))
            })
            .transpose()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredPaidPolicy {
    pub enabled: bool,
    pub revision: Revision,
    pub policy_salt: [u8; 32],
    pub policy: PaidPolicy,
}

/// Read the bounded channel policy authorized by the owner.
pub fn deserialize_owner_config<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<PaidPolicy, D::Error> {
    let policy = PaidPolicy::deserialize(deserializer)?;
    policy.check().map_err(serde::de::Error::custom)?;
    Ok(policy)
}

impl PaidPolicy {
    pub fn staked(&self) -> bool {
        self.offers.a.penalty.violation > 0 || self.offers.b.penalty.violation > 0
    }

    pub fn check(&self) -> Result<(), PaidWorkError> {
        self.invocation_policy.validate()?;
        check_fixed_price(self.fixed_price)?;
        let sides = [self.offers.a, self.offers.b];
        SideTerms::validate_pair(&sides).map_err(|_| PaidWorkError::Mismatch {
            field: "channel sides",
        })?;
        let horizon = BlockHeight::new(self.offers.channel_lifetime_blocks);
        // Check explicit bounds before a finalized block rate is available.
        let staked = self.staked();
        let minimum = OfferTiming {
            response: Some(
                self.timing
                    .response
                    .unwrap_or(ChannelTiming::MIN_RESPONSE_BLOCKS),
            ),
            filing: Some(self.timing.filing.unwrap_or(u64::from(staked))),
            ..self.timing
        };
        let timing = minimum
            .resolve(staked, None)
            .ok_or(PaidWorkError::Mismatch {
                field: "offer timing",
            })?;
        timing
            .validate(horizon, BlockHeight::new(0), staked)
            .map_err(|_| PaidWorkError::Mismatch {
                field: "offer timing",
            })?;
        if self.offers.max_open_offers == 0
            || timing.deadlines(BlockHeight::new(0), horizon).is_none()
        {
            return Err(PaidWorkError::Mismatch {
                field: "offer policy",
            });
        }
        if !self.channel_policy.admits_price(self.fixed_price, &sides) {
            return Err(PaidWorkError::Mismatch {
                field: "price and lane limits",
            });
        }
        Ok(())
    }
}
impl PaidPolicy {
    /// The provider's limits, run on the terms it is about to quote or
    /// grant. Its own windows, both sides' collateral and where its own
    /// forfeits go come from this policy, so those limits are the policy's
    /// own values; what the payer
    /// chooses (the horizon, its keys and delegation) and the block rate the
    /// windows meet are what the check decides.
    pub fn acceptance(
        &self,
        timing: &ChannelTiming,
        own_funding: u64,
    ) -> super::acceptance::TermsAcceptance {
        let b = &self.offers.b;
        super::acceptance::TermsAcceptance {
            min_response_wait: std::time::Duration::from_millis(self.offers.min_response_wait_ms),
            max_payment_blocks: timing
                .admission
                .saturating_add(timing.dispatch)
                .saturating_add(timing.delivery)
                .saturating_add(timing.grace),
            max_close_window: timing.response.max(timing.evidence),
            min_filing_blocks: timing.filing,
            max_horizon_blocks: self.offers.channel_lifetime_blocks,
            max_funding: super::acceptance::FundingLimit::Total(own_funding),
            max_deposit: b.deposit,
            max_miss_penalty: b.penalty.miss,
            works: true,
            own_remainder: super::acceptance::OwnRemainder::Exactly(b.route.remainder),
            allow_uncovered: true,
            min_counterparty_violation: self.offers.a.penalty.violation,
        }
    }
}

impl StoredPaidPolicy {
    pub fn provider_policy(
        &self,
        network: NetworkId,
        observed_block_ms: Option<u64>,
    ) -> Option<ProviderChannelPolicy> {
        Some(ProviderChannelPolicy {
            network,
            policy_salt: self.policy_salt,
            channel_policy: self.policy.channel_policy,
            invocation_policy: self.policy.invocation_policy.clone(),
            fixed_price: self.policy.fixed_price,
            timing: self
                .policy
                .timing
                .resolve(self.policy.staked(), observed_block_ms)?,
        })
    }
}

pub(crate) mod timing {
    use super::*;
    #[derive(Serialize, Deserialize)]
    #[serde(remote = "ChannelTiming", deny_unknown_fields)]
    pub(crate) struct Timing {
        admission: u64,
        dispatch: u64,
        delivery: u64,
        grace: u64,
        response: u64,
        filing: u64,
        evidence: u64,
    }
    pub(crate) fn serialize<S: serde::Serializer>(
        value: &ChannelTiming,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        Timing::serialize(value, s)
    }
    pub(crate) fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<ChannelTiming, D::Error> {
        Timing::deserialize(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_and_automatic_response_windows_enforce_their_minima() {
        let mut plan = OfferTiming::from(crate::test_support::channel::payment_terms().timing);
        plan.response = Some(1);
        assert!(plan.resolve(false, None).is_none());
        plan.response = Some(2);
        assert_eq!(plan.resolve(false, None).unwrap().response, 2);

        plan.response = None;
        plan.filing = None;
        plan.evidence = None;
        let timing = plan.resolve(true, Some(60_000)).unwrap();
        assert_eq!(timing.response, 80);
        assert_eq!(timing.filing, 480);
        assert_eq!(plan.resolve(false, Some(1_000)).unwrap().response, 600);
        for unusable in [0, 9, 60_001, u64::MAX] {
            assert!(plan.resolve(false, Some(unusable)).is_none());
        }
    }
}
