//! Owner-approved terms for automatic paid-channel offers.
use super::{setup::ProviderChannelPolicy, work::*};
use hellas_auth::authority::Revision;
use hellas_kernel::{
    EdgeValues, Fees, NetworkId, ResponseWindow, WorkPaymentTiming, work_payment_settlement,
};
use hellas_rpc::protocol::invocation::InvocationPolicy;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaidPolicy {
    pub channel_policy: PaidChannelPolicyV1,
    pub invocation_policy: InvocationPolicy,
    pub fixed_price: u64,
    #[serde(with = "timing")]
    pub timing: WorkPaymentTiming,
    #[serde(with = "edge_values")]
    pub expected_payment_values: EdgeValues,
    #[serde(default = "default_jobs_per_channel")]
    pub jobs_per_channel: u64,
    pub offers: OfferPolicy,
}

const fn default_jobs_per_channel() -> u64 {
    10
}
const fn redelegate() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferPolicy {
    pub channel_lifetime_blocks: u64,
    pub max_open_offers: u32,
    /// Owner-configured bounds for bonding automatic offers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stake: Option<StakePolicy>,
    pub omission_bond: u64,
    #[serde(default = "redelegate")]
    pub redelegate_payout: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakePolicy {
    pub max_stake_per_client: u64,
    pub evidence_blocks: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredPaidPolicy {
    pub enabled: bool,
    pub revision: Revision,
    pub policy_salt: [u8; 32],
    pub policy: PaidPolicy,
}

impl PaidPolicy {
    pub fn check(&self) -> Result<(), PaidWorkError> {
        self.invocation_policy.validate()?;
        check_fixed_price(self.fixed_price)?;
        if self
            .timing
            .deadlines(
                hellas_kernel::BlockHeight::new(0),
                hellas_kernel::BlockHeight::new(self.offers.channel_lifetime_blocks),
            )
            .is_none()
        {
            return Err(PaidWorkError::Mismatch {
                field: "payment timing",
            });
        }
        let capacity = self
            .jobs_per_channel
            .checked_mul(self.fixed_price)
            .filter(|n| *n > 0)
            .ok_or(PaidWorkError::Mismatch {
                field: "jobs_per_channel",
            })?;
        let settlement =
            work_payment_settlement(self.expected_payment_values, self.offers.omission_bond)
                .ok_or(PaidWorkError::Mismatch {
                    field: "expected_payment_values",
                })?;
        if settlement.capacity() != capacity || self.offers.omission_bond <= capacity {
            return Err(PaidWorkError::Mismatch {
                field: "channel capacity or omission collateral",
            });
        }
        if self.offers.stake.is_some() && !self.offers.redelegate_payout {
            return Err(PaidWorkError::StakeReturnDelegation);
        }
        if self.channel_policy.compute_credit_limit < self.fixed_price
            || self.channel_policy.delivery_credit_limit < self.fixed_price
            || self
                .offers
                .stake
                .is_some_and(|stake| stake.max_stake_per_client == 0 || stake.evidence_blocks == 0)
            || self.offers.max_open_offers == 0
            || !(1..=1_000_000).contains(&self.offers.channel_lifetime_blocks)
        {
            return Err(PaidWorkError::Mismatch {
                field: "offer policy bounds",
            });
        }
        Ok(())
    }
}

impl StoredPaidPolicy {
    pub fn provider_policy(&self, network: NetworkId) -> ProviderChannelPolicy {
        ProviderChannelPolicy {
            network,
            policy_salt: self.policy_salt,
            channel_policy: self.policy.channel_policy,
            invocation_policy: self.policy.invocation_policy.clone(),
            fixed_price: self.policy.fixed_price,
            timing: self.policy.timing,
            expected_payment_values: self.policy.expected_payment_values,
        }
    }
}

/// Applies the response window default to owner configuration input.
pub fn deserialize_owner_config<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<PaidPolicy, D::Error> {
    #[derive(Deserialize)]
    #[serde(remote = "PaidPolicy", deny_unknown_fields)]
    struct OwnerConfig {
        channel_policy: PaidChannelPolicyV1,
        invocation_policy: InvocationPolicy,
        fixed_price: u64,
        #[serde(deserialize_with = "timing::deserialize_owner")]
        timing: WorkPaymentTiming,
        #[serde(with = "edge_values")]
        expected_payment_values: EdgeValues,
        #[serde(default = "default_jobs_per_channel")]
        jobs_per_channel: u64,
        offers: OfferPolicy,
    }
    OwnerConfig::deserialize(deserializer)
}

pub(crate) mod timing {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Timing {
        admission_blocks: u64,
        dispatch_blocks: u64,
        delivery_blocks: u64,
        oracle_grace_blocks: u64,
        #[serde(default, deserialize_with = "read_present_window")]
        response_window_ms: Option<u64>,
    }

    fn read_present_window<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        u64::deserialize(deserializer).map(Some)
    }

    impl Timing {
        fn validated<E: serde::de::Error>(
            self,
            default_window_ms: Option<u64>,
        ) -> Result<WorkPaymentTiming, E> {
            let window_ms = self
                .response_window_ms
                .or(default_window_ms)
                .ok_or_else(|| E::missing_field("response_window_ms"))?;
            let response_window_ms = ResponseWindow::new(window_ms)
                .ok_or_else(|| E::custom("response window outside consensus bounds"))?;
            Ok(WorkPaymentTiming {
                admission_blocks: self.admission_blocks,
                dispatch_blocks: self.dispatch_blocks,
                delivery_blocks: self.delivery_blocks,
                oracle_grace_blocks: self.oracle_grace_blocks,
                response_window_ms,
            })
        }
    }

    pub(crate) fn serialize<S: serde::Serializer>(
        timing: &WorkPaymentTiming,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Timing {
            admission_blocks: timing.admission_blocks,
            dispatch_blocks: timing.dispatch_blocks,
            delivery_blocks: timing.delivery_blocks,
            oracle_grace_blocks: timing.oracle_grace_blocks,
            response_window_ms: Some(timing.response_window_ms.get()),
        }
        .serialize(serializer)
    }

    pub(crate) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<WorkPaymentTiming, D::Error> {
        Timing::deserialize(deserializer)?.validated(None)
    }

    /// Close response window an owner's configuration gets when it names none.
    const OWNER_DEFAULT_WINDOW_MS: u64 = 600_000;

    pub(super) fn deserialize_owner<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<WorkPaymentTiming, D::Error> {
        Timing::deserialize(deserializer)?.validated(Some(OWNER_DEFAULT_WINDOW_MS))
    }
}

pub(crate) mod edge_values {
    use super::*;
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Values {
        value: u64,
        reserve: u64,
        close_fees: CloseFees,
    }
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CloseFees {
        base: u64,
        slot: u64,
        proof: u64,
        lifetime: u64,
    }
    pub fn serialize<S: serde::Serializer>(value: &EdgeValues, s: S) -> Result<S::Ok, S::Error> {
        let fees = value.close_fees();
        Values {
            value: value.value(),
            reserve: value.reserve(),
            close_fees: CloseFees {
                base: fees.base(),
                slot: fees.slot(),
                proof: fees.proof(),
                lifetime: fees.lifetime(),
            },
        }
        .serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<EdgeValues, D::Error> {
        let v = Values::deserialize(d)?;
        Ok(EdgeValues::new(
            v.value,
            v.reserve,
            Fees::new(
                v.close_fees.base,
                v.close_fees.slot,
                v.close_fees.proof,
                v.close_fees.lifetime,
            ),
        ))
    }
}
