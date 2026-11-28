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
    pub payment_policy: JobPaymentPolicy,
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
    pub omission_bond: u64,
    #[serde(default = "redelegate")]
    pub redelegate_payout: bool,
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
        self.payment_policy.check()?;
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
            .checked_mul(self.payment_policy.fixed_price)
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
        if self.channel_policy.compute_credit_limit < self.payment_policy.fixed_price
            || self.channel_policy.delivery_credit_limit < self.payment_policy.fixed_price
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
            payment_policy: self.policy.payment_policy,
            timing: self.policy.timing,
            expected_payment_values: self.policy.expected_payment_values,
        }
    }
}

pub(crate) mod timing {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(remote = "WorkPaymentTiming", deny_unknown_fields)]
    struct Timing {
        admission_blocks: u64,
        dispatch_blocks: u64,
        delivery_blocks: u64,
        oracle_grace_blocks: u64,
        #[serde(default = "default_response_window", with = "response_window")]
        response_window_ms: ResponseWindow,
    }

    const fn default_response_window() -> ResponseWindow {
        const WINDOW: ResponseWindow = match ResponseWindow::new(600_000) {
            Some(window) => window,
            None => panic!("invalid default response window"),
        };
        WINDOW
    }

    mod response_window {
        use super::*;

        pub fn serialize<S: serde::Serializer>(
            window: &ResponseWindow,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.serialize_u64(window.get())
        }

        pub fn deserialize<'de, D: serde::Deserializer<'de>>(
            deserializer: D,
        ) -> Result<ResponseWindow, D::Error> {
            let ms = u64::deserialize(deserializer)?;
            ResponseWindow::new(ms)
                .ok_or_else(|| serde::de::Error::custom("response window outside consensus bounds"))
        }
    }

    pub(crate) fn serialize<S: serde::Serializer>(
        timing: &WorkPaymentTiming,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Timing::serialize(timing, serializer)
    }

    pub(crate) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<WorkPaymentTiming, D::Error> {
        Timing::deserialize(deserializer)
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
