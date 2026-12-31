//! Signed channel terms, local policy, and readiness at a finalized block.
use crate::model::work::{
    PaidChannel, PaidChannelPolicy, PaidWorkError, check_fixed_price, private_policy_commitment,
};
use hellas_kernel::{
    BlockHeight, ChannelRecord, ChannelTerms, ChannelTiming, Edge, EdgeId, NetworkId, Parties,
    Side, SideTerms,
};
use hellas_rpc::protocol::invocation::InvocationPolicy;

/// Why a configured channel is not one this endpoint may work over.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WorkSetupError {
    /// A record, policy, or price rule of the private protocol failed.
    #[error(transparent)]
    Record(#[from] PaidWorkError),
    /// An object the channel is made of was not present at the
    /// finalized block that was read.
    #[error("{object} is not live at the finalized state that was read")]
    NotLive {
        /// Which object was missing.
        object: &'static str,
    },
    /// A live object does not commit to the configured terms.
    #[error("{object} commits to other terms than the ones configured for this channel")]
    TermsMismatch {
        /// Which object disagreed.
        object: &'static str,
    },
    /// A live edge names other parties than its terms fix.
    #[error("{object} names other parties than its terms fix")]
    PartiesMismatch {
        /// Which object disagreed.
        object: &'static str,
    },
    #[error("the channel has an open contest")]
    PendingClose,
    /// The finalized height is at or past the admission horizon.
    #[error("finalized height {height} is at or past the admission horizon {horizon}")]
    HorizonPassed {
        /// Finalized height the refusal is anchored at: the height the
        /// snapshot was read at, or the height a signature is being
        /// asked for at.
        height: u64,
        /// Height at and after which no work is admitted.
        horizon: u64,
    },
    /// The endpoint's finalized cursor has not reached the snapshot the
    /// decision is being made from.
    #[error("cursor is at height {cursor}, behind the snapshot at {height}")]
    CursorBehind {
        /// Height the endpoint has processed blocks through.
        cursor: u64,
        /// Height the snapshot was read at.
        height: u64,
    },
    /// The measured delivery margin no longer fits before the terminal
    /// deadline, so plaintext released now would not arrive in time.
    #[error(
        "height {height} plus the delivery margin {delivery} exceeds \
         the terminal deadline {terminal}"
    )]
    DeliveryUnreachable {
        /// Finalized height the release would begin at.
        height: u64,
        /// Blocks the policy allows to deliver.
        delivery: u64,
        /// Deadline the authorization carries.
        terminal: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderChannelPolicy {
    #[serde(with = "crate::model::grant::records::network")]
    pub network: NetworkId,
    pub policy_salt: [u8; 32],
    pub channel_policy: PaidChannelPolicy,
    pub invocation_policy: InvocationPolicy,
    pub fixed_price: u64,
    #[serde(with = "crate::model::paid_policy::timing")]
    pub timing: ChannelTiming,
}

impl ProviderChannelPolicy {
    pub fn payment_terms(
        &self,
        parties: Parties,
        horizon: BlockHeight,
        side: [SideTerms; 2],
        fee_payer: Side,
    ) -> ChannelTerms {
        ChannelTerms {
            parties,
            horizon,
            side,
            fee_payer,
            timing: self.timing,
            private_policy_commitment: private_policy_commitment(
                self.network,
                &self.policy_salt,
                &self.channel_policy,
            ),
        }
    }

    pub fn admit(
        &self,
        edge: EdgeId,
        payment_terms: ChannelTerms,
    ) -> Result<WorkChannelDescriptor, WorkSetupError> {
        if payment_terms.timing != self.timing {
            return Err(PaidWorkError::Mismatch {
                field: "channel timing",
            }
            .into());
        }
        let channel = PaidChannel::new(
            self.network,
            edge,
            payment_terms,
            &self.policy_salt,
            self.channel_policy,
        )?;
        self.invocation_policy
            .validate()
            .map_err(PaidWorkError::from)?;
        check_fixed_price(self.fixed_price)?;
        Ok(WorkChannelDescriptor {
            channel,
            invocation_policy: self.invocation_policy.clone(),
            fixed_price: self.fixed_price,
        })
    }
}

/// Policy and funded terms retained for admission and recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkChannelDescriptor {
    channel: PaidChannel,
    invocation_policy: InvocationPolicy,
    fixed_price: u64,
}

impl WorkChannelDescriptor {
    pub const fn channel(&self) -> &PaidChannel {
        &self.channel
    }
    pub const fn invocation_policy(&self) -> &InvocationPolicy {
        &self.invocation_policy
    }
    pub const fn fixed_price(&self) -> u64 {
        self.fixed_price
    }
    pub const fn admission_horizon(&self) -> BlockHeight {
        self.channel.payment_terms().horizon
    }

    pub fn check_ready(
        &self,
        observed: &ObservedChannel<'_>,
    ) -> Result<ReadyChannel, WorkSetupError> {
        let edge = observed
            .payment
            .ok_or(WorkSetupError::NotLive { object: "channel" })?;
        if edge.terms() != self.channel.payment_terms_hash() {
            return Err(WorkSetupError::TermsMismatch { object: "channel" });
        }
        if edge.parties() != self.channel.payment_terms().parties {
            return Err(WorkSetupError::PartiesMismatch { object: "channel" });
        }
        if observed.record.is_some() {
            return Err(WorkSetupError::PendingClose);
        }
        let horizon = self.admission_horizon().get();
        if observed.height >= horizon {
            return Err(WorkSetupError::HorizonPassed {
                height: observed.height,
                horizon,
            });
        }
        Ok(ReadyChannel {
            descriptor: self.clone(),
            finalized_height: observed.height,
            certified_at_ms: observed.certified_at_ms,
        })
    }
}

/// Lane values and outputs of the finalized Close that consumed this edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementEvidence {
    pub edge: hellas_kernel::EdgeId,
    pub height: u64,
    pub payload: [u8; 32],
    pub lanes: [u64; 2],
    pub payouts: Vec<hellas_kernel::Payout>,
}

/// What a watcher knows of the Close that consumed its edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Settlement {
    /// The recovered Close: its lanes and payouts.
    Verified(SettlementEvidence),
    /// Every source has pruned the blocks between the channel's last live
    /// read and the read that found the edge consumed. The Close's payouts
    /// are on chain; its lanes cannot be recovered here.
    Unverifiable,
}

/// A proof-backed read from one finalized block.
#[derive(Clone, Copy, Debug)]
pub struct ObservedChannel<'a> {
    pub height: u64,
    pub certified_at_ms: u64,
    pub payload: [u8; 32],
    pub payment: Option<&'a Edge>,
    pub record: Option<&'a ChannelRecord>,
    pub settlement: Option<&'a Settlement>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadyChannel {
    descriptor: WorkChannelDescriptor,
    finalized_height: u64,
    certified_at_ms: u64,
}

impl ReadyChannel {
    pub const fn channel(&self) -> &PaidChannel {
        self.descriptor.channel()
    }
    pub const fn invocation_policy(&self) -> &InvocationPolicy {
        self.descriptor.invocation_policy()
    }
    pub const fn fixed_price(&self) -> u64 {
        self.descriptor.fixed_price()
    }
    pub const fn certified_at_ms(&self) -> u64 {
        self.certified_at_ms
    }
    pub const fn finalized_height(&self) -> u64 {
        self.finalized_height
    }
    pub const fn check_caught_up(&self, cursor_height: u64) -> Result<(), WorkSetupError> {
        if cursor_height < self.finalized_height {
            return Err(WorkSetupError::CursorBehind {
                cursor: cursor_height,
                height: self.finalized_height,
            });
        }
        Ok(())
    }

    /// A new stream reserves the full delivery margin. Once the first frame
    /// is sent, the transfer can use that margin through the signed terminal height.
    pub fn check_releasable(
        &self,
        cursor_height: u64,
        terminal_deadline: u64,
        frame: StreamFrame,
    ) -> Result<(), WorkSetupError> {
        self.check_caught_up(cursor_height)?;
        let delivery = match frame {
            StreamFrame::First => self.channel().payment_terms().timing.delivery,
            StreamFrame::Continuation => 0,
        };
        let arrives = cursor_height
            .checked_add(delivery)
            .ok_or(PaidWorkError::Overflow {
                field: "delivery margin",
            })?;
        if arrives > terminal_deadline {
            return Err(WorkSetupError::DeliveryUnreachable {
                height: cursor_height,
                delivery,
                terminal: terminal_deadline,
            });
        }
        Ok(())
    }
}

/// Which frame of a result stream a release check is for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamFrame {
    /// Nothing sent yet: the full delivery margin must still fit.
    First,
    /// A frame was sent: the stream runs through the terminal height.
    Continuation,
}

impl StreamFrame {
    /// The frame after `sent` frames were sent.
    #[must_use]
    pub const fn after(sent: bool) -> Self {
        if sent {
            Self::Continuation
        } else {
            Self::First
        }
    }
}
