//! Signed channel terms, local policy, and readiness at a finalized block.
use crate::model::work::{
    PaidChannel, PaidChannelPolicy, PaidWorkError, PrivateRecord, check_fixed_price,
    private_policy_commitment,
};
use hellas_kernel::{
    BlockHeight, ChannelRecord, ChannelTerms, ChannelTiming, Edge, EdgeId, Encode, NetworkId,
    Parties, Side, SideTerms, Terms, TermsHash, TermsProfile,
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
    /// A persisted close descriptor was not its one canonical encoding.
    #[error("the close descriptor is not canonical")]
    DescriptorMalformed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkChannelConfig {
    pub network: NetworkId,
    pub edge: EdgeId,
    pub payment_terms: ChannelTerms,
    pub policy_salt: [u8; 32],
    pub channel_policy: PaidChannelPolicy,
    pub invocation_policy: InvocationPolicy,
    pub fixed_price: u64,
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

/// Least authority needed by a node to fund this side's quoted deposit.
pub fn funding_delegation(
    funding_value: u64,
    side: SideTerms,
    signer: hellas_kernel::Key,
    expiry: BlockHeight,
) -> hellas_kernel::CoinDelegation {
    use hellas_kernel::{CoinDelegation, DepositScope, PayoutDestination};
    if funding_value == 0 {
        return CoinDelegation::None;
    }
    if side.deposit == 0 {
        return CoinDelegation::Plain(signer);
    }
    CoinDelegation::Scoped(
        signer,
        DepositScope {
            max_deposit: side.deposit,
            max_award: side.route.award,
            remainder: PayoutDestination::commitment(side.route.remainder),
            max_job_price: side.job_price_max,
            expiry,
        },
    )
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
        WorkChannelDescriptor::open(WorkChannelConfig {
            network: self.network,
            edge,
            payment_terms,
            policy_salt: self.policy_salt,
            channel_policy: self.channel_policy,
            invocation_policy: self.invocation_policy.clone(),
            fixed_price: self.fixed_price,
        })
    }
}

const CLOSE_DESCRIPTOR_VERSION: u8 = 1;

/// Policy and funded terms retained for admission and recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkChannelDescriptor {
    channel: PaidChannel,
    policy_salt: [u8; 32],
    invocation_policy: InvocationPolicy,
    fixed_price: u64,
}

impl WorkChannelDescriptor {
    pub fn open(config: WorkChannelConfig) -> Result<Self, WorkSetupError> {
        let channel = PaidChannel::new(
            config.network,
            config.edge,
            config.payment_terms,
            &config.policy_salt,
            config.channel_policy,
        )?;
        config
            .invocation_policy
            .validate()
            .map_err(PaidWorkError::from)?;
        check_fixed_price(config.fixed_price)?;
        Ok(Self {
            channel,
            policy_salt: config.policy_salt,
            invocation_policy: config.invocation_policy,
            fixed_price: config.fixed_price,
        })
    }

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
    /// Returns the descriptor's canonical journal bytes.
    pub fn encode(&self) -> Result<Vec<u8>, WorkSetupError> {
        let mut out = vec![CLOSE_DESCRIPTOR_VERSION];
        push_kernel(&mut out, &self.channel.network());
        push_kernel(&mut out, &self.channel.edge());
        push_kernel(&mut out, &Terms::channel(*self.channel.payment_terms()));
        out.extend_from_slice(&self.policy_salt);
        out.extend_from_slice(&self.channel.channel_policy().encode());
        let policy_bytes = self
            .invocation_policy
            .canonical_bytes()
            .map_err(PaidWorkError::from)?;
        out.extend_from_slice(&(policy_bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(&policy_bytes);

        out.extend_from_slice(&self.fixed_price.to_be_bytes());
        Ok(out)
    }

    /// Reads one descriptor from exactly its canonical journal bytes.
    ///
    /// The policy commitment and execution policy are checked while the
    /// value is rebuilt.  Omission economics and readiness are intentionally
    /// absent: they are new-work decisions and funded recovery must not
    /// rerun them.
    pub fn decode(bytes: &[u8]) -> Result<Self, WorkSetupError> {
        let mut cursor = hellas_kernel::Cursor::new(bytes);
        let version = cursor.byte().ok_or(WorkSetupError::DescriptorMalformed)?;
        if version != CLOSE_DESCRIPTOR_VERSION {
            return Err(WorkSetupError::DescriptorMalformed);
        }
        let network = cursor
            .network()
            .ok_or(WorkSetupError::DescriptorMalformed)?;
        let edge: EdgeId = cursor.field().ok_or(WorkSetupError::DescriptorMalformed)?;
        let payment_terms = match cursor
            .field::<Terms>()
            .ok_or(WorkSetupError::DescriptorMalformed)?
            .profile()
        {
            TermsProfile::Channel(terms) => *terms,
            _ => return Err(WorkSetupError::DescriptorMalformed),
        };
        let policy_salt = cursor
            .array::<32>()
            .ok_or(WorkSetupError::DescriptorMalformed)?;
        let channel_policy = PaidChannelPolicy::decode(
            cursor
                .take(PaidChannelPolicy::ENCODED_SIZE)
                .ok_or(WorkSetupError::DescriptorMalformed)?,
        )
        .map_err(|_| WorkSetupError::DescriptorMalformed)?;
        let policy_len = usize::try_from(cursor.u64().ok_or(WorkSetupError::DescriptorMalformed)?)
            .map_err(|_| WorkSetupError::DescriptorMalformed)?;
        let invocation_policy = InvocationPolicy::from_canonical_bytes(
            cursor
                .take(policy_len)
                .ok_or(WorkSetupError::DescriptorMalformed)?,
        )
        .map_err(|_| WorkSetupError::DescriptorMalformed)?;
        let fixed_price = cursor.u64().ok_or(WorkSetupError::DescriptorMalformed)?;
        check_fixed_price(fixed_price)?;

        if !cursor.is_empty() {
            return Err(WorkSetupError::DescriptorMalformed);
        }
        Self::open(WorkChannelConfig {
            network,
            edge,
            payment_terms,
            policy_salt,
            channel_policy,
            invocation_policy,
            fixed_price,
        })
    }
}

fn push_kernel<E: Encode>(out: &mut Vec<u8>, value: &E) {
    out.extend_from_slice(&crate::model::work::encode_kernel(value));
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

/// A proof-backed read from one finalized block.
#[derive(Clone, Copy, Debug)]
pub struct ObservedChannel<'a> {
    pub height: u64,
    pub certified_at_ms: u64,
    pub payload: [u8; 32],
    pub payment: Option<&'a Edge>,
    pub record: Option<&'a ChannelRecord>,
    pub settlement: Option<&'a SettlementEvidence>,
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

pub fn payment_terms_hash(terms: ChannelTerms) -> TermsHash {
    terms.hash()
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
