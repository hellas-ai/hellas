use std::path::PathBuf;

/// Errors retain the admission/payment stage and the original typed cause.
#[derive(Debug, thiserror::Error)]
pub enum PaidClientError {
    #[error(transparent)]
    Purchase(#[from] crate::transact::PurchaseError),
    #[error(transparent)]
    Owner(#[from] crate::client_owner::ClientOwnerError),
    #[error("no retained open channel with this provider")]
    NoRetainedChannel,
    #[error("funded channel {0} is no longer admitting work; waiting for settlement")]
    AwaitingSettlement(hellas_auth::Digest),
    #[error(
        "funded channel {channel} is no longer observed: {reason}. Repair the payer journal and restart the daemon"
    )]
    ChannelUnobserved {
        channel: hellas_auth::Digest,
        reason: std::sync::Arc<str>,
    },
    #[error(transparent)]
    Job(#[from] crate::job::JobError),
    #[error(
        "provider charges {quoted} per job, more than the {maximum} you accept. Nothing was signed or paid."
    )]
    PriceAbove { quoted: u64, maximum: u64 },
    #[error(
        "{}. Nothing was signed or paid.",
        hellas_channel::model::acceptance::TermsRefused { by: hellas_kernel::Side::A, refusal: *.0 }
            .read_by(hellas_kernel::Side::A)
    )]
    TermsRefused(hellas_channel::model::acceptance::TermsRefusal),
    #[error("chain not ready: {0}. Nothing was signed or paid.")]
    ChainNotReady(#[from] hellas_channel::model::acceptance::ChainNotReady),
    #[error("{0}. Nothing was paid.")]
    OfferRefused(hellas_channel::model::offer::OfferRefusal),
    #[error(transparent)]
    Offer(#[from] hellas_channel::model::offer::PaidOfferError),
    #[error("invalid paid-work options: {0}")]
    InvalidOptions(&'static str),
    #[error("paid input does not match {0}")]
    InputMismatch(&'static str),
    #[error("paid-work state is missing: {0}")]
    MissingState(&'static str),
    /// Another handle, in this process or another, holds the journal at
    /// `path`, so what it records cannot be read. Nothing was changed; the
    /// same call succeeds once that holder releases the journal.
    #[error("the journal at {path} is held by another session; retry once it ends")]
    JournalBusy { path: PathBuf },
    #[error("initialized client channel has no matching signed setup at {path}")]
    UnmatchedChannel { path: PathBuf },
    #[error("multiple active jobs match this prepared input")]
    AmbiguousRecovery,
    #[error(
        "channel {} closed, but no validator retains its Close; what it paid is on chain under the edge's payout coins",
        hex::encode(.0.to_bytes())
    )]
    CloseUnverifiable(hellas_channel::model::bundle::SetupId),
    #[error("payment deadline elapsed during result delivery")]
    PaymentExpired,
    #[error("invocation {work_id} failed ({reason:?}); nothing was paid")]
    InvocationFailed {
        work_id: hellas_auth::Digest,
        reason: hellas_rpc::protocol::invocation::output::FailureReason,
    },
    #[error("{stage} timed out; journals retain payment state")]
    Timeout { stage: &'static str },
    #[error(
        "The open timed out waiting for the provider to see the required funding of {required}."
    )]
    FundingTimeout { required: u64 },
    #[error("offer availability timed out: {source}; journals retain payment state")]
    OfferUnavailable {
        #[source]
        source: hellas_wire::WireStatus,
    },
    #[error("authenticated provider key differs from the payment channel")]
    ProviderIdentityChanged,
    #[error("the open channel with {0} was funded for a different provider enrollment")]
    RetainedEnrollment(hellas_client::ProviderAddress),
    #[error("provider identity lock poisoned")]
    ProviderIdentityPoisoned,
    #[error("paid-work setup ended: {0:?}")]
    SetupEnded(hellas_channel::work_open::SetupProgress),
    #[error("cannot create journal directory {}: {source}", path.display())]
    JournalDirectory {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot connect to provider {provider}: {source}")]
    Connect {
        provider: iroh::EndpointId,
        source: iroh::endpoint::ConnectError,
    },
    #[error(transparent)]
    Bind(#[from] iroh::endpoint::BindError),
    #[error(transparent)]
    Client(#[from] hellas_client::ClientError),
    #[error(transparent)]
    Canonical(#[from] hellas_rpc::protocol::value::CanonicalDecodeError),
    #[error(transparent)]
    Work(#[from] hellas_channel::model::work::PaidWorkError),
    #[error(transparent)]
    WorkSetup(#[from] hellas_channel::model::setup::WorkSetupError),
    #[error(transparent)]
    Store(#[from] hellas_channel::work_store::WorkStoreError),
    #[error(transparent)]
    Endpoint(#[from] hellas_channel::work::EndpointError),
    #[error(transparent)]
    Propose(#[from] hellas_channel::work::ProposeError),
    #[error(transparent)]
    Deliver(#[from] hellas_channel::work::DeliverError),
    #[error(transparent)]
    Payment(#[from] hellas_channel::work::PaymentError),
    #[error(transparent)]
    Collect(#[from] hellas_client::work::CollectResultError),
    #[error(transparent)]
    Close(#[from] hellas_channel::work_close::CloseError),
    #[error(transparent)]
    CatchUp(#[from] hellas_channel::work_close::CatchUpError),
    #[error(transparent)]
    Setup(#[from] hellas_channel::work_handshake::SetupExchangeError),
    #[error(transparent)]
    SetupDrive(#[from] hellas_channel::work_open::SetupDriveError),
    #[error(transparent)]
    BlockSource(#[from] hellas_channel::work_close::BlockSourceError),
    #[error(transparent)]
    Config(#[from] crate::work_config::WorkConfigError),
    #[error(transparent)]
    Query(#[from] hellas_chain::QueryError),
    #[error(transparent)]
    CloseHistory(#[from] hellas_chain::work_view::CloseHistoryError),
    #[error(transparent)]
    Fetch(#[from] hellas_rpc::fetch::FetchProtocolError),
}

impl PaidClientError {
    pub(crate) fn timed_out(&self) -> bool {
        match self {
            Self::Timeout { .. } | Self::OfferUnavailable { .. } | Self::FundingTimeout { .. } => {
                true
            }
            Self::Client(hellas_client::ClientError::Wire { source: status, .. })
            | Self::Propose(hellas_channel::work::ProposeError::Transport(status)) => {
                status.code() == hellas_wire::WireCode::DeadlineExceeded
            }
            _ => false,
        }
    }
}
