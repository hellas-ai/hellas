//! Native work execution and caller-owned attempt tracking.
use crate::gateway_work::WorkRequest;
use crate::job::{Job, JobInput};
use crate::paid_client::{PaidWorkOptions, PaidWorkResult, PaidWorkSession};
use crate::transact::{PaidAttemptPath, Purchase, PurchaseTarget};
use commonware_runtime::Clock as _;
use hellas_auth::{Digest, ProducerSigningKey, authority::ResourceId};
use hellas_channel::model::grant::ChannelId;
use hellas_channel::model::work::PrivateRecord;
use hellas_channel::work::PaidProgress;
use hellas_kernel::NetworkId;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

mod executor;
pub use executor::Executor;
pub mod local;

/// Format tag of a persisted grant attempt record.
const GRANT_ATTEMPT_FORMAT: &str = "hellas.grant-attempt.v1";
/// Format tag of a persisted completion receipt.
const WORK_COMPLETION_FORMAT: &str = "hellas.work-completion.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionTerms {
    Paid { price: u64 },
    Grant { resource: ResourceId },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionTarget {
    pub network: NetworkId,
    pub provider: hellas_client::ProviderAddress,
}

#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    #[error("attempt identity or funding mode does not match")]
    Identity,
    #[error("the original attempt is unresolved; recover it without proposing new work")]
    RecoveryRequired,
    #[error("paid output is unavailable; recover the original attempt or explicitly buy again")]
    ResultUnavailable,
    #[error(
        "the original attempt is unresolved (work {:?}, terminal {:?}, payment {:?}, result available: {}); no new work was proposed",
        .0.work, .0.terminal, .0.payment, .0.result_available
    )]
    Unresolved(Box<ExecutionFacts>),
    #[error("this attempt is already terminal; start a new attempt")]
    Terminal,
    #[error("delivery failed: {0}")]
    Delivery(Box<dyn std::error::Error + Send + Sync>),
    #[error("local execution failed: {0}")]
    Local(String),
    #[error("local admission refused: {0}")]
    LocalAdmission(String),
    #[error(transparent)]
    Stopped(#[from] RequestStopped),
    #[error(transparent)]
    Purchase(#[from] crate::transact::PurchaseError),
    #[error(transparent)]
    Job(#[from] crate::job::JobError),
    #[error(transparent)]
    Paid(#[from] crate::paid_client::PaidClientError),
    #[error(transparent)]
    Transaction(#[from] crate::transact::TransactError),
    #[error(transparent)]
    Grant(#[from] crate::grant_client::GrantClientError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl ExecutionError {
    pub fn unsupported_method(&self) -> bool {
        use crate::grant_client::GrantClientError;
        use std::error::Error;

        // Transparent grant errors forward WireStatus::source(), skipping the status itself.
        let cause: &(dyn Error + 'static) = match self {
            Self::Grant(GrantClientError::Wire(status)) => status,
            _ => self,
        };
        std::iter::successors(Some(cause), |&error| error.source()).any(|error| {
            error
                .downcast_ref::<hellas_wire::WireStatus>()
                .is_some_and(|status| status.code() == hellas_wire::WireCode::Unimplemented)
        })
    }
}

pub(crate) type Result<T> = std::result::Result<T, ExecutionError>;

/// Prepare an admitted grant input using the current signed provider policy.
pub(crate) fn prepare_grant_input(
    input: &JobInput,
    policy: &hellas_authority::model::grant::records::GrantPolicy,
    offer: &hellas_authority::model::grant::records::SignedOffer,
    signer: &ProducerSigningKey,
    assurance: hellas_rpc::Assurance,
) -> Result<hellas_rpc::protocol::invocation::PreparedInvocation> {
    input.admits(&policy.invocation_policy, false)?;
    let runner = hellas_auth::PublicKey::Secp256k1(
        hellas_authority::model::grant::records::grant_producer(&offer.offer().provider)
            .map_err(crate::grant_client::GrantClientError::from)?
            .to_bytes(),
    );
    Ok(input.prepare_for(
        &input.manifest()?,
        signer,
        rand::random(),
        runner,
        &policy.invocation_policy,
        false,
        assurance,
    )?)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantRecord {
    format: String,
    input: [u8; 32],
    resource: ResourceId,
    target: Option<GrantTarget>,
    channel: Option<ChannelId>,
    authorization: Option<Vec<u8>>,
    work: Option<[u8; 32]>,
    #[serde(default)]
    rejected: bool,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct GrantTarget {
    network: String,
    provider: hellas_client::ProviderAddress,
}

pub(crate) struct GrantAttempt {
    path: PathBuf,
    _lock: std::fs::File,
    record: GrantRecord,
}
impl Drop for GrantAttempt {
    fn drop(&mut self) {
        let _ = self._lock.unlock();
    }
}
impl GrantAttempt {
    fn persist(&self) -> Result<()> {
        hellas_private::write_atomically(
            &self.path,
            ".writing",
            &serde_json::to_vec(&self.record)?,
        )?;
        Ok(())
    }
    fn bind_channel(&mut self, channel: ChannelId) -> Result<()> {
        if self.record.target.is_none() {
            return Err(ExecutionError::Identity);
        }
        match self.record.channel {
            Some(existing) if existing != channel => Err(ExecutionError::Identity),
            Some(_) => Ok(()),
            None => {
                self.record.channel = Some(channel);
                self.persist()
            }
        }
    }
    pub(crate) fn bind_proposal(
        &mut self,
        authorization: &hellas_channel::model::grant::GrantJobAuthorizationV1,
        work: Digest,
    ) -> Result<()> {
        if self.record.channel != Some(authorization.channel_id)
            || self.record.resource != authorization.resource_id
            || self.record.work.is_some()
        {
            return Err(ExecutionError::RecoveryRequired);
        }
        self.record.authorization = Some(authorization.encode());
        self.record.work = Some(*work.as_bytes());
        self.persist()
    }
    /// Bind the one resend of a proposal the provider refused as stale.
    pub(crate) fn rebind_proposal(
        &mut self,
        refused: Digest,
        authorization: &hellas_channel::model::grant::GrantJobAuthorizationV1,
        work: Digest,
    ) -> Result<()> {
        if self.record.work != Some(*refused.as_bytes())
            || !self.record.rejected
            || self.record.channel != Some(authorization.channel_id)
            || self.record.resource != authorization.resource_id
        {
            return Err(ExecutionError::Identity);
        }
        self.record.authorization = Some(authorization.encode());
        self.record.work = Some(*work.as_bytes());
        self.record.rejected = false;
        self.persist()
    }
    pub(crate) fn mark_rejected(&mut self, work: Digest) -> Result<()> {
        if self.record.work != Some(*work.as_bytes()) {
            return Err(ExecutionError::Identity);
        }
        if !self.record.rejected {
            self.record.rejected = true;
            self.persist()?;
        }
        Ok(())
    }
}
impl crate::grant_client::ProposalJournal for GrantAttempt {
    fn bind_proposal(
        &mut self,
        authorization: &hellas_channel::model::grant::GrantJobAuthorizationV1,
        work: Digest,
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(GrantAttempt::bind_proposal(self, authorization, work)?)
    }
    fn rebind_proposal(
        &mut self,
        refused: Digest,
        authorization: &hellas_channel::model::grant::GrantJobAuthorizationV1,
        work: Digest,
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(GrantAttempt::rebind_proposal(
            self,
            refused,
            authorization,
            work,
        )?)
    }
    fn mark_rejected(
        &mut self,
        work: Digest,
    ) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(GrantAttempt::mark_rejected(self, work)?)
    }
}

enum AttemptRecord {
    Paid(Purchase),
    Grant(GrantAttempt),
}
/// Exclusive handle to a caller-chosen private attempt. Paid attempts use the
/// same file and lock as Purchase; grant attempts contain identifiers only.
pub struct ExecutionAttempt {
    path: PathBuf,
    input: Digest,
    terms: ExecutionTerms,
    record: AttemptRecord,
    newly_bound: bool,
}
impl ExecutionAttempt {
    pub fn open(path: &Path, input: &JobInput, terms: ExecutionTerms) -> Result<Self> {
        if matches!(terms, ExecutionTerms::Paid { .. }) {
            return Err(ExecutionError::Identity);
        }
        Self::open_inner(path, None, input, terms, true)
    }

    /// Open only an existing attempt, failing closed if its record was lost.
    pub fn open_existing(path: &Path, input: &JobInput, terms: ExecutionTerms) -> Result<Self> {
        if matches!(terms, ExecutionTerms::Paid { .. }) {
            return Err(ExecutionError::Identity);
        }
        Self::open_inner(path, None, input, terms, false)
    }

    pub fn open_paid(path: &PaidAttemptPath, input: &JobInput, price: u64) -> Result<Self> {
        Self::open_inner(
            path.as_path(),
            Some(path),
            input,
            ExecutionTerms::Paid { price },
            true,
        )
    }

    pub fn open_existing_paid(
        path: &PaidAttemptPath,
        input: &JobInput,
        price: u64,
    ) -> Result<Self> {
        let job = Job::from_input(price, input.clone())?;
        Self::reopen_paid(path, job.digest(), input.tracking_digest(), price)
    }

    /// Reopen an existing paid attempt after its input has been purged.
    /// Persist `Job::digest()`, `JobInput::tracking_digest()` and the price
    /// before deleting the input. A missing or mismatched purchase is refused.
    /// Reconcile through `ExecutionSession::recover` on a retained session;
    /// reopening neither creates an attempt nor proposes work.
    pub fn reopen_paid(
        path: &PaidAttemptPath,
        job: Digest,
        input: Digest,
        price: u64,
    ) -> Result<Self> {
        Self::check_path(path.as_path())?;
        Ok(Self {
            path: path.as_path().to_owned(),
            input,
            terms: ExecutionTerms::Paid { price },
            record: AttemptRecord::Paid(Purchase::open_existing_tracked(path, job, price)?),
            newly_bound: false,
        })
    }

    fn check_path(path: &Path) -> Result<()> {
        // Keep caller records out of the reserved completion namespace so one
        // attempt cannot overwrite another attempt's payload or receipt.
        if path.components().any(|component| {
            matches!(component,
            std::path::Component::Normal(name) if name == ".hellas-execution")
        }) {
            return Err(ExecutionError::Identity);
        }
        Ok(())
    }

    fn open_inner(
        path: &Path,
        paid_path: Option<&PaidAttemptPath>,
        input: &JobInput,
        terms: ExecutionTerms,
        create: bool,
    ) -> Result<Self> {
        Self::check_path(path)?;
        let digest = input.tracking_digest();
        let record = match terms {
            ExecutionTerms::Paid { price } => {
                let job = Job::from_input(price, input.clone())?;
                let paid_path = paid_path.ok_or(ExecutionError::Identity)?;
                AttemptRecord::Paid(Purchase::open_tracked(paid_path, &job)?)
            }
            ExecutionTerms::Grant { resource } => {
                let parent = path.parent().ok_or(ExecutionError::Identity)?;
                hellas_private::create_dir_all_durable(parent)?;
                let lock = hellas_private::open_lock_beside(path)?;
                lock.try_lock()
                    .map_err(|_| crate::transact::PurchaseError::Busy)?;
                let (record, created) = match hellas_private::read_bounded_regular_file(path, 4096)
                {
                    Ok(bytes) => (serde_json::from_slice::<GrantRecord>(&bytes)?, false),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => (
                        GrantRecord {
                            format: GRANT_ATTEMPT_FORMAT.into(),
                            input: *digest.as_bytes(),
                            resource,
                            target: None,
                            channel: None,
                            authorization: None,
                            work: None,
                            rejected: false,
                        },
                        true,
                    ),
                    Err(error) => return Err(error.into()),
                };
                if record.format != GRANT_ATTEMPT_FORMAT
                    || record.input != *digest.as_bytes()
                    || record.resource != resource
                    || record.authorization.is_some() != record.work.is_some()
                    || (record.rejected && record.work.is_none())
                {
                    return Err(ExecutionError::Identity);
                }
                if let Some(encoded) = &record.authorization {
                    let authorization =
                        hellas_channel::model::grant::GrantJobAuthorizationV1::decode(encoded)
                            .map_err(|_| ExecutionError::Identity)?;
                    let target = record.target.as_ref().ok_or(ExecutionError::Identity)?;
                    let network =
                        NetworkId::new(&target.network).ok_or(ExecutionError::Identity)?;
                    if record.channel != Some(authorization.channel_id)
                        || record.resource != authorization.resource_id
                        || record.work
                            != Some(
                                *hellas_channel::model::grant::grant_work_id(
                                    network,
                                    &authorization,
                                )
                                .as_bytes(),
                            )
                    {
                        return Err(ExecutionError::Identity);
                    }
                }
                let attempt = GrantAttempt {
                    path: path.to_owned(),
                    _lock: lock,
                    record,
                };
                if created {
                    attempt.persist()?;
                }
                AttemptRecord::Grant(attempt)
            }
        };
        Ok(Self {
            path: path.to_owned(),
            input: digest,
            terms,
            record,
            newly_bound: false,
        })
    }

    pub fn bind_target(&mut self, target: ExecutionTarget) -> Result<()> {
        let created = match &mut self.record {
            AttemptRecord::Paid(purchase) => purchase.bind_target(PurchaseTarget {
                network: target.network.as_str().into(),
                provider: target.provider,
            })?,
            AttemptRecord::Grant(attempt) => {
                let target = GrantTarget {
                    network: target.network.as_str().into(),
                    provider: target.provider,
                };
                match &attempt.record.target {
                    Some(existing) if existing == &target => false,
                    Some(_) => return Err(ExecutionError::Identity),
                    None => {
                        attempt.record.target = Some(target);
                        attempt.persist()?;
                        true
                    }
                }
            }
        };
        self.newly_bound |= created;
        Ok(())
    }

    fn matches(&self, input: &JobInput, terms: ExecutionTerms) -> Result<()> {
        if self.input != input.tracking_digest() || self.terms != terms {
            return Err(ExecutionError::Identity);
        }
        Ok(())
    }
}

/// An already-open session; this enum owns no endpoint or listener.
pub enum ExecutionSession<'a> {
    Paid(&'a mut PaidWorkSession),
    Grant(&'a mut crate::grant_client::GrantSession),
}

/// One verified completion, whatever funded it.
pub struct Completed {
    pub work_id: Digest,
    pub output: hellas_rpc::protocol::invocation::output::InvocationOutput,
    /// Canonical bytes of the signed transcript the output was verified from.
    pub transcript: Vec<u8>,
    pub provider_key: hellas_auth::PublicKey,
    /// Paid work only: what was paid, on which channel.
    pub paid: Option<PaidReceipt>,
    /// Everything the protocol proved for a live run; absent when retained
    /// bytes are delivered again.
    pub live: Option<ExecutionResult>,
}

pub enum ExecutionResult {
    Paid(Box<PaidWorkResult>),
    Grant(Box<crate::grant_client::GrantWorkResult>),
}

#[derive(Clone, Copy, Debug)]
pub struct PaidReceipt {
    /// The job's price, or 0 when its result was retired unpaid.
    pub price: u64,
    pub channel_id: Digest,
    pub setup_id: hellas_channel::model::bundle::SetupId,
    /// Provider payout once the caller settled the channel.
    pub settled: Option<u64>,
}

pub use hellas_client::work::VerifiedExecution;

#[derive(Default)]
pub struct ExecutionObservers {
    pub verified: Option<VerifiedExecution>,
    pub progress: Option<PaidProgress>,
    pub accepted: Option<crate::transact::Accepted>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RequestStopped {
    #[error("request cancelled before proposal")]
    Disconnected,
    #[error("request deadline elapsed, including queue wait")]
    Deadline,
}

/// Where an attempt stopped, which decides whether a pool may try another
/// provider. Only failures provably before this request's proposal may.
#[derive(Debug, thiserror::Error)]
pub enum AttemptError {
    #[error(transparent)]
    Stopped(#[from] RequestStopped),
    #[error(transparent)]
    PreProposal(Box<ExecutionError>),
    #[error(transparent)]
    Committed(Box<ExecutionError>),
}
impl From<AttemptError> for ExecutionError {
    fn from(error: AttemptError) -> Self {
        match error {
            AttemptError::Stopped(stopped) => Self::Stopped(stopped),
            AttemptError::PreProposal(error) | AttemptError::Committed(error) => *error,
        }
    }
}

/// The caller's cancellation: Ctrl-C for a command, a closed HTTP receiver
/// for a gateway request.
pub use hellas_client::grant::Stop;
pub fn stop_on(signal: impl std::future::Future<Output = ()> + Send + 'static) -> Stop {
    use futures::FutureExt as _;
    signal.boxed().shared()
}

/// Hands a verified completion to its consumer before it is reported. The
/// request deadline drops a consumer that stalls.
pub type Delivery<'a> = Box<
    dyn FnOnce(
            &Completed,
        ) -> futures::future::BoxFuture<
            'a,
            std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>,
        > + Send
        + 'a,
>;

#[derive(Default)]
pub struct Controls<'a> {
    /// Local wait limit on the session clock across queueing, execution, delivery and report.
    /// Expiry does not send a cancellation or shorten the signed job deadline.
    pub deadline: Option<SystemTime>,
    pub stop: Option<Stop>,
    pub observers: ExecutionObservers,
    pub deliver: Option<Delivery<'a>>,
}

/// `operation` until `deadline`, waited on `context`.
pub async fn within<T>(
    context: &commonware_runtime::tokio::Context,
    deadline: Option<SystemTime>,
    operation: impl std::future::Future<Output = T>,
) -> std::result::Result<T, RequestStopped> {
    let Some(deadline) = deadline else {
        return Ok(operation.await);
    };
    tokio::select! {
        biased;
        output = operation => Ok(output),
        () = context.sleep_until(deadline) => Err(RequestStopped::Deadline),
    }
}

/// Refuses a deadline that has already passed.
fn unexpired(
    context: &commonware_runtime::tokio::Context,
    deadline: Option<SystemTime>,
) -> std::result::Result<(), RequestStopped> {
    if deadline.is_some_and(|deadline| context.current() >= deadline) {
        return Err(RequestStopped::Deadline);
    }
    Ok(())
}

/// Hand `completed` over before `deadline`. An expired request does not reach
/// the consumer, and success after expiry does not count. The caller reports
/// only success, so a retained result can be delivered again.
async fn hand_over(
    context: &commonware_runtime::tokio::Context,
    deadline: Option<SystemTime>,
    completed: &Completed,
    deliver: Delivery<'_>,
) -> Result<()> {
    unexpired(context, deadline)?;
    within(context, deadline, deliver(completed))
        .await?
        .map_err(ExecutionError::Delivery)?;
    Ok(unexpired(context, deadline)?)
}

/// Run `operation` until `deadline`, abandoning it on `stop` unless
/// `proposed` says its proposal may already have left this process. An
/// operation is not started once its deadline has passed.
pub(crate) async fn before_proposal<T>(
    context: &commonware_runtime::tokio::Context,
    deadline: Option<SystemTime>,
    stop: &Stop,
    proposed: Option<&AtomicBool>,
    operation: impl std::future::Future<Output = T>,
) -> std::result::Result<T, RequestStopped> {
    unexpired(context, deadline)?;
    // Boxed: the operation is a whole open or run, which must not be copied
    // through both frames.
    let operation = Box::pin(within(context, deadline, operation));
    unless_stopped(stop, proposed, operation).await?
}

/// Run `operation`, abandoning it on `stop` unless `proposed` says its
/// proposal may already have left this process.
pub(crate) async fn unless_stopped<T>(
    stop: &Stop,
    proposed: Option<&AtomicBool>,
    operation: impl std::future::Future<Output = T>,
) -> std::result::Result<T, RequestStopped> {
    tokio::pin!(operation);
    tokio::select! {
        biased;
        () = stop.clone() => {
            if !proposed.is_some_and(|proposed| proposed.load(Ordering::Acquire)) {
                return Err(RequestStopped::Disconnected);
            }
            Ok(operation.await)
        }
        result = &mut operation => Ok(result),
    }
}

/// What a paid session is opened for. Only a job may fund a new channel.
pub enum PaidOpen<'a> {
    Retained,
    Job(&'a Job, Option<&'a crate::paid_client::PaidQuote>),
    /// A tracked job: its target binds at the funding boundary, after quote
    /// and preflight. A bound attempt reopens its retained channel only.
    Attempt(&'a Job, &'a mut ExecutionAttempt),
}

/// The one paid channel opener, for commands and gateway pools alike. Any
/// error is before this request's proposal.
pub async fn open_paid_session(
    mut options: PaidWorkOptions,
    endpoint: iroh::Endpoint,
    settlement_key: hellas_kernel::Secp256k1Signer,
    owner: std::sync::Arc<crate::client_owner::ClientOwner>,
    funding: crate::paid_client::SessionFundingOptions,
    open: PaidOpen<'_>,
    deadline: Option<SystemTime>,
) -> Result<PaidWorkSession> {
    if deadline.is_some_and(|at| options.context.current() >= at) {
        return Err(RequestStopped::Deadline.into());
    }
    let PaidOpen::Attempt(job, attempt) = open else {
        let (job, quote, allow_funding) = match open {
            PaidOpen::Job(job, quote) => (Some(job), quote.cloned(), true),
            _ => (None, None, false),
        };
        return Ok(PaidWorkSession::open_inner(
            options,
            endpoint,
            settlement_key,
            owner,
            crate::paid_client::OpenIntent {
                job: job.map(|job| Box::new(job.clone())),
                allow_funding,
                quote,
                channels: None,
                before_open: None,
            },
            funding,
            deadline,
        )
        .await?);
    };
    attempt.matches(
        job.input(),
        ExecutionTerms::Paid {
            price: options.expected_price,
        },
    )?;
    let target = PurchaseTarget {
        network: options.config.network().as_str().into(),
        provider: options.provider,
    };
    let AttemptRecord::Paid(purchase) = &mut attempt.record else {
        return Err(ExecutionError::Identity);
    };
    purchase
        .ensure_state_key(&options.config.chain.state_key())
        .map_err(|_| ExecutionError::Identity)?;
    if purchase.has_target() && !purchase.matches_target(&target) {
        return Err(ExecutionError::Identity);
    }
    let fresh = !purchase.has_target() || attempt.newly_bound;
    if !fresh {
        // Bound recovery skips the fresh-job preflight, never the trust check.
        options.require_job(job)?;
    }
    let newly_bound = &mut attempt.newly_bound;
    let mut session = PaidWorkSession::open_inner(
        options,
        endpoint,
        settlement_key,
        owner,
        crate::paid_client::OpenIntent {
            job: fresh.then(|| Box::new(job.clone())),
            allow_funding: fresh,
            quote: None,
            channels: None,
            before_open: Some(Box::new(|| {
                purchase.bind_target(target)?;
                *newly_bound = false;
                Ok(())
            })),
        },
        funding,
        deadline,
    )
    .await?;
    let descriptor = session.descriptor();
    let AttemptRecord::Paid(purchase) = &mut attempt.record else {
        session.shutdown().await;
        return Err(ExecutionError::Identity);
    };
    if let Err(error) = purchase.ensure_channel(descriptor.channel().id(), session.setup_id()) {
        session.shutdown().await;
        return Err(error.into());
    }
    Ok(session)
}

fn grant_channel_client(
    options: &crate::grant_client::GrantSessionOptions,
) -> Result<hellas_channel::model::grant::ChannelClient> {
    Ok(hellas_channel::model::grant::ChannelClient {
        principal: options.principal,
        node: hellas_auth::authority::NodeKey::from_public_key(options.signer.public_key())
            .map_err(|_| ExecutionError::Identity)?,
    })
}

impl ExecutionAttempt {
    fn bind_grant_target(
        &mut self,
        options: &crate::grant_client::GrantSessionOptions,
    ) -> Result<()> {
        if !matches!(self.terms, ExecutionTerms::Grant { .. }) {
            return Err(ExecutionError::Identity);
        }
        let offer = options.target.offer();
        self.bind_target(ExecutionTarget {
            network: offer.network,
            provider: hellas_client::ProviderAddress::of(&offer.provider)
                .map_err(crate::grant_client::GrantClientError::from)?,
        })
    }

    /// A replay opens no session, so its signed proposal must name this offer's
    /// grant and channel. The provider may have reset the grant to a newer
    /// generation than the caller's offer, but never to an older one.
    fn check_grant_replay(&self, options: &crate::grant_client::GrantSessionOptions) -> Result<()> {
        use hellas_channel::model::grant::{GrantJobAuthorizationV1, grant_channel_id};
        let AttemptRecord::Grant(GrantAttempt { record, .. }) = &self.record else {
            return Err(ExecutionError::Identity);
        };
        let encoded = record
            .authorization
            .as_ref()
            .ok_or(ExecutionError::Identity)?;
        let authorization =
            GrantJobAuthorizationV1::decode(encoded).map_err(|_| ExecutionError::Identity)?;
        let offer = options.target.offer();
        let channel = grant_channel_id(
            offer.network,
            offer.provider.content_id(),
            offer.grant.id,
            grant_channel_client(options)?,
            authorization.generation,
        );
        if authorization.grant_id != offer.grant.id
            || authorization.generation < offer.generation
            || record.channel != Some(channel)
        {
            return Err(ExecutionError::Identity);
        }
        Ok(())
    }

    /// Bind the selected grant provider before opening its non-spending session.
    pub async fn open_grant_session(
        &mut self,
        options: crate::grant_client::GrantSessionOptions,
        transport: crate::grant_client::GrantTransport,
    ) -> Result<crate::grant_client::GrantSession> {
        self.bind_grant_target(&options)?;
        let mut session = crate::grant_client::GrantSession::open(options, transport).await?;
        let result = match &mut self.record {
            AttemptRecord::Grant(attempt) => attempt.bind_channel(session.store().channel().id),
            _ => Err(ExecutionError::Identity),
        };
        if let Err(error) = result {
            let _ = session.shutdown().await;
            return Err(error);
        }
        Ok(session)
    }
}

impl ExecutionAttempt {
    /// This paid attempt's purchase, checked against the open session.
    fn paid_on(&mut self, session: &PaidWorkSession) -> Result<&mut Purchase> {
        let AttemptRecord::Paid(purchase) = &mut self.record else {
            return Err(ExecutionError::Identity);
        };
        purchase
            .ensure_chain(session)
            .map_err(|_| ExecutionError::Identity)?;
        let target = session.execution_target();
        if !purchase.matches_target(&PurchaseTarget {
            network: target.network.as_str().into(),
            provider: target.provider,
        }) {
            return Err(ExecutionError::Identity);
        }
        self.newly_bound = false;
        let descriptor = session.descriptor();
        purchase.ensure_channel(descriptor.channel().id(), session.setup_id())?;
        Ok(purchase)
    }

    /// This grant attempt's record, checked against the open session.
    fn grant_on(
        &mut self,
        session: &crate::grant_client::GrantSession,
    ) -> Result<&mut GrantAttempt> {
        let AttemptRecord::Grant(tracker) = &mut self.record else {
            return Err(ExecutionError::Identity);
        };
        if tracker.record.target.as_ref()
            != Some(&GrantTarget {
                network: session.network().as_str().into(),
                provider: session.provider()?,
            })
        {
            return Err(ExecutionError::Identity);
        }
        self.newly_bound = false;
        tracker.bind_channel(session.store().channel().id)?;
        Ok(tracker)
    }
}

type Attempted<T> = std::result::Result<T, AttemptError>;
fn pre<E: Into<ExecutionError>>(error: E) -> AttemptError {
    AttemptError::PreProposal(Box::new(error.into()))
}
fn committed<E: Into<ExecutionError>>(error: E) -> AttemptError {
    AttemptError::Committed(Box::new(error.into()))
}

impl ExecutionSession<'_> {
    /// The one request lifecycle, on a session the caller opened and closes.
    /// It prepares the input, proposes and collects it, retains a tracked
    /// result, hands it to `controls.deliver` and only then reports it.
    /// After proposal, a stop requests cancellation of grant work. Paid
    /// collection and settlement continue until `controls.deadline`.
    ///
    /// Boxed rather than an `async fn`: every command and gateway awaits it
    /// inside its own future, and its state must not be composed inline there.
    pub fn run(
        &mut self,
        request: &WorkRequest,
        terms: ExecutionTerms,
        signer: &ProducerSigningKey,
        controls: Controls<'_>,
        attempt: Option<&mut ExecutionAttempt>,
    ) -> impl std::future::Future<Output = Attempted<Completed>> {
        Box::pin(self.run_inner(request, terms, signer, controls, attempt))
    }

    async fn run_inner(
        &mut self,
        request: &WorkRequest,
        terms: ExecutionTerms,
        signer: &ProducerSigningKey,
        controls: Controls<'_>,
        mut attempt: Option<&mut ExecutionAttempt>,
    ) -> Attempted<Completed> {
        let Controls {
            deadline,
            stop,
            observers,
            deliver,
        } = controls;
        let stop = stop.unwrap_or_else(|| stop_on(std::future::pending()));
        if let Some(attempt) = attempt.as_deref() {
            let WorkRequest::Job(input, _) = request else {
                return Err(pre(ExecutionError::Identity));
            };
            attempt.matches(input, terms).map_err(pre)?;
        }
        let proposed = Arc::new(AtomicBool::new(false));
        let context = match &self {
            Self::Paid(session) => session.context().clone(),
            Self::Grant(session) => session.context().clone(),
        };
        let completed = match (self, terms) {
            (Self::Paid(session), ExecutionTerms::Paid { price }) => {
                run_paid(
                    SessionSource::Direct(session),
                    request,
                    price,
                    signer,
                    (&context, deadline, &stop, observers, &proposed),
                    attempt.as_deref_mut(),
                )
                .await?
            }
            (Self::Grant(session), ExecutionTerms::Grant { resource }) => {
                run_grant(
                    SessionSource::Direct(session),
                    request,
                    resource,
                    (&context, deadline, &stop, observers, &proposed),
                    attempt.as_deref_mut(),
                )
                .await?
            }
            _ => return Err(pre(ExecutionError::Identity)),
        };
        if let Some(deliver) = deliver {
            hand_over(&context, deadline, &completed, deliver)
                .await
                .map_err(committed)?;
            if let Some(attempt) = attempt {
                attempt.reported().map_err(committed)?;
            }
        }
        Ok(completed)
    }
}

/// A command borrows its session; a gateway releases the proposal lock while
/// collecting output, then takes it again for the accounting transition.
pub(crate) enum SessionSource<'a, S> {
    Direct(&'a mut S),
    Shared(
        &'a tokio::sync::Mutex<Option<S>>,
        Option<&'a tokio::sync::Mutex<()>>,
    ),
}
enum SessionBorrow<'a, S> {
    Direct(&'a mut S),
    Shared {
        session: tokio::sync::MutexGuard<'a, Option<S>>,
        _exchange: Option<tokio::sync::MutexGuard<'a, ()>>,
    },
}
impl<S> SessionSource<'_, S> {
    async fn borrow(&mut self) -> SessionBorrow<'_, S> {
        match self {
            Self::Direct(session) => SessionBorrow::Direct(session),
            Self::Shared(session, exchanges) => SessionBorrow::Shared {
                session: session.lock().await,
                _exchange: match exchanges {
                    Some(lock) => Some(lock.lock().await),
                    None => None,
                },
            },
        }
    }
}
impl<S> SessionBorrow<'_, S> {
    fn get(&mut self) -> Result<&mut S> {
        match self {
            Self::Direct(session) => Ok(session),
            Self::Shared { session, .. } => session.as_mut().ok_or(ExecutionError::Identity),
        }
    }
}

/// The request's deadline and the clock it is waited on, its stop, its
/// observers, and whether its proposal may have left.
type RunControls<'a> = (
    &'a commonware_runtime::tokio::Context,
    Option<SystemTime>,
    &'a Stop,
    ExecutionObservers,
    &'a Arc<AtomicBool>,
);

pub(crate) async fn run_paid(
    mut source: SessionSource<'_, PaidWorkSession>,
    request: &WorkRequest,
    price: u64,
    signer: &ProducerSigningKey,
    (context, deadline, stop, observers, proposed): RunControls<'_>,
    mut attempt: Option<&mut ExecutionAttempt>,
) -> Attempted<Completed> {
    let recover = matches!(source, SessionSource::Direct(_));
    let mut held = before_proposal(context, deadline, stop, None, source.borrow()).await?;
    let session = held.get().map_err(pre)?;
    let input = request
        .admitted(
            session.descriptor().invocation_policy(),
            session.assurance(),
            true,
        )
        .map_err(pre);
    let tracked = attempt.is_some();
    let mut purchase = match attempt.as_deref_mut() {
        Some(attempt) => {
            let purchase = attempt.paid_on(session).map_err(pre)?;
            if purchase.has_proposal_intent() {
                return Err(committed(ExecutionError::RecoveryRequired));
            }
            Some(purchase)
        }
        None => None,
    };
    // Fresh admission runs only after any prior proposal intent is routed to recovery.
    let job = Job::from_input(price, input?)
        .map_err(pre)?
        .with_source_hints(request.source_hints());
    // An untracked request first resumes the channel's retained work; it
    // never proposes this request, so its failure leaves fallback open. A
    // tracked attempt recovers only itself.
    if recover && !tracked && session.needs_recovery() {
        before_proposal(
            context,
            deadline,
            stop,
            None,
            session.run(None, &crate::paid_client::empty_content(), true, None),
        )
        .await?
        .map_err(pre)?;
    }
    // The proposal nonce is journaled before its signature is released.
    let floor = session
        .with_state(|state| state.proposal_nonce_high_water(state.side()))
        .await
        .map_err(pre)?;
    let result = before_proposal(
        context,
        deadline,
        stop,
        Some(proposed),
        session.propose_job(&job, signer, proposed, purchase.as_deref_mut()),
    )
    .await?;
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            let uncertain = matches!(
                &error,
                crate::transact::TransactError::Client(
                    crate::paid_client::PaidClientError::Propose(
                        hellas_channel::work::ProposeError::Store(
                            hellas_channel::work_store::WorkStoreError::Journal(_)
                        )
                    )
                )
            );
            let after = session
                .with_state(|state| state.proposal_nonce_high_water(state.side()))
                .await
                .ok();
            return Err(
                if !proposed.load(Ordering::Acquire) && !uncertain && after == Some(floor) {
                    pre(error)
                } else {
                    committed(error)
                },
            );
        }
    };
    drop(held);
    let collected = within(
        context,
        deadline,
        result.collect(
            observers.progress.as_ref(),
            observers.accepted.as_ref(),
            observers.verified.as_ref(),
            purchase.as_deref_mut(),
        ),
    )
    .await?
    .map_err(committed)?;
    let mut held = within(context, deadline, source.borrow()).await?;
    let session = held.get().map_err(committed)?;
    let result = within(context, deadline, session.pay(collected))
        .await?
        .map_err(committed)?;
    if let Some(purchase) = purchase
        && result.payable
    {
        purchase.paid(result.work_id).map_err(committed)?;
    }
    drop(held);
    let finished = result.payable;
    let completed = paid_completed(result);
    if let Some(attempt) = attempt {
        attempt
            .complete(
                completed.work_id,
                &completed.output,
                completed.transcript.clone(),
                finished,
                completed.paid.map(|paid| PaidDelivery {
                    channel_id: paid.channel_id,
                    setup_id: paid.setup_id.to_bytes(),
                    provider_key: completed.provider_key,
                }),
            )
            .map_err(committed)?;
    }
    Ok(completed)
}

pub(crate) fn paid_completed(result: crate::paid_client::PaidWorkResult) -> Completed {
    Completed {
        work_id: result.work_id,
        output: result.output.clone(),
        transcript: result.transcript.clone(),
        provider_key: result.provider_key,
        paid: Some(PaidReceipt {
            price: if result.payable { result.job_price } else { 0 },
            channel_id: result.channel_id,
            setup_id: result.setup_id,
            settled: None,
        }),
        live: Some(ExecutionResult::Paid(Box::new(result))),
    }
}

/// After acceptance, a stop requests cancellation. On confirmation, retire
/// the accepted job from the grant client journal. Otherwise keep collecting
/// within the existing deadlines.
pub(crate) async fn run_grant(
    mut source: SessionSource<'_, crate::grant_client::GrantSession>,
    request: &WorkRequest,
    resource: ResourceId,
    (context, deadline, stop, observers, proposed): RunControls<'_>,
    mut attempt: Option<&mut ExecutionAttempt>,
) -> Attempted<Completed> {
    let mut held = before_proposal(context, deadline, stop, None, source.borrow()).await?;
    let session = held.get().map_err(pre)?;
    let tracker = match attempt.as_deref_mut() {
        Some(attempt) => {
            let tracker = attempt.grant_on(session).map_err(pre)?;
            if tracker.record.work.is_some() {
                return Err(committed(ExecutionError::RecoveryRequired));
            }
            Some(tracker)
        }
        None => None,
    };
    let assurance = session.assurance();
    before_proposal(context, deadline, stop, None, async {
        session.recover().await?;
        session.refresh().await
    })
    .await?
    .map_err(pre)?;
    // Re-admit the original request under the refreshed resource terms.
    let policy = session
        .offer()
        .offer()
        .grant
        .policies
        .iter()
        .find(|policy| policy.resource == resource)
        .ok_or(pre(ExecutionError::Identity))?;
    let input = request
        .admitted(&policy.invocation_policy, assurance, false)
        .map_err(pre)?;
    let prepared = prepare_grant_input(
        &input,
        policy,
        session.offer(),
        session.execution_signer(),
        assurance,
    )
    .map_err(pre)?;
    let content = input.content();
    let result = before_proposal(
        context,
        deadline,
        stop,
        Some(proposed),
        session.propose_resource(
            resource,
            prepared,
            &content,
            &request.source_hints(),
            Some(proposed),
            tracker.map(|tracker| tracker as &mut dyn crate::grant_client::ProposalJournal),
        ),
    )
    .await?;
    let result = result.map_err(|error| {
        if !proposed.load(Ordering::Acquire) && session.store().book().pending_proposal().is_none()
        {
            pre(error)
        } else {
            committed(error)
        }
    })?;
    drop(held);
    let work = result.work_id();
    let collected = within(
        context,
        deadline,
        result.collect_with_cancel(
            observers.progress,
            observers.accepted,
            observers.verified,
            Some(stop),
        ),
    )
    .await?;
    let mut held = within(context, deadline, source.borrow()).await?;
    let session = held.get().map_err(committed)?;
    let collected = match collected {
        Ok(collected) => collected,
        Err(crate::grant_client::GrantClientError::Cancelled) => {
            within(context, deadline, session.cancelled(work))
                .await?
                .map_err(committed)?;
            return Err(AttemptError::Stopped(RequestStopped::Disconnected));
        }
        Err(error) => return Err(committed(error)),
    };
    let result = within(context, deadline, session.complete(collected))
        .await?
        .map_err(committed)?;
    drop(held);
    let finished =
        result.result.outcome == hellas_channel::model::work::WorkResultOutcome::Finished;
    let completed = grant_completed(result)?;
    if let Some(attempt) = attempt {
        attempt
            .complete(
                completed.work_id,
                &completed.output,
                completed.transcript.clone(),
                finished,
                None,
            )
            .map_err(committed)?;
    }
    Ok(completed)
}

pub(crate) fn grant_completed(
    result: crate::grant_client::GrantWorkResult,
) -> Attempted<Completed> {
    Ok(Completed {
        work_id: result.work_id,
        transcript: hellas_channel::model::work::encode_transcript(&result.events)
            .map_err(|_| committed(ExecutionError::Identity))?,
        output: result.output.clone(),
        provider_key: result.provider_key,
        paid: None,
        live: Some(ExecutionResult::Grant(Box::new(result))),
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletionReceipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    paid: Option<PaidDelivery>,
    format: String,
    input: [u8; 32],
    terms: ExecutionTerms,
    work: [u8; 32],
    output: hellas_rpc::ContentId,
    transcript: hellas_rpc::ContentRef,
    finished: bool,
    retained: bool,
    reported: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedResult {
    output: hellas_rpc::protocol::invocation::output::InvocationOutput,
    transcript: serde_bytes::ByteBuf,
}
/// Verified bytes retained for repeated caller delivery without execution.
pub struct RetainedExecutionResult {
    pub output: hellas_rpc::protocol::invocation::output::InvocationOutput,
    pub transcript: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
struct PaidDelivery {
    channel_id: Digest,
    setup_id: [u8; 32],
    provider_key: hellas_auth::PublicKey,
}

const MAX_RESULT_RECEIPT_BYTES: usize =
    2 * hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES + 4096;

impl ExecutionAttempt {
    /// Paid sidecars follow the selected store's policy. Grant attempts live at
    /// a caller-chosen path with no store policy and keep the durable write.
    fn sidecar_durability(&self) -> hellas_private::Durability {
        match &self.record {
            AttemptRecord::Paid(purchase) => purchase.durability(),
            AttemptRecord::Grant(_) => hellas_private::Durability::Power,
        }
    }
    fn sidecar(&self, suffix: &str) -> Result<PathBuf> {
        let name = self.path.file_name().ok_or(ExecutionError::Identity)?;
        let digest = Digest::hash(name.as_encoded_bytes());
        let directory = self
            .path
            .parent()
            .ok_or(ExecutionError::Identity)?
            .join(".hellas-execution");
        Ok(directory.join(format!("{}{suffix}", hex::encode(digest.as_bytes()))))
    }
    fn read_receipt(&self) -> Result<Option<CompletionReceipt>> {
        let path = self.sidecar(".receipt")?;
        let bytes = match hellas_private::read_bounded_regular_file(&path, 4096) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let receipt: CompletionReceipt = serde_json::from_slice(&bytes)?;
        if receipt.format != WORK_COMPLETION_FORMAT
            || receipt.input != *self.input.as_bytes()
            || receipt.terms != self.terms
        {
            return Err(ExecutionError::Identity);
        }
        let work = match &self.record {
            AttemptRecord::Paid(purchase) => purchase.work_id().map(|id| *id.as_bytes()),
            AttemptRecord::Grant(attempt) => attempt.record.work,
        };
        if work != Some(receipt.work) {
            return Err(ExecutionError::Identity);
        }
        Ok(Some(receipt))
    }
    fn complete(
        &mut self,
        work: Digest,
        output: &hellas_rpc::protocol::invocation::output::InvocationOutput,
        transcript: Vec<u8>,
        finished: bool,
        paid: Option<PaidDelivery>,
    ) -> Result<()> {
        if self.read_receipt()?.is_some() {
            return Err(ExecutionError::RecoveryRequired);
        }
        if transcript.len() > hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES {
            return Err(ExecutionError::Identity);
        }
        let output_id = output.content_id().map_err(|_| ExecutionError::Identity)?;
        let transcript_ref = hellas_rpc::ContentRef::for_bytes(&transcript);
        let artifact = RetainedResult {
            output: output.clone(),
            transcript: transcript.into(),
        };
        let bytes =
            hellas_rpc::protocol::value::encode_bounded(&artifact, MAX_RESULT_RECEIPT_BYTES)
                .map_err(|_| ExecutionError::Identity)?;
        let durability = self.sidecar_durability();
        let path = self.sidecar(".result")?;
        durability.create_dir_all(path.parent().ok_or(ExecutionError::Identity)?)?;
        durability.write_atomically(&path, ".writing", &bytes)?;
        let receipt = CompletionReceipt {
            paid,
            format: WORK_COMPLETION_FORMAT.into(),
            input: *self.input.as_bytes(),
            terms: self.terms,
            work: *work.as_bytes(),
            output: output_id,
            transcript: transcript_ref,
            finished,
            retained: true,
            reported: false,
        };
        let path = self.sidecar(".receipt")?;
        durability.write_atomically(&path, ".writing", &serde_json::to_vec(&receipt)?)?;
        Ok(())
    }
    /// Read retained bytes locally; missing bytes are distinct from execution status.
    pub fn retained_result(&self) -> Result<Option<RetainedExecutionResult>> {
        let Some(receipt) = self.read_receipt()? else {
            return Ok(None);
        };
        if !receipt.retained {
            return Ok(None);
        }
        let bytes = match hellas_private::read_bounded_regular_file(
            &self.sidecar(".result")?,
            MAX_RESULT_RECEIPT_BYTES,
        ) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let artifact: RetainedResult =
            hellas_rpc::protocol::value::decode_canonical_bounded(&bytes, MAX_RESULT_RECEIPT_BYTES)
                .map_err(|_| ExecutionError::Identity)?;
        if artifact
            .output
            .content_id()
            .map_err(|_| ExecutionError::Identity)?
            != receipt.output
            || hellas_rpc::ContentRef::for_bytes(&artifact.transcript) != receipt.transcript
        {
            return Err(ExecutionError::Identity);
        }
        Ok(Some(RetainedExecutionResult {
            output: artifact.output,
            transcript: artifact.transcript.into_vec(),
        }))
    }
    /// Load paid delivery without opening a channel or proposing work again.
    pub fn retained_paid_result(&self) -> Result<Option<Completed>> {
        let Some(retained) = self.retained_result()? else {
            let facts = self.inspect()?;
            if facts.payment == Payment::Paid || facts.reported || self.read_receipt()?.is_some() {
                return Err(ExecutionError::ResultUnavailable);
            }
            return Ok(None);
        };
        let receipt = self.read_receipt()?.ok_or(ExecutionError::Identity)?;
        let ExecutionTerms::Paid { price } = receipt.terms else {
            return Err(ExecutionError::Identity);
        };
        let paid = receipt.paid.ok_or(ExecutionError::Identity)?;
        let AttemptRecord::Paid(purchase) = &self.record else {
            return Err(ExecutionError::Identity);
        };
        let setup_id = hellas_channel::model::bundle::SetupId::from_bytes(paid.setup_id);
        if purchase.bound_channel() != Some((paid.channel_id, setup_id)) {
            return Err(ExecutionError::Identity);
        }
        Ok(Some(Completed {
            output: retained.output,
            transcript: retained.transcript,
            work_id: Digest::from_bytes(receipt.work),
            provider_key: paid.provider_key,
            paid: Some(PaidReceipt {
                // An unfinished result was retired unpaid.
                price: if receipt.finished { price } else { 0 },
                channel_id: paid.channel_id,
                setup_id,
                settled: None,
            }),
            live: None,
        }))
    }

    /// Delete this attempt's retained output and transcript, including interrupted
    /// writes. Keep its identifiers, payment outcome and delivery acknowledgement.
    /// Safe to repeat after a crash; this never permits another execution.
    pub fn purge_result(&mut self) -> Result<()> {
        let durability = self.sidecar_durability();
        if let Some(mut receipt) = self.read_receipt()?
            && receipt.retained
        {
            receipt.retained = false;
            durability.write_atomically(
                &self.sidecar(".receipt")?,
                ".writing",
                &serde_json::to_vec(&receipt)?,
            )?;
        }
        let path = self.sidecar(".result")?;
        let directory = path.parent().ok_or(ExecutionError::Identity)?;
        let name = path.file_name().ok_or(ExecutionError::Identity)?;
        let prefix = format!(".{}.", name.to_string_lossy());
        let entries = match std::fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = entry?;
            let entry_name = entry.file_name();
            let interrupted = entry_name
                .to_str()
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".writing"));
            if entry_name == name || interrupted {
                std::fs::remove_file(entry.path())?;
            }
        }
        durability.sync_directory(directory)?;
        Ok(())
    }

    /// Record delivery only after the caller has committed its own result.
    pub fn reported(&mut self) -> Result<()> {
        let mut receipt = self
            .read_receipt()?
            .ok_or(ExecutionError::RecoveryRequired)?;
        if !receipt.reported {
            receipt.reported = true;
            self.sidecar_durability().write_atomically(
                &self.sidecar(".receipt")?,
                ".writing",
                &serde_json::to_vec(&receipt)?,
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acceptance {
    Unknown,
    Accepted,
    Rejected,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Terminal {
    Unknown,
    Verified,
    Rejected,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payment {
    NotApplicable,
    Pending,
    Unpaid,
    Paid,
}
/// Orthogonal local facts; unavailable bytes are not a retry instruction.
#[derive(Debug)]
pub struct ExecutionFacts {
    pub target_bound: bool,
    pub channel_bound: bool,
    pub work: Option<Digest>,
    pub acceptance: Acceptance,
    pub terminal: Terminal,
    pub payment: Payment,
    pub result_available: bool,
    pub reported: bool,
}
impl ExecutionAttempt {
    pub(crate) fn expired_before_acceptance(&self) -> bool {
        matches!(&self.record, AttemptRecord::Paid(purchase) if purchase.never_accepted())
    }

    /// Bounded local inspection; does not open a session or modify markers.
    pub fn inspect(&self) -> Result<ExecutionFacts> {
        let receipt = self.read_receipt()?;
        let (target_bound, channel_bound, work, acceptance, terminal, payment) = match &self.record
        {
            AttemptRecord::Paid(purchase) => {
                let outcome = purchase.outcome();
                (
                    purchase.has_target(),
                    purchase.has_proposal_intent(),
                    purchase.work_id(),
                    if purchase.never_accepted() {
                        Acceptance::Rejected
                    } else if purchase.work_id().is_some() {
                        Acceptance::Accepted
                    } else {
                        Acceptance::Unknown
                    },
                    match outcome {
                        Some((_, true)) => Terminal::Verified,
                        Some((_, false)) => Terminal::Rejected,
                        None => Terminal::Unknown,
                    },
                    match outcome {
                        Some((_, true)) => Payment::Paid,
                        Some((_, false)) => Payment::Unpaid,
                        None => Payment::Pending,
                    },
                )
            }
            AttemptRecord::Grant(attempt) => (
                attempt.record.target.is_some(),
                attempt.record.channel.is_some(),
                attempt.record.work.map(Digest::from_bytes),
                if attempt.record.rejected {
                    Acceptance::Rejected
                } else if receipt.is_some() {
                    Acceptance::Accepted
                } else {
                    Acceptance::Unknown
                },
                if attempt.record.rejected {
                    Terminal::Rejected
                } else if let Some(receipt) = &receipt {
                    if receipt.finished {
                        Terminal::Verified
                    } else {
                        Terminal::Rejected
                    }
                } else {
                    Terminal::Unknown
                },
                Payment::NotApplicable,
            ),
        };
        Ok(ExecutionFacts {
            target_bound,
            channel_bound,
            work,
            acceptance,
            terminal,
            payment,
            result_available: self.retained_result()?.is_some(),
            reported: receipt.as_ref().is_some_and(|receipt| receipt.reported),
        })
    }
}

impl<'a> ExecutionSession<'a> {
    /// Reconcile only the bound work. This never allocates a nonce or proposes
    /// another execution, though a previously verified paid result may be paid.
    pub async fn recover(&mut self, attempt: &mut ExecutionAttempt) -> Result<ExecutionFacts> {
        match self {
            Self::Paid(session) => {
                let purchase = attempt.paid_on(session)?;
                let accepted = session
                    .with_state(|state| purchase.reconcile(state))
                    .await??;
                if purchase.outcome().is_none()
                    && let Some(work) = accepted
                    && session.recover_verified_payment(work).await?
                {
                    purchase.paid(work)?;
                }
                return attempt.inspect();
            }
            Self::Grant(session) => {
                let tracker = attempt.grant_on(session)?;
                if let Some(work) = tracker.record.work.map(Digest::from_bytes) {
                    if tracker.record.rejected {
                        session.resolve_recorded_refusal(work).await?;
                        return attempt.inspect();
                    }
                    match session.store().book().pending_proposal() {
                        Some(pending) if pending != work => return Err(ExecutionError::Identity),
                        Some(_) => {
                            session.recover_tracked(Some(tracker)).await?;
                        }
                        None => {
                            if session.store().book().job_by_id(work).is_some_and(|job| {
                                job.phase() == hellas_channel::work_store::JobPhase::HalfSigned
                            }) {
                                tracker.record.rejected = true;
                                tracker.persist()?;
                            }
                        }
                    }
                    let observed =
                        session.store().book().job_by_id(work).map(|job| {
                            (job.phase(), job.result().map(|(result, _)| result.outcome))
                        });
                    let mut facts = attempt.inspect()?;
                    if let Some((phase, terminal)) = observed {
                        if phase != hellas_channel::work_store::JobPhase::HalfSigned {
                            facts.acceptance = Acceptance::Accepted;
                        }
                        if let Some(outcome) = terminal {
                            facts.terminal = if outcome
                                == hellas_channel::model::work::WorkResultOutcome::Finished
                            {
                                Terminal::Verified
                            } else {
                                Terminal::Rejected
                            };
                        }
                    }
                    return Ok(facts);
                }
            }
        }
        attempt.inspect()
    }
}

impl ExecutionAttempt {
    /// Resolve this paid attempt by closing its original retained channel when
    /// needed. No input, provider connection, proposal or funding is required.
    /// Shut down any session owning that channel first. Cancellation preserves
    /// acceptance and close records; reopening by identifiers can finish it.
    pub async fn settle_paid(
        &mut self,
        options: &PaidWorkOptions,
        owner: hellas_auth::authority::PrincipalId,
        signer: &hellas_kernel::Secp256k1Signer,
    ) -> Result<ExecutionFacts> {
        let AttemptRecord::Paid(purchase) = &mut self.record else {
            return Err(ExecutionError::Identity);
        };
        purchase.ensure_state_key(&options.config.chain.state_key())?;
        if !purchase.matches_target(&PurchaseTarget {
            network: options.config.network().as_str().into(),
            provider: options.provider,
        }) {
            return Err(ExecutionError::Identity);
        }
        crate::paid_client::settle_attempt(options, purchase, owner, signer).await?;
        self.inspect()
    }

    /// Inspect the canonical grant journal without opening a network session or
    /// changing its clock. The caller supplies its existing session options.
    pub async fn inspect_grant(
        &self,
        options: &crate::grant_client::GrantSessionOptions,
    ) -> Result<ExecutionFacts> {
        let mut facts = self.inspect()?;
        let AttemptRecord::Grant(tracker) = &self.record else {
            return Err(ExecutionError::Identity);
        };
        let Some(work) = tracker.record.work.map(Digest::from_bytes) else {
            return Ok(facts);
        };
        let offer = options.target.offer();
        let provider = hellas_client::ProviderAddress::of(&offer.provider)
            .map_err(crate::grant_client::GrantClientError::from)?;
        let target = GrantTarget {
            network: offer.network.as_str().into(),
            provider,
        };
        if tracker.record.target.as_ref() != Some(&target) {
            return Err(ExecutionError::Identity);
        }
        let client = grant_channel_client(options)?;
        let channel = offer.channel(client);
        if tracker.record.channel != Some(channel) {
            return Err(ExecutionError::Identity);
        }
        let state = hellas_authority::work_store::grant::GrantChannelState {
            id: channel,
            grant: offer.grant.id,
            generation: offer.generation,
            client,
        };
        let directory = options
            .journal_root
            .child(hex::encode(channel.0.as_bytes()));
        let observed = hellas_authority::work_store::grant::GrantClientStore::inspect_work(
            &directory,
            offer.network,
            offer.provider.clone(),
            state,
            work,
        )
        .await
        .map_err(crate::grant_client::GrantClientError::from)?;
        if let Some(observed) = observed {
            if observed.phase != hellas_channel::work_store::JobPhase::HalfSigned {
                facts.acceptance = Acceptance::Accepted;
            } else if !observed.pending {
                facts.acceptance = Acceptance::Rejected;
                facts.terminal = Terminal::Rejected;
            }
            if let Some(result) = observed.result {
                facts.terminal = if result.result.outcome
                    == hellas_channel::model::work::WorkResultOutcome::Finished
                {
                    Terminal::Verified
                } else {
                    Terminal::Rejected
                };
            }
        }
        Ok(facts)
    }
}
