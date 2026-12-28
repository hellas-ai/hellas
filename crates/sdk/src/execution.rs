//! The one engine behind [`crate::node::Target`]: proposal, collection,
//! payment and the durable attempt that tracks them.
use crate::gateway_work::WorkRequest;
use crate::job::{Job, JobInput};
use crate::node::operations::{Catalog, Change, Completion, Operation, Row, fixed};
use crate::paid_client::{OpenFunding, PaidWorkResult, PaidWorkSession};
use crate::transact::{Purchase, PurchaseError, PurchaseTarget};
use commonware_runtime::Clock as _;
use hellas_auth::{Digest, ProducerSigningKey, authority::ResourceId};
use hellas_authority::work_store::grant::GrantChannelState;
use hellas_channel::model::grant::{
    ChannelId, GrantJobAuthorizationV1, grant_channel_id, grant_work_id,
};
use hellas_channel::model::work::PrivateRecord;
use hellas_channel::work::PaidProgress;
use hellas_channel::work_store::StorageOutcome;
use hellas_client::grant::Journaled;
use hellas_kernel::NetworkId;
use hellas_rpc::protocol::content::encode_reference;
use serde::{Deserialize, Serialize};
use std::borrow::BorrowMut;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

#[cfg(any(test, feature = "integration-tests"))]
pub mod engine;
pub(crate) mod local;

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
        "retained paid result lacks the required Apple assurance or pins. No new purchase was made."
    )]
    InsufficientEvidence,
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
    Grant(#[from] hellas_client::grant::GrantClientError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl ExecutionError {
    /// An open or recovery step can lose its writer before a proposal is
    /// visible in memory. Preserve that outcome through each protocol wrapper.
    pub(crate) fn storage_outcome(&self) -> Option<StorageOutcome> {
        use hellas_client::grant::GrantClientError as Grant;
        match self {
            Self::Grant(Grant::Store(error)) => error.storage_outcome(),
            Self::Grant(Grant::Attempt(_))
            | Self::Purchase(PurchaseError::Commit(_))
            | Self::Transaction(crate::transact::TransactError::Purchase(PurchaseError::Commit(
                _,
            )))
            | Self::Stopped(RequestStopped::WriteInterrupted) => Some(StorageOutcome::Uncertain),
            Self::Paid(error)
            | Self::Transaction(crate::transact::TransactError::Client(error)) => {
                error.storage_outcome()
            }
            _ => None,
        }
    }

    pub fn unsupported_method(&self) -> bool {
        use hellas_client::grant::GrantClientError;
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

pub(crate) struct GrantAttempt {
    operation: Operation,
}
impl GrantAttempt {
    /// A retained proposal must bind every part of this grant attempt.
    fn checked_resource(&self) -> Result<ResourceId> {
        let row = self.operation.row();
        let resource = ResourceId(Digest::from_bytes(fixed(row.resource.as_ref())?));
        if row.bound != 0 {
            row.provider()?;
        }
        let Some(encoded) = &row.authorization else {
            if row.work.is_some() || row.disposition.is_some() {
                return Err(ExecutionError::Identity);
            }
            return Ok(resource);
        };
        let authorization =
            GrantJobAuthorizationV1::decode(encoded).map_err(|_| ExecutionError::Identity)?;
        let network = NetworkId::new(&row.network).ok_or(ExecutionError::Identity)?;
        if row.bound == 0
            || row.channel.as_deref() != Some(authorization.channel_id.0.as_bytes())
            || resource != authorization.resource_id
            || row.grant_id.as_deref() != Some(&authorization.grant_id.0)
            || row.generation.as_deref() != Some(&authorization.generation.to_be_bytes())
            || row.work_id() != Some(grant_work_id(network, &authorization))
        {
            return Err(ExecutionError::Identity);
        }
        Ok(resource)
    }

    /// Check the entire grant identity before reading output or using a live channel.
    fn check(
        &self,
        directory: &hellas_private::StoreLocation,
        target: ExecutionTarget,
        mut channel: GrantChannelState,
    ) -> Result<GrantChannelState> {
        let row = self.operation.row();
        if self.operation.directory() != directory
            || row.network != target.network.as_str()
            || row.provider()? != target.provider
            || row.owner != channel.client.principal.as_bytes()
            || row.holder.as_deref() != Some(channel.client.node.as_bytes())
            || row.grant_id.as_deref() != Some(&channel.grant.0)
        {
            return Err(ExecutionError::Identity);
        }
        self.checked_resource()?;
        if let Some(bound) = &row.channel {
            // Standing may have advanced a stale offer at the original open.
            let generation = u64::from_be_bytes(fixed(row.generation.as_ref())?);
            let id = grant_channel_id(
                target.network,
                target.provider.enrollment,
                channel.grant,
                channel.client,
                generation,
            );
            if generation < channel.generation || bound.as_slice() != id.0.as_bytes() {
                return Err(ExecutionError::Identity);
            }
            channel.id = id;
            channel.generation = generation;
        } else if row.generation.is_some() {
            return Err(ExecutionError::Identity);
        }
        Ok(channel)
    }

    async fn bind_channel(&mut self, session: &hellas_client::grant::GrantSession) -> Result<()> {
        let channel = session.store().channel();
        let target = ExecutionTarget {
            network: session.network(),
            provider: session.provider()?,
        };
        let checked = self.check(session.journal_root(), target, channel.clone())?;
        if self.operation.row().bound == 0 || checked.id != channel.id {
            return Err(ExecutionError::Identity);
        }
        if self.operation.row().channel.is_none() {
            let mut row = self.operation.row().clone();
            row.channel = Some(channel.id.0.as_bytes().into());
            row.generation = Some(channel.generation.to_be_bytes().into());
            self.operation.commit(row, Change::None).await?;
        }
        Ok(())
    }

    /// Only a provider refusal of this particular work permits a replacement.
    async fn proposal(
        &mut self,
        refused: Option<Digest>,
        authorization: &GrantJobAuthorizationV1,
        work: Digest,
    ) -> Result<()> {
        let mut row = self.operation.row().clone();
        if refused.is_none() && row.work.is_some() {
            return Err(ExecutionError::RecoveryRequired);
        }
        if row.work_id() != refused
            || (row.disposition == Some(0)) != refused.is_some()
            || row.channel.as_deref() != Some(authorization.channel_id.0.as_bytes())
            || row.resource.as_deref() != Some(authorization.resource_id.0.as_bytes())
            || row.grant_id.as_deref() != Some(&authorization.grant_id.0)
            || row.generation.as_deref() != Some(&authorization.generation.to_be_bytes())
        {
            return Err(ExecutionError::Identity);
        }
        row.authorization = Some(authorization.encode());
        row.work = Some(work.as_bytes().into());
        row.disposition = None;
        Ok(self.operation.commit(row, Change::None).await?)
    }

    /// Record that `work` was refused, or accepted and then cancelled.
    async fn conclude(&mut self, work: Digest, disposition: i64) -> Result<()> {
        if self.operation.row().work_id() != Some(work) {
            return Err(ExecutionError::Identity);
        }
        if self.operation.row().disposition.is_none() {
            let mut row = self.operation.row().clone();
            row.disposition = Some(disposition);
            self.operation.commit(row, Change::None).await?;
        }
        Ok(())
    }
}
impl hellas_client::grant::ProposalJournal for GrantAttempt {
    fn bind_proposal<'a>(
        &'a mut self,
        authorization: &'a GrantJobAuthorizationV1,
        work: Digest,
    ) -> Journaled<'a> {
        Box::pin(async move { Ok(self.proposal(None, authorization, work).await?) })
    }
    fn rebind_proposal<'a>(
        &'a mut self,
        refused: Digest,
        authorization: &'a GrantJobAuthorizationV1,
        work: Digest,
    ) -> Journaled<'a> {
        Box::pin(async move { Ok(self.proposal(Some(refused), authorization, work).await?) })
    }
    fn mark_rejected(&mut self, work: Digest) -> Journaled<'_> {
        Box::pin(async move { Ok(self.conclude(work, REFUSED).await?) })
    }
}

/// How a grant's work ended without a result.
const REFUSED: i64 = 0;
const CANCELLED: i64 = 1;

enum AttemptRecord {
    Paid(Purchase),
    Grant(GrantAttempt),
}
/// The one live handle to an operation, holding identifiers and verified results.
pub struct ExecutionAttempt {
    input: Digest,
    terms: ExecutionTerms,
    record: AttemptRecord,
    newly_bound: bool,
    /// Whether to collect the proposal already recorded, not just report it.
    resume: bool,
    apple_enrollment: Option<Box<RetainedEnrollment>>,
    /// The result given to this attempt's caller, which alone it may report.
    handed: std::sync::OnceLock<Completion>,
}
impl ExecutionAttempt {
    /// Own the purchase `row` describes on `chain`, reserving it if `create`.
    pub(crate) async fn purchase(
        chain: &hellas_chain::chain_dir::ChainDir,
        row: &Row,
        create: bool,
    ) -> Result<Self> {
        let purchase = Purchase::open(chain, row, create).await?;
        let price = row.paid_price()?;
        Self::new(
            row,
            ExecutionTerms::Paid { price },
            AttemptRecord::Paid(purchase),
        )
    }

    /// Own the grant attempt `row` describes beside its `channels`.
    pub(crate) async fn grant(
        channels: &hellas_private::StoreLocation,
        row: &Row,
        create: bool,
    ) -> Result<Self> {
        let catalog = Catalog::grants(channels, create)
            .await?
            .ok_or(PurchaseError::Identity)?;
        if create {
            catalog.reserve(row).await?;
        }
        let attempt = GrantAttempt {
            operation: catalog.own(row).await?,
        };
        let resource = attempt.checked_resource()?;
        let record = AttemptRecord::Grant(attempt);
        Self::new(row, ExecutionTerms::Grant { resource }, record)
    }

    fn new(row: &Row, terms: ExecutionTerms, record: AttemptRecord) -> Result<Self> {
        Ok(Self {
            input: Digest::from_bytes(fixed(Some(&row.input))?),
            terms,
            record,
            newly_bound: false,
            resume: false,
            apple_enrollment: None,
            handed: Default::default(),
        })
    }

    pub async fn bind_target(&mut self, target: ExecutionTarget) -> Result<()> {
        self.newly_bound |= self
            .operation_mut()
            .bind_target(target.network.as_str(), target.provider)
            .await?;
        Ok(())
    }

    pub(crate) fn has_proposal(&self) -> bool {
        match &self.record {
            AttemptRecord::Paid(purchase) => purchase.has_proposal_intent(),
            AttemptRecord::Grant(attempt) => attempt.operation.row().work.is_some(),
        }
    }

    /// Let the next run collect the proposal this attempt already made. Returns
    /// whether it made one.
    pub(crate) fn resume_proposal(&mut self) -> bool {
        self.resume = self.has_proposal();
        self.resume
    }

    pub(crate) fn matches(&self, input: &JobInput, terms: ExecutionTerms) -> Result<()> {
        if self.input != input.tracking_digest() || self.terms != terms {
            return Err(ExecutionError::Identity);
        }
        Ok(())
    }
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
    Grant(Box<hellas_client::grant::GrantWorkResult>),
}

#[derive(Clone, Copy, Debug)]
pub struct PaidReceipt {
    /// The job's price, or 0 when its result was retired unpaid.
    pub price: u64,
    pub channel_id: Digest,
    pub setup_id: hellas_channel::model::bundle::SetupId,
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
    #[error("write interrupted, reconcile the same operation before retrying")]
    WriteInterrupted,
}

/// Where an attempt stopped, which decides whether a pool may try another
/// provider. Only failures provably before this request's proposal may.
#[derive(Debug, thiserror::Error)]
pub enum AttemptError {
    #[error(transparent)]
    Stopped(RequestStopped),
    #[error(transparent)]
    PreProposal(Box<ExecutionError>),
    #[error(transparent)]
    Committed(Box<ExecutionError>),
}
impl From<RequestStopped> for AttemptError {
    fn from(stopped: RequestStopped) -> Self {
        match stopped {
            RequestStopped::WriteInterrupted => Self::Committed(Box::new(stopped.into())),
            _ => Self::Stopped(stopped),
        }
    }
}

impl AttemptError {
    /// A recorded provider binding survives open failures and reconnections.
    pub(crate) fn after_binding(self, bound: bool) -> Self {
        match self {
            Self::PreProposal(error) if bound => Self::Committed(error),
            other => other,
        }
    }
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

/// Hands a verified completion to its consumer.
pub type Delivery<'a> = Box<
    dyn FnOnce(&Completed) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>
        + Send
        + 'a,
>;

/// `operation` until `deadline`, waited on `context`.
pub async fn within<T>(
    context: &commonware_runtime::tokio::Context,
    deadline: Option<SystemTime>,
    operation: impl std::future::Future<Output = T>,
) -> std::result::Result<T, RequestStopped> {
    let Some(deadline) = deadline else {
        return Ok(operation.await);
    };
    // Keep large execution futures out of the nested deadline monitor.
    watch_stop(
        RequestStopped::Deadline,
        Box::pin(async move {
            tokio::select! {
                biased;
                output = operation => Some(output),
                () = context.sleep_until(deadline) => None,
            }
        }),
    )
    .await
}

// Drop the losing future inside the observer, including when an outer
// cancellation drops an inner deadline monitor with a commit in flight.
async fn watch_stop<T>(
    reason: RequestStopped,
    wait: impl std::future::Future<Output = Option<T>>,
) -> std::result::Result<T, RequestStopped> {
    let (output, interrupted) = hellas_channel::work_store::facts::watch_writes(wait).await;
    output.ok_or(if interrupted {
        RequestStopped::WriteInterrupted
    } else {
        reason
    })
}

/// Refuse work whose caller wait deadline has already elapsed.
pub(crate) fn check_deadline(
    context: &commonware_runtime::tokio::Context,
    deadline: Option<SystemTime>,
) -> std::result::Result<(), RequestStopped> {
    if deadline.is_some_and(|at| context.current() >= at) {
        return Err(RequestStopped::Deadline);
    }
    Ok(())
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
    check_deadline(context, deadline)?;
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
    watch_stop(
        RequestStopped::Disconnected,
        Box::pin(async move {
            tokio::pin!(operation);
            tokio::select! {
                biased;
                () = stop.clone() => {
                    if !proposed.is_some_and(|proposed| proposed.load(Ordering::Acquire)) {
                        return None;
                    }
                    Some(operation.await)
                }
                result = &mut operation => Some(result),
            }
        }),
    )
    .await
}

impl ExecutionAttempt {
    pub(crate) fn paid_purchase_mut(&mut self) -> Result<&mut Purchase> {
        match &mut self.record {
            AttemptRecord::Paid(purchase) => Ok(purchase),
            AttemptRecord::Grant(_) => Err(ExecutionError::Identity),
        }
    }

    /// Validate this purchase's home, owner, provider and terms before opening.
    /// A bound purchase may reopen only its own channel or signed wallet split.
    pub(crate) fn prepare_paid_open(
        &self,
        job: &Job,
        max_price: u64,
        chain: &hellas_chain::chain_dir::ChainDir,
        owner: hellas_auth::authority::PrincipalId,
        provider: hellas_client::ProviderAddress,
    ) -> Result<OpenFunding> {
        let AttemptRecord::Paid(purchase) = &self.record else {
            return Err(ExecutionError::Identity);
        };
        if job.price() > max_price {
            return Err(ExecutionError::Identity);
        }
        purchase
            .ensure_scope(chain, owner.as_bytes(), provider)
            .and_then(|()| purchase.ensure_job(job))
            .map_err(|_| ExecutionError::Identity)?;
        Ok(if purchase.bound_channel().is_some() {
            OpenFunding::Retained
        } else if let Some(id) = purchase.funding()? {
            OpenFunding::Replay(id)
        } else if !purchase.has_target() || self.newly_bound {
            OpenFunding::Fresh
        } else {
            OpenFunding::Retained
        })
    }

    /// Whether an earlier open durably bound this purchase to a provider.
    pub(crate) fn is_paid_bound(&self) -> bool {
        matches!(&self.record, AttemptRecord::Paid(purchase) if purchase.has_target() && !self.newly_bound)
    }

    pub(crate) async fn bind_paid_target_for_funding(
        &mut self,
        target: PurchaseTarget,
        funding: Option<[u8; 16]>,
    ) -> std::result::Result<(), crate::transact::PurchaseError> {
        let AttemptRecord::Paid(purchase) = &mut self.record else {
            return Err(crate::transact::PurchaseError::Identity);
        };
        purchase.bind_funding(target, funding).await?;
        self.newly_bound = false;
        Ok(())
    }

    pub(crate) fn ensure_paid_channel(
        &mut self,
        channel_id: Digest,
        setup_id: hellas_channel::model::bundle::SetupId,
    ) -> Result<()> {
        self.paid_purchase_mut()?
            .ensure_channel(channel_id, setup_id)?;
        Ok(())
    }

    /// This paid attempt's purchase, checked against the open session.
    fn paid_on(&mut self, session: &PaidWorkSession) -> Result<&mut Purchase> {
        let AttemptRecord::Paid(purchase) = &mut self.record else {
            return Err(ExecutionError::Identity);
        };
        purchase
            .ensure_chain(session)
            .map_err(|_| ExecutionError::Identity)?;
        self.newly_bound = false;
        let descriptor = session.descriptor();
        purchase.ensure_channel(descriptor.channel().id(), session.setup_id())?;
        self.apple_enrollment = session
            .apple_enrollment()
            .cloned()
            .map(RetainedEnrollment)
            .map(Box::new);
        Ok(purchase)
    }

    /// This grant attempt's record, checked against the open session.
    async fn grant_on(
        &mut self,
        session: &hellas_client::grant::GrantSession,
    ) -> Result<&mut GrantAttempt> {
        let AttemptRecord::Grant(tracker) = &mut self.record else {
            return Err(ExecutionError::Identity);
        };
        self.newly_bound = false;
        tracker.bind_channel(session).await?;
        Ok(tracker)
    }
}

type Attempted<T> = std::result::Result<T, AttemptError>;
pub(crate) fn pre<E: Into<ExecutionError>>(error: E) -> AttemptError {
    match error.into() {
        ExecutionError::Stopped(stopped) => stopped.into(),
        other if other.storage_outcome() == Some(StorageOutcome::Uncertain) => committed(other),
        other => AttemptError::PreProposal(Box::new(other)),
    }
}

pub(crate) fn committed<E: Into<ExecutionError>>(error: E) -> AttemptError {
    match error.into() {
        ExecutionError::Stopped(stopped) => stopped.into(),
        other => AttemptError::Committed(Box::new(other)),
    }
}

impl Completed {
    /// Commit evidence once, before attempting handoff. Paid and grant work
    /// determine whether the result finished under their own rules.
    async fn retain(
        self,
        attempt: Option<&mut ExecutionAttempt>,
        finished: bool,
    ) -> Attempted<Self> {
        if let Some(attempt) = attempt {
            attempt
                .complete(
                    self.work_id,
                    &self.output,
                    &self.transcript,
                    finished,
                    self.provider_key,
                )
                .await
                .map_err(committed)?;
        }
        Ok(self)
    }

    /// Offer the result to a sink that takes it now. Only its consumer knows
    /// when that is a delivery, so this never reports one.
    pub(crate) fn deliver(self, delivery: Option<Delivery<'_>>) -> Attempted<Self> {
        if let Some(deliver) = delivery {
            deliver(&self).map_err(|error| committed(ExecutionError::Delivery(error)))?;
        }
        Ok(self)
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

type ProposeControls<'a> = (
    &'a commonware_runtime::tokio::Context,
    Option<SystemTime>,
    &'a Stop,
    &'a Arc<AtomicBool>,
);

async fn lock_shared<'a, S>(
    session: &'a tokio::sync::Mutex<Option<S>>,
    exchanges: Option<&'a tokio::sync::Mutex<()>>,
) -> (
    tokio::sync::MutexGuard<'a, Option<S>>,
    Option<tokio::sync::MutexGuard<'a, ()>>,
) {
    let guard = session.lock().await;
    let exchange = match exchanges {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    (guard, exchange)
}

async fn propose_paid(
    session: &mut PaidWorkSession,
    recover: bool,
    request: &WorkRequest,
    price: u64,
    signer: &ProducerSigningKey,
    (context, deadline, stop, proposed): ProposeControls<'_>,
    attempt: Option<&mut ExecutionAttempt>,
) -> Attempted<crate::paid_client::PaidDelivery> {
    let input = request
        .admitted(
            session.descriptor().invocation_policy(),
            session.assurance(),
            true,
        )
        .map_err(pre);
    let tracked = attempt.is_some();
    let purchase = match attempt {
        Some(attempt) => {
            let resume = attempt.resume;
            let purchase = attempt.paid_on(session).map_err(pre)?;
            if purchase.has_proposal_intent() {
                let unresolved = || committed(ExecutionError::RecoveryRequired);
                if !resume || purchase.payment_pending() || purchase.outcome().is_some() {
                    return Err(unresolved());
                }
                let job = Job::from_input(price, input?)
                    .map_err(pre)?
                    .with_source_hints(request.source_hints());
                let resumed = session.resume_job(&job, signer, proposed, purchase);
                return within(context, deadline, resumed)
                    .await?
                    .map_err(committed)?
                    .ok_or_else(unresolved);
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
        before_proposal(context, deadline, stop, None, session.recover_retained())
            .await?
            .map_err(pre)?;
    }
    // The proposal nonce is committed before its signature is released.
    let floor = session
        .with_state(|state| state.proposal_nonce_high_water(state.side()))
        .await
        .map_err(pre)?;
    let result = before_proposal(
        context,
        deadline,
        stop,
        Some(proposed),
        session.propose_job(&job, signer, proposed, purchase),
    )
    .await?;
    match result {
        Ok(delivery) => Ok(delivery),
        Err(error) => {
            let after = session
                .with_state(|state| state.proposal_nonce_high_water(state.side()))
                .await
                .ok();
            Err(
                if !proposed.load(Ordering::Acquire) && after == Some(floor) {
                    pre(error)
                } else {
                    committed(error)
                },
            )
        }
    }
}

async fn collect_paid(
    delivery: crate::paid_client::PaidDelivery,
    (context, deadline, observers): (
        &commonware_runtime::tokio::Context,
        Option<SystemTime>,
        ExecutionObservers,
    ),
    attempt: Option<&mut ExecutionAttempt>,
) -> Attempted<PaidWorkResult> {
    let mut attempt = attempt;
    let purchase = attempt
        .as_deref_mut()
        .map(ExecutionAttempt::paid_purchase_mut)
        .transpose()
        .map_err(committed)?;
    let result = within(
        context,
        deadline,
        delivery.collect(
            observers.progress.as_ref(),
            observers.accepted.as_ref(),
            observers.verified.as_ref(),
            purchase,
        ),
    )
    .await?
    .map_err(committed)?;
    // The channel can certify payment before the reply arrives. Commit the
    // verified result and the pending action before either driver can pay.
    if let Some(attempt) = attempt {
        attempt
            .complete(
                result.work_id,
                &result.output,
                &result.transcript,
                result.payable,
                result.provider_key,
            )
            .await
            .map_err(committed)?;
    }
    Ok(result)
}

async fn pay_paid(
    session: &mut PaidWorkSession,
    collected: PaidWorkResult,
    (context, deadline): (&commonware_runtime::tokio::Context, Option<SystemTime>),
    attempt: Option<&mut ExecutionAttempt>,
) -> Attempted<Completed> {
    let result = within(context, deadline, session.pay(collected))
        .await?
        .map_err(committed)?;
    if result.payable
        && let Some(attempt) = attempt
    {
        let purchase = attempt.paid_purchase_mut().map_err(committed)?;
        purchase.paid(result.work_id).await.map_err(committed)?;
    }
    Ok(paid_completed(result))
}

/// Shared paid execution across scoped and resident targets: takes a short
/// exclusive critical section (`session` + optional `exchanges`) for proposal
/// and payment accounting, releasing both locks during stream collection.
#[expect(
    clippy::too_many_arguments,
    reason = "shared paid execution takes session locks, generation setup check, controls and attempt"
)]
pub(crate) async fn run_paid_shared<S: BorrowMut<PaidWorkSession>>(
    session: &tokio::sync::Mutex<Option<S>>,
    exchanges: Option<&tokio::sync::Mutex<()>>,
    expected_setup: Option<hellas_channel::model::bundle::SetupId>,
    recover: bool,
    request: &WorkRequest,
    price: u64,
    signer: &ProducerSigningKey,
    (context, deadline, stop, observers, proposed): RunControls<'_>,
    mut attempt: Option<&mut ExecutionAttempt>,
) -> Attempted<Completed> {
    let delivery = {
        let (mut guard, _exchange) = before_proposal(
            context,
            deadline,
            stop,
            None,
            lock_shared(session, exchanges),
        )
        .await?;
        let paid_session = guard
            .as_mut()
            .map(BorrowMut::borrow_mut)
            .ok_or_else(|| pre(ExecutionError::Identity))?;
        if expected_setup.is_some_and(|setup| paid_session.setup_id() != setup) {
            return Err(pre(ExecutionError::RecoveryRequired));
        }
        propose_paid(
            paid_session,
            recover,
            request,
            price,
            signer,
            (context, deadline, stop, proposed),
            attempt.as_deref_mut(),
        )
        .await?
    };
    let collected = collect_paid(
        delivery,
        (context, deadline, observers),
        attempt.as_deref_mut(),
    )
    .await?;
    let (mut guard, _exchange) = within(context, deadline, lock_shared(session, exchanges)).await?;
    let paid_session = guard
        .as_mut()
        .map(BorrowMut::borrow_mut)
        .ok_or_else(|| committed(ExecutionError::Identity))?;
    if expected_setup.is_some_and(|setup| paid_session.setup_id() != setup) {
        return Err(committed(ExecutionError::RecoveryRequired));
    }
    pay_paid(paid_session, collected, (context, deadline), attempt).await
}

fn paid_completed(result: crate::paid_client::PaidWorkResult) -> Completed {
    Completed {
        work_id: result.work_id,
        output: result.output.clone(),
        transcript: result.transcript.clone(),
        provider_key: result.provider_key,
        paid: Some(PaidReceipt {
            price: if result.payable { result.job_price } else { 0 },
            channel_id: result.channel_id,
            setup_id: result.setup_id,
        }),
        live: Some(ExecutionResult::Paid(Box::new(result))),
    }
}

async fn propose_grant(
    session: &mut hellas_client::grant::GrantSession,
    request: &WorkRequest,
    resource: ResourceId,
    (context, deadline, stop, proposed): ProposeControls<'_>,
    attempt: Option<&mut ExecutionAttempt>,
) -> Attempted<hellas_client::grant::GrantDelivery> {
    let tracker = match attempt {
        Some(attempt) => {
            let tracker = attempt.grant_on(session).await.map_err(pre)?;
            if tracker.operation.row().work.is_some() {
                return Err(committed(ExecutionError::RecoveryRequired));
            }
            Some(tracker)
        }
        None => None,
    };
    let failure = |error, session: &hellas_client::grant::GrantSession| {
        if proposed.load(Ordering::Acquire) || session.store().book().pending_proposal().is_some() {
            committed(error)
        } else {
            pre(error)
        }
    };
    let assurance = session.assurance();
    before_proposal(context, deadline, stop, None, async {
        session.recover().await?;
        session.refresh().await
    })
    .await?
    .map_err(|error| failure(error, session))?;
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
    let prepared = hellas_client::grant::prepare_grant_input(
        &input,
        policy,
        session.offer(),
        session.execution_signer(),
        assurance,
    )
    .map_err(|error| match error {
        hellas_client::grant::GrantPrepareError::Job(error) => pre(error),
        hellas_client::grant::GrantPrepareError::Grant(error) => pre(error),
    })?;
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
            tracker.map(|tracker| tracker as &mut dyn hellas_client::grant::ProposalJournal),
        ),
    )
    .await?;
    result.map_err(|error| failure(error, session))
}

async fn finish_grant(
    session: &mut hellas_client::grant::GrantSession,
    work: Digest,
    collected: std::result::Result<
        hellas_client::grant::GrantCollected,
        hellas_client::grant::GrantClientError,
    >,
    (context, deadline): (&commonware_runtime::tokio::Context, Option<SystemTime>),
    attempt: Option<&mut ExecutionAttempt>,
) -> Attempted<hellas_client::grant::GrantWorkResult> {
    let collected = match collected {
        Ok(collected) => collected,
        Err(hellas_client::grant::GrantClientError::Cancelled) => {
            // The channel forgets the work next, so its operation must know first.
            if let Some(attempt) = attempt {
                let AttemptRecord::Grant(grant) = &mut attempt.record else {
                    return Err(committed(ExecutionError::Identity));
                };
                grant.conclude(work, CANCELLED).await.map_err(committed)?;
            }
            within(context, deadline, session.cancelled(work))
                .await?
                .map_err(committed)?;
            return Err(AttemptError::Stopped(RequestStopped::Disconnected));
        }
        Err(error) => return Err(committed(error)),
    };
    within(context, deadline, session.complete(collected))
        .await?
        .map_err(committed)
}

/// After acceptance, a stop requests cancellation. On confirmation, retire
/// the accepted job from the grant client journal. Otherwise keep collecting
/// within the existing deadlines.
pub(crate) async fn run_grant_shared<S: BorrowMut<hellas_client::grant::GrantSession>>(
    session: &tokio::sync::Mutex<Option<S>>,
    request: &WorkRequest,
    resource: ResourceId,
    (context, deadline, stop, observers, proposed): RunControls<'_>,
    mut attempt: Option<&mut ExecutionAttempt>,
) -> Attempted<Completed> {
    let delivery = {
        let mut guard = before_proposal(context, deadline, stop, None, session.lock()).await?;
        let grant_session = guard
            .as_mut()
            .map(BorrowMut::borrow_mut)
            .ok_or_else(|| pre(ExecutionError::Identity))?;
        propose_grant(
            grant_session,
            request,
            resource,
            (context, deadline, stop, proposed),
            attempt.as_deref_mut(),
        )
        .await?
    };
    let work = delivery.work_id();
    let collected = within(
        context,
        deadline,
        delivery.collect_with_cancel(
            observers.progress,
            observers.accepted,
            observers.verified,
            Some(stop),
        ),
    )
    .await?;
    let result = {
        let mut guard = within(context, deadline, session.lock()).await?;
        let grant_session = guard
            .as_mut()
            .map(BorrowMut::borrow_mut)
            .ok_or_else(|| committed(ExecutionError::Identity))?;
        finish_grant(
            grant_session,
            work,
            collected,
            (context, deadline),
            attempt.as_deref_mut(),
        )
        .await?
    };
    let finished =
        result.result.outcome == hellas_channel::model::work::WorkResultOutcome::Finished;
    grant_completed(result)?.retain(attempt, finished).await
}

fn grant_completed(result: hellas_client::grant::GrantWorkResult) -> Attempted<Completed> {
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
pub(crate) struct RetainedResult {
    output: hellas_rpc::protocol::invocation::output::InvocationOutput,
    transcript: serde_bytes::ByteBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    apple_enrollment: Option<Box<RetainedEnrollment>>,
}
impl RetainedResult {
    /// Decode retained bytes only when they are the ones `completion` names.
    pub(crate) fn decode(bytes: &[u8], completion: &Completion) -> Result<Self> {
        let artifact: Self =
            hellas_rpc::protocol::value::decode_canonical_bounded(bytes, MAX_RESULT_RECEIPT_BYTES)
                .map_err(|_| ExecutionError::Identity)?;
        let output = artifact
            .output
            .content_id()
            .map_err(|_| ExecutionError::Identity)?;
        let transcript = hellas_rpc::ContentRef::for_bytes(&artifact.transcript);
        if completion.output != output.as_bytes()
            || completion.transcript != encode_reference(transcript)
        {
            return Err(ExecutionError::Identity);
        }
        Ok(artifact)
    }
}
#[derive(Serialize, Deserialize)]
struct RetainedEnrollment(
    #[serde(with = "hellas_channel::model::grant::records::provider_bytes")]
    hellas_rpc::ProviderEnrollmentBundle,
);
pub(crate) const MAX_RESULT_RECEIPT_BYTES: usize = 2
    * hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES
    + hellas_channel::model::grant::records::MAX_ENROLLMENT_BYTES
    + 4096;

impl ExecutionAttempt {
    fn operation(&self) -> &Operation {
        match &self.record {
            AttemptRecord::Paid(purchase) => &purchase.operation,
            AttemptRecord::Grant(attempt) => &attempt.operation,
        }
    }
    fn operation_mut(&mut self) -> &mut Operation {
        match &mut self.record {
            AttemptRecord::Paid(purchase) => &mut purchase.operation,
            AttemptRecord::Grant(attempt) => &mut attempt.operation,
        }
    }

    async fn complete(
        &mut self,
        work: Digest,
        output: &hellas_rpc::protocol::invocation::output::InvocationOutput,
        transcript: &[u8],
        finished: bool,
        provider_key: hellas_auth::PublicKey,
    ) -> Result<()> {
        if self.operation().completion().await?.is_some() {
            return Err(ExecutionError::RecoveryRequired);
        }
        if transcript.len() > hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES {
            return Err(ExecutionError::Identity);
        }
        let completion = Completion {
            output: output
                .content_id()
                .map_err(|_| ExecutionError::Identity)?
                .as_bytes()
                .into(),
            transcript: encode_reference(hellas_rpc::ContentRef::for_bytes(transcript)),
            provider_key: provider_key.to_string(),
            finished: finished.into(),
            reported: 0,
            available: self.operation().row().retain != 0,
        };
        let bytes = if completion.available {
            let artifact = RetainedResult {
                output: output.clone(),
                transcript: transcript.to_vec().into(),
                apple_enrollment: self.apple_enrollment.take(),
            };
            Some(
                hellas_rpc::protocol::value::encode_bounded(&artifact, MAX_RESULT_RECEIPT_BYTES)
                    .map_err(|_| ExecutionError::Identity)?,
            )
        } else {
            None
        };
        match &mut self.record {
            AttemptRecord::Paid(purchase) => {
                purchase
                    .complete(work, &completion, bytes.as_deref())
                    .await?;
            }
            AttemptRecord::Grant(attempt) if attempt.operation.row().work_id() == Some(work) => {
                attempt
                    .operation
                    .change(Change::Complete(&completion, bytes.as_deref()))
                    .await?;
            }
            AttemptRecord::Grant(_) => return Err(ExecutionError::Identity),
        }
        let _ = self.handed.set(completion);
        Ok(())
    }

    async fn retained(&self, completion: &Completion) -> Result<Option<RetainedResult>> {
        if !completion.available {
            return Ok(None);
        }
        self.operation()
            .result()
            .await?
            .map(|bytes| RetainedResult::decode(&bytes, completion))
            .transpose()
    }

    /// The retained result, without opening a channel or proposing work again.
    /// A caller that supplies a signer must match the saved one.
    pub async fn replay(
        &self,
        provider_key: Option<hellas_auth::PublicKey>,
    ) -> Result<Option<(Completed, Option<hellas_rpc::ProviderEnrollmentBundle>)>> {
        let row = self.operation().row();
        if row.payment_pending != 0 {
            return Ok(None);
        }
        let facts = self.inspect().await?;
        let Some(completion) = self.operation().completion().await? else {
            return match facts.payment {
                Payment::Paid => Err(ExecutionError::ResultUnavailable),
                _ => Ok(None),
            };
        };
        let held = completion
            .provider_key
            .parse()
            .map_err(|_| ExecutionError::Identity)?;
        if provider_key.is_some_and(|expected| held != expected) {
            return Err(ExecutionError::Identity);
        }
        let retained = self
            .retained(&completion)
            .await?
            .ok_or(ExecutionError::ResultUnavailable)?;
        let paid = match (&self.record, self.terms) {
            (AttemptRecord::Paid(purchase), ExecutionTerms::Paid { price }) => {
                let (channel_id, setup_id) =
                    purchase.bound_channel().ok_or(ExecutionError::Identity)?;
                Some(PaidReceipt {
                    price: if facts.payment == Payment::Paid {
                        price
                    } else {
                        0
                    },
                    channel_id,
                    setup_id,
                })
            }
            _ => None,
        };
        let completed = Completed {
            output: retained.output,
            transcript: retained.transcript.into_vec(),
            work_id: facts.work.ok_or(ExecutionError::Identity)?,
            provider_key: held,
            paid,
            live: None,
        };
        let _ = self.handed.set(completion);
        Ok(Some((completed, retained.apple_enrollment.map(|e| e.0))))
    }

    /// Delete this attempt's retained output and transcript from the catalog
    /// and its log. Keep its identifiers, payment outcome and delivery
    /// acknowledgement. Safe to repeat; this never permits another execution.
    pub async fn purge_result(&mut self) -> Result<()> {
        Ok(self.operation_mut().change(Change::Purge).await?)
    }

    /// Record delivery only after the caller has committed its own result.
    /// Repeating it is harmless, but a result that replaced it is refused.
    pub async fn reported(&mut self) -> Result<()> {
        let row = self.operation().row();
        if row.payment_pending != 0 {
            return Err(ExecutionError::RecoveryRequired);
        }
        let handed = match self.handed.get() {
            Some(handed) => handed.clone(),
            None => {
                (self.operation().completion().await?).ok_or(ExecutionError::RecoveryRequired)?
            }
        };
        Ok(self.operation().report(&handed).await?)
    }
    #[cfg(any(test, feature = "test-support"))]
    pub async fn seed_retained_paid_for_test(
        &mut self,
        target: ExecutionTarget,
        channel_id: Digest,
        setup_id: hellas_channel::model::bundle::SetupId,
        work: Digest,
        enrollment: Option<hellas_rpc::ProviderEnrollmentBundle>,
    ) -> Result<()> {
        use hellas_rpc::protocol::invocation::output::{InvocationOutput, Outcome};
        self.bind_target(target).await?;
        let purchase = self.paid_purchase_mut()?;
        purchase
            .begin(channel_id, setup_id, 1, Digest::hash(b"req"))
            .await?;
        purchase.paid(work).await?;
        let provider_key = match &enrollment {
            Some(bundle) => bundle.genesis.statement.producer_public_key,
            None => ProducerSigningKey::from_secret_bytes([0x66; 32])
                .unwrap()
                .public_key(),
        };
        self.apple_enrollment = enrollment.map(RetainedEnrollment).map(Box::new);
        self.complete(
            work,
            &InvocationOutput {
                outcome: Outcome::Succeeded,
                artifacts: vec![],
                metadata: hellas_rpc::JsonBytes(vec![]),
            },
            b"tr",
            true,
            provider_key,
        )
        .await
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
    /// Accepted grant work that its provider confirmed it stopped.
    Cancelled,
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
impl ExecutionFacts {
    /// What `row` and its completion prove, without a session or a writer.
    pub(crate) fn of(row: &Row, completion: Option<&Completion>) -> Self {
        let finished = completion.map(|held| held.finished != 0);
        let purchase = row.job.is_some();
        Self {
            target_bound: row.bound != 0,
            channel_bound: row.channel.is_some(),
            work: row.work_id(),
            acceptance: match row.disposition {
                Some(0) => Acceptance::Rejected,
                Some(_) => Acceptance::Accepted,
                _ if finished.is_some() || (purchase && row.work.is_some()) => Acceptance::Accepted,
                _ => Acceptance::Unknown,
            },
            terminal: match (finished, row.disposition) {
                (Some(true), _) | (None, Some(2)) => Terminal::Verified,
                (None, Some(CANCELLED)) if !purchase => Terminal::Cancelled,
                (Some(false), _) | (None, Some(_)) => Terminal::Rejected,
                (None, None) => Terminal::Unknown,
            },
            payment: match row.disposition {
                _ if !purchase => Payment::NotApplicable,
                Some(2) => Payment::Paid,
                Some(_) => Payment::Unpaid,
                None => Payment::Pending,
            },
            result_available: completion.is_some_and(|held| held.available),
            reported: completion.is_some_and(|held| held.reported != 0),
        }
    }

    /// Add what a grant journal alone knows of the accepted work.
    fn observe(
        &mut self,
        phase: hellas_channel::work_store::JobPhase,
        outcome: Option<hellas_channel::model::work::WorkResultOutcome>,
    ) {
        if phase != hellas_channel::work_store::JobPhase::HalfSigned {
            self.acceptance = Acceptance::Accepted;
        }
        match outcome {
            Some(hellas_channel::model::work::WorkResultOutcome::Finished) => {
                self.terminal = Terminal::Verified;
            }
            Some(_) => self.terminal = Terminal::Rejected,
            None => {}
        }
    }
}

impl ExecutionAttempt {
    /// Bounded local inspection; does not open a session or modify markers.
    pub async fn inspect(&self) -> Result<ExecutionFacts> {
        let operation = self.operation();
        let completion = operation.completion().await?;
        Ok(ExecutionFacts::of(operation.row(), completion.as_ref()))
    }

    /// Record what a settled channel handed over for this purchase.
    pub(crate) async fn take_handoff(&mut self) -> Result<ExecutionFacts> {
        self.paid_purchase_mut()?.take_handoff().await?;
        self.inspect().await
    }

    /// Reconcile only the bound work. This never allocates a nonce or proposes
    /// another execution, though a previously verified paid result may be paid.
    pub async fn recover_paid(&mut self, session: &mut PaidWorkSession) -> Result<ExecutionFacts> {
        let purchase = self.paid_on(session)?;
        purchase.take_handoff().await?;
        let finding = session
            .with_state(|state| purchase.reconcile(state))
            .await??;
        let accepted = purchase.note(finding).await?;
        if purchase.payment_pending()
            && let Some(work) = accepted
            && session
                .recover_verified_payment(work, purchase.outcome().is_some())
                .await?
        {
            purchase.paid(work).await?;
        }
        self.inspect().await
    }

    /// Reconcile only the bound work, asking its provider if it must.
    pub async fn recover_grant(
        &mut self,
        session: &mut hellas_client::grant::GrantSession,
    ) -> Result<ExecutionFacts> {
        let tracker = self.grant_on(session).await?;
        let Some(work) = tracker.operation.row().work_id() else {
            return self.inspect().await;
        };
        // Finish what a crash left between recording an outcome and retiring it.
        match tracker.operation.row().disposition {
            Some(CANCELLED) => {
                session.cancelled(work).await?;
                return self.inspect().await;
            }
            Some(_) => {
                session.resolve_recorded_refusal(work).await?;
                return self.inspect().await;
            }
            None => {}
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
                    tracker.conclude(work, REFUSED).await?;
                }
            }
        }
        let mut facts = self.inspect().await?;
        if let Some(job) = session.store().book().job_by_id(work) {
            facts.observe(job.phase(), job.result().map(|(result, _)| result.outcome));
        }
        Ok(facts)
    }

    /// Check this attempt against the grant, device and home a caller names,
    /// before reading its result or using a live channel.
    pub(crate) fn check_grant(
        &self,
        options: &hellas_client::grant::GrantSessionOptions,
    ) -> Result<(ExecutionTarget, GrantChannelState)> {
        let AttemptRecord::Grant(grant) = &self.record else {
            return Err(ExecutionError::Identity);
        };
        let offer = options.target.offer();
        let key = crate::node::grant::GrantChannelKey::from_options(options)
            .ok_or(ExecutionError::Identity)?;
        let target = ExecutionTarget {
            network: offer.network,
            provider: hellas_client::ProviderAddress::of(&offer.provider)
                .map_err(hellas_client::grant::GrantClientError::from)?,
        };
        let channel = GrantChannelState {
            id: offer.channel(key.client),
            grant: offer.grant.id,
            generation: offer.generation,
            client: key.client,
        };
        let channel = grant.check(&options.journal_root, target, channel)?;
        Ok((target, channel))
    }

    /// Check a grant's whole binding against the device replaying it, when no
    /// resolved access says what else it must match.
    pub(crate) fn check_device(&self, device: hellas_auth::PublicKey) -> Result<()> {
        use hellas_auth::authority::{GrantId, NodeKey, PrincipalId};
        let AttemptRecord::Grant(grant) = &self.record else {
            return Ok(());
        };
        let row = grant.operation.row();
        let owner = hellas_auth::PublicKey::P256(fixed(Some(&row.owner))?);
        let client = hellas_authority::model::grant::ChannelClient {
            principal: PrincipalId::from_public_key(owner).map_err(|_| ExecutionError::Identity)?,
            node: NodeKey::from_public_key(device).map_err(|_| ExecutionError::Identity)?,
        };
        let target = ExecutionTarget {
            network: NetworkId::new(&row.network).ok_or(ExecutionError::Identity)?,
            provider: row.provider()?,
        };
        let channel = GrantChannelState {
            id: ChannelId(Digest::from_bytes([0; 32])),
            grant: GrantId(fixed(row.grant_id.as_ref())?),
            generation: 0,
            client,
        };
        grant.check(grant.operation.directory(), target, channel)?;
        Ok(())
    }

    /// Inspect the canonical grant journal without opening a network session or
    /// changing its clock. The caller supplies its existing session options.
    /// Also says whether that journal still holds work already concluded here.
    pub async fn inspect_grant(
        &self,
        options: &hellas_client::grant::GrantSessionOptions,
    ) -> Result<(ExecutionFacts, bool)> {
        let (_, state) = self.check_grant(options)?;
        let mut facts = self.inspect().await?;
        let Some(work) = facts.work else {
            return Ok((facts, false));
        };
        let concluded = self.operation().row().disposition;
        let offer = options.target.offer();
        let directory = options
            .journal_root
            .child(hex::encode(state.id.0.as_bytes()));
        let observed = hellas_authority::work_store::grant::GrantClientStore::inspect_work(
            &directory,
            offer.network,
            offer.provider.clone(),
            state,
            work,
        )
        .await
        .map_err(hellas_client::grant::GrantClientError::from)?;
        let mut unfinished = false;
        if let Some(observed) = observed {
            unfinished = concluded.is_some()
                && (observed.pending
                    || observed.phase == hellas_channel::work_store::JobPhase::Accepted);
            if observed.phase == hellas_channel::work_store::JobPhase::HalfSigned
                && !observed.pending
            {
                facts.acceptance = Acceptance::Rejected;
                facts.terminal = Terminal::Rejected;
            }
            facts.observe(
                observed.phase,
                observed.result.map(|held| held.result.outcome),
            );
        }
        Ok((facts, unfinished))
    }
}

#[cfg(test)]
#[test]
fn storage_uncertainty_stops_paid_and_grant_routing_before_a_proposal_is_visible() {
    use crate::paid_client::PaidClientError;
    use crate::transact::TransactError;
    use hellas_channel::work::ProposeError;
    use hellas_channel::work_handshake::SetupExchangeError;
    use hellas_channel::work_store::{StorageError, WorkStoreError};
    use hellas_client::grant::GrantClientError;

    let grant = |cause: StorageError| GrantClientError::Store(cause.into());
    let paid = |cause| {
        TransactError::Client(PaidClientError::Propose(ProposeError::Store(
            WorkStoreError::Storage(cause),
        )))
    };
    for error in [
        ExecutionError::from(grant(StorageError::Io(std::io::Error::other(
            "first fault",
        )))),
        paid(StorageError::Poisoned).into(),
        RequestStopped::WriteInterrupted.into(),
        PaidClientError::Setup(SetupExchangeError::Store(StorageError::Poisoned.into())).into(),
    ] {
        let cause = error.to_string();
        let AttemptError::Committed(error) = pre(error) else {
            panic!("unknown commit allowed another provider");
        };
        assert_eq!(error.to_string(), cause);
    }
    for error in [
        StorageError::Capacity,
        StorageError::Locked {
            path: "busy".into(),
        },
    ] {
        let refused = pre(paid(error));
        assert!(matches!(refused, AttemptError::PreProposal(_)));
        assert!(matches!(
            refused.after_binding(true),
            AttemptError::Committed(_)
        ));
    }
    assert!(matches!(
        pre(grant(StorageError::Capacity)),
        AttemptError::PreProposal(_)
    ));
}
