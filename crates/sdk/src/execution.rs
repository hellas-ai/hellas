//! Native work execution, delivery and replay.
use crate::gateway_work::WorkRequest;
use crate::job::{Job, JobInput};
use crate::paid_client::{PaidWorkResult, PaidWorkSession};
use commonware_runtime::Clock as _;
use hellas_auth::{Digest, ProducerSigningKey, authority::ResourceId};
use hellas_channel::work::PaidProgress;
use hellas_channel::work_store::channel::request::Request;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

mod executor;
pub use executor::Executor;
pub mod local;

#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    #[error("execution target does not match the request")]
    Identity,
    #[error("the channel needs recovery before it can accept a new job")]
    RecoveryRequired,
    #[error("this request is already running")]
    Running,
    #[error("this request has an unclear outcome and will not run again under this number")]
    Unclear,
    #[error("this request was stopped and charged")]
    Charged,
    #[error("the grant job finished without returning its answer")]
    GrantFinished,
    #[error(transparent)]
    Store(#[from] hellas_channel::work_store::WorkStoreError),
    #[error("delivery failed: {0}")]
    Delivery(Box<dyn std::error::Error + Send + Sync>),
    #[error("local execution failed: {0}")]
    Local(String),
    #[error("local admission refused: {0}")]
    LocalAdmission(String),
    #[error(transparent)]
    Stopped(#[from] RequestStopped),
    #[error(transparent)]
    Job(#[from] crate::job::JobError),
    #[error(transparent)]
    Paid(#[from] crate::paid_client::PaidClientError),
    #[error(transparent)]
    Grant(#[from] crate::grant_client::GrantClientError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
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
    nonce: [u8; 32],
) -> Result<hellas_rpc::protocol::invocation::PreparedInvocation> {
    let runner = hellas_auth::PublicKey::Secp256k1(
        hellas_authority::model::grant::records::grant_producer(&offer.offer().provider)
            .map_err(crate::grant_client::GrantClientError::from)?
            .to_bytes(),
    );
    Ok(input.prepare_for(
        &input.manifest()?,
        signer,
        nonce,
        runner,
        &policy.invocation_policy,
        false,
        assurance,
    )?)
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

#[derive(Clone, Default)]
pub struct ExecutionObservers {
    pub verified: Option<VerifiedExecution>,
    pub progress: Option<PaidProgress>,
    pub accepted: Option<hellas_client::work::Accepted>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RequestStopped {
    #[error("request cancelled")]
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

type Attempted<T> = std::result::Result<T, AttemptError>;
fn pre<E: Into<ExecutionError>>(error: E) -> AttemptError {
    AttemptError::PreProposal(Box::new(error.into()))
}
fn committed<E: Into<ExecutionError>>(error: E) -> AttemptError {
    AttemptError::Committed(Box::new(error.into()))
}

/// A command borrows its session; a gateway releases the proposal lock while
/// collecting output, then takes it again for the accounting transition.
pub(crate) enum SessionSource<'a, S> {
    Direct(&'a mut S),
    Shared(&'a tokio::sync::Mutex<Option<S>>),
}
enum SessionBorrow<'a, S> {
    Direct(&'a mut S),
    Shared(tokio::sync::MutexGuard<'a, Option<S>>),
}
impl<S> SessionSource<'_, S> {
    async fn borrow(&mut self) -> SessionBorrow<'_, S> {
        match self {
            Self::Direct(session) => SessionBorrow::Direct(session),
            Self::Shared(session) => SessionBorrow::Shared(session.lock().await),
        }
    }
}
impl<S> SessionBorrow<'_, S> {
    fn get(&mut self) -> Result<&mut S> {
        match self {
            Self::Direct(session) => Ok(session),
            Self::Shared(session) => session.as_mut().ok_or(ExecutionError::Identity),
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
    &'a AtomicBool,
);

pub(crate) async fn run_paid(
    session: &PaidWorkSession,
    job: &Job,
    signer: &ProducerSigningKey,
    (context, deadline, stop, observers, proposed): RunControls<'_>,
    numbered: Option<(&Arc<Request>, Option<Digest>)>,
) -> Attempted<Completed> {
    let delivery = if let Some((_, Some(work))) = numbered {
        before_proposal(
            context,
            deadline,
            stop,
            None,
            session.resume(work, job, signer),
        )
        .await?
        .map_err(committed)?
    } else {
        before_proposal(context, deadline, stop, None, async {
            session.resend_payment().await?;
            session.answer_pending().await
        })
        .await?
        .map_err(pre)?;
        propose_paid(
            session,
            job,
            signer,
            (context, deadline, stop, proposed),
            numbered.map(|(request, _)| request.clone()),
        )
        .await?
    };
    let result = collect_paid(session, delivery, context, deadline, stop, &observers).await?;
    let result = within(context, deadline, session.pay(result))
        .await?
        .map_err(committed)?;
    Ok(paid_completed(result))
}

/// Has the provider accept one job. The gateway's requests take turns
/// from the nonce read until this returns. A stop ends it, but not when the
/// provider has already accepted the job.
pub(crate) async fn propose_paid(
    session: &PaidWorkSession,
    job: &Job,
    signer: &ProducerSigningKey,
    (context, deadline, stop, proposed): (
        &commonware_runtime::tokio::Context,
        Option<SystemTime>,
        &Stop,
        &AtomicBool,
    ),
    request: Option<Arc<Request>>,
) -> Attempted<crate::paid_client::PaidDelivery> {
    let numbered = request.is_some();
    let signing = session.sign_job(job, signer, request);
    let mut delivery = before_proposal(context, deadline, stop, None, signing)
        .await?
        .map_err(pre)?;
    let work = delivery.work_id;
    let proposal = async {
        // A refusal or a lost connection leaves the proposal signed, and this turn
        // still owns its nonce. The same proposal goes again while the requester waits.
        loop {
            proposed.store(true, Ordering::Release);
            let Err(error) = delivery.propose(job).await else {
                return Ok(());
            };
            if !crate::paid_client::may_pass(&error) {
                return Err(committed(error));
            }
            context
                .sleep(hellas_channel::work::OBSERVATION_SETUP_POLL)
                .await;
            // After a lost reply the job might already have ended. A lookup
            // distinguishes that case before sending any input again.
            if numbered && session.answer_pending().await.map_err(committed)? {
                return Ok(());
            }
            let again = session.takes_proposal(work).await;
            if !again.map_err(committed)? {
                return Err(committed(error));
            }
        }
    };
    let sent = before_proposal(context, deadline, stop, None, proposal).await;
    if !matches!(sent, Ok(Ok(())) | Err(RequestStopped::Deadline)) {
        // The provider can have accepted the job all the same.
        let accepted = within(context, deadline, session.has_accepted(work)).await?;
        if accepted.map_err(committed)? {
            return Ok(delivery);
        }
    }
    sent??;
    Ok(delivery)
}

/// Collects and checks the result of an accepted job. The caller pays. On a
/// stop the provider decides: a job that it finished first is still collected.
pub(crate) async fn collect_paid(
    session: &PaidWorkSession,
    delivery: crate::paid_client::PaidDelivery,
    context: &commonware_runtime::tokio::Context,
    deadline: Option<SystemTime>,
    stop: &Stop,
    observers: &ExecutionObservers,
) -> Attempted<PaidWorkResult> {
    delivery.accepted(observers.accepted.as_ref());
    let work = delivery.work_id;
    // Boxed: neither may be copied through the frames below.
    let collect =
        Box::pin(delivery.collect(observers.progress.as_ref(), observers.verified.as_ref()));
    let cancel = Box::pin(session.cancel_job(work));
    let result = hellas_client::grant::collect_or_cancel(collect, Some(stop), cancel);
    within(context, deadline, result)
        .await?
        .map_err(committed)?
        .ok_or(RequestStopped::Disconnected.into())
}

pub(crate) fn paid_completed(result: crate::paid_client::PaidWorkResult) -> Completed {
    Completed {
        work_id: result.work_id,
        output: result.output,
        transcript: result.transcript,
        provider_key: result.provider_key,
        paid: Some(PaidReceipt {
            price: if result.payable { result.job_price } else { 0 },
            channel_id: result.channel_id,
            setup_id: result.setup_id,
            settled: None,
        }),
    }
}

/// After acceptance, a stop requests cancellation. On confirmation, retire
/// the accepted job from the home's records. Otherwise keep collecting
/// within the existing deadlines.
pub(crate) async fn run_grant(
    mut source: SessionSource<'_, crate::grant_client::GrantSession>,
    request: &WorkRequest,
    resource: ResourceId,
    (context, deadline, stop, observers, proposed): RunControls<'_>,
    numbered: Option<(&Arc<Request>, Option<Digest>)>,
) -> Attempted<Completed> {
    let mut held = before_proposal(context, deadline, stop, None, source.borrow()).await?;
    let session = held.get().map_err(pre)?;
    let resume = numbered.and_then(|(_, work)| work);
    let assurance = session.assurance();
    if resume.is_none() {
        before_proposal(context, deadline, stop, None, async {
            session.recover().await?;
            session.refresh().await
        })
        .await?
        .map_err(pre)?;
    }
    let policy = match session.policy(resource, resume).await {
        Ok(policy) => policy.clone(),
        Err(crate::grant_client::GrantClientError::Grant(
            hellas_authority::model::grant::records::GrantError::OutOfScope,
        )) if resume.is_some() => return Err(committed(ExecutionError::Unclear)),
        Err(error) => return Err(pre(error)),
    };
    let input = request
        .admitted(&policy.invocation_policy, assurance, false)
        .map_err(pre)?;
    let nonce = match numbered {
        Some((request, _)) => *hellas_auth::hash_tuple(
            "hellas.grant.input.v1",
            &[request.id.as_bytes(), session.channel().0.as_bytes()],
        )
        .as_bytes(),
        None => rand::random(),
    };
    let prepared = prepare_grant_input(
        &input,
        &policy,
        session.offer(),
        session.execution_signer(),
        assurance,
        nonce,
    )
    .map_err(pre)?;
    let result = if let Some(work) = resume {
        before_proposal(
            context,
            deadline,
            stop,
            None,
            session.resume(work, policy.invocation_policy, prepared),
        )
        .await?
    } else {
        let controls = hellas_authority::work_store::grant::ProposalControls {
            proposed,
            request: numbered.map(|(request, _)| request.as_ref()),
        };
        before_proposal(
            context,
            deadline,
            stop,
            Some(proposed),
            session.propose_resource(
                resource,
                prepared,
                &input.content(),
                &request.source_hints(),
                Some(&controls),
            ),
        )
        .await?
    };
    let result = result.map_err(|error| {
        if resume.is_none() && !proposed.load(Ordering::Acquire) {
            pre(error)
        } else {
            committed(error)
        }
    })?;
    drop(held);
    let collected = within(
        context,
        deadline,
        Box::pin(result.collect_with_cancel(
            observers.progress,
            observers.accepted,
            observers.verified,
            Some(stop),
        )),
    )
    .await?;
    let mut held = within(context, deadline, source.borrow()).await?;
    let session = held.get().map_err(committed)?;
    let result = within(context, deadline, session.complete(collected))
        .await?
        .map_err(|error| match error {
            crate::grant_client::GrantClientError::Refused {
                terminal: Some(_), ..
            } if stop.peek().is_some() => AttemptError::Stopped(RequestStopped::Disconnected),
            error => committed(error),
        })?;
    drop(held);
    Ok(Completed {
        work_id: result.work_id,
        transcript: result.transcript,
        output: result.output,
        provider_key: result.provider_key,
        paid: None,
    })
}
