//! Capacity follows an invocation from queue admission through worker teardown.
use super::{AdmissionFacts, BackendFault};
use hellas_rpc::protocol::invocation::output::{OutputBudget, OutputError};
use std::{future::Future, sync::Arc, time::SystemTime};
use tokio::sync::OwnedSemaphorePermit;
mod cancellation;
pub use cancellation::{CancelOnFailure, Cancellation};

pub use hellas_rpc::protocol::invocation::CapacityDomain;

/// The exact execution destination named by an already validated invocation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BackendKey {
    Compute(String),
    Fetch { service: String, method: String },
}
impl BackendKey {
    pub fn of(
        input: &hellas_rpc::protocol::invocation::PreparedInvocation,
    ) -> Result<Self, BackendFault> {
        let manifest = input.manifest();
        if manifest.application().adaptor() == hellas_rpc::protocol::invocation::compute::ADAPTOR {
            return Ok(Self::Compute(manifest.application().evaluator().into()));
        }
        let artifact = input
            .input
            .artifacts
            .iter()
            .find(|artifact| {
                artifact.name == hellas_rpc::protocol::invocation::fetch::REQUEST_EVENTS
                    && artifact.format
                        == hellas_rpc::protocol::invocation::fetch::REQUEST_EVENTS_FORMAT
            })
            .ok_or(AdmissionError::Unsupported(CapacityDomain::Fetch))?;
        let events: Vec<hellas_rpc::InputEventEnvelope> =
            hellas_rpc::protocol::value::decode_canonical_dag_cbor(artifact.bytes.as_bytes())
                .map_err(BackendFault::caused_by)?;
        let input =
            hellas_rpc::fetch::verify_input_events(&events).map_err(BackendFault::caused_by)?;
        Ok(Self::Fetch {
            service: input.service,
            method: input.method,
        })
    }
    pub fn domain(&self) -> CapacityDomain {
        match self {
            Self::Compute(_) => CapacityDomain::Gpu,
            Self::Fetch { .. } => CapacityDomain::Fetch,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AdmissionError {
    #[error("{0:?} execution is unavailable")]
    Unsupported(CapacityDomain),
    #[error("executor capacity is exhausted")]
    Capacity,
    #[error("executor is closed")]
    Closed,
    #[error("reserved {actual:?} capacity for {expected:?} work")]
    WrongDomain {
        expected: CapacityDomain,
        actual: CapacityDomain,
    },
    #[error("grant execution deadline passed")]
    Deadline,
    #[error("execution authority was cancelled")]
    Cancelled,
}

/// Execution selected at admission, retained through physical worker teardown.
type Execute = dyn Fn(
        super::Admitted,
        super::PaidProgress,
    ) -> futures::future::BoxFuture<
        'static,
        Result<Vec<hellas_rpc::OutputEventEnvelope>, BackendFault>,
    > + Send
    + Sync;
pub struct ReservedExecution {
    pub execute: Box<Execute>,
}
impl std::fmt::Debug for ReservedExecution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReservedExecution")
    }
}

#[derive(Debug)]
pub struct WorkPermit {
    domain: CapacityDomain,
    _permit: OwnedSemaphorePermit,
    extra_permits: Vec<OwnedSemaphorePermit>,
    backend: Option<Arc<ReservedExecution>>,
    stop: Option<Cancellation>,
}
impl WorkPermit {
    pub fn new(domain: CapacityDomain, permit: OwnedSemaphorePermit) -> Self {
        Self {
            domain,
            _permit: permit,
            extra_permits: Vec::new(),
            backend: None,
            stop: None,
        }
    }
    pub fn domain(&self) -> CapacityDomain {
        self.domain
    }
    /// Retain an additional capacity permit (such as a gateway backend slot)
    /// for the same lifetime as this admission permit.
    pub fn with_permit(mut self, permit: OwnedSemaphorePermit) -> Self {
        self.extra_permits.push(permit);
        self
    }
    /// Retain the selected backend through physical worker teardown, even after a config swap.
    pub fn retaining(mut self, backend: Arc<ReservedExecution>) -> Self {
        self.backend = Some(backend);
        self
    }
    pub fn cancellable(mut self, stop: Cancellation) -> Self {
        self.stop = Some(stop);
        self
    }
}

type Dispatch = futures::future::BoxFuture<'static, Result<(), BackendFault>>;

/// Payment obligations wait for capacity; grants reserve it before acceptance.
#[derive(Debug)]
pub struct WorkAdmission(Authorization);

#[derive(Debug)]
enum Authorization {
    Payment(hellas_auth::PublicKey, Cancellation),
    Reserved(AdmittedWork),
}

impl WorkAdmission {
    /// Whether a buyer pays for the work, rather than a grant.
    pub fn is_owed(&self) -> bool {
        match &self.0 {
            Authorization::Payment(..) => true,
            Authorization::Reserved(work) => work.is_owed(),
        }
    }

    pub fn output_budget(&self, facts: AdmissionFacts) -> Result<OutputBudget, OutputError> {
        let charge: fn(usize) -> usize = super::grant_event_bytes;
        super::output_budget(facts, (!self.is_owed()).then_some(charge))
    }

    pub fn payment(caller: hellas_auth::PublicKey) -> Self {
        Self(Authorization::Payment(caller, Cancellation::new()))
    }

    pub fn caller(&self) -> Option<hellas_auth::PublicKey> {
        match self.0 {
            Authorization::Payment(caller, _) => Some(caller),
            Authorization::Reserved(_) => None,
        }
    }
    pub fn backend(&self) -> Option<Arc<ReservedExecution>> {
        match &self.0 {
            Authorization::Reserved(admitted) => admitted.permit.backend.clone(),
            Authorization::Payment(..) => None,
        }
    }

    pub fn reserved(permit: WorkPermit) -> Self {
        Self(Authorization::Reserved(AdmittedWork::payment(
            permit,
            Cancellation::new(),
        )))
    }

    pub(super) fn cancellation(&self) -> &Cancellation {
        match &self.0 {
            Authorization::Payment(_, stop) => stop,
            Authorization::Reserved(work) => &work.cancellation,
        }
    }

    pub fn cancelled(&self) -> impl Future<Output = ()> + Send + '_ {
        self.cancellation().cancelled()
    }

    pub(super) fn with_permit(self, permit: WorkPermit) -> Self {
        Self(Authorization::Reserved(AdmittedWork::payment(
            permit,
            self.cancellation().clone(),
        )))
    }

    pub fn grant(
        permit: WorkPermit,
        deadline: SystemTime,
        cancellation: Cancellation,
        dispatch: impl Future<Output = Result<(), BackendFault>> + Send + 'static,
    ) -> Self {
        Self(Authorization::Reserved(AdmittedWork {
            permit,
            cancellation,
            funding: Funding::Grant {
                deadline,
                dispatch: Box::pin(dispatch),
            },
        }))
    }

    /// Convert authorized work into queued work with capacity in the right domain.
    /// The payment reservation is polled only for payment-funded work.
    pub async fn reserve(
        self,
        domain: CapacityDomain,
        payment: impl Future<Output = Result<WorkPermit, BackendFault>>,
    ) -> Result<AdmittedWork, BackendFault> {
        let admitted = match self.0 {
            Authorization::Payment(_, cancellation) => {
                let permit = tokio::select! {
                    () = cancellation.cancelled() => return Err(AdmissionError::Cancelled.into()),
                    permit = payment => permit?,
                };
                AdmittedWork::payment(permit, cancellation)
            }
            Authorization::Reserved(admitted) => admitted,
        };
        if admitted.permit.domain != domain {
            return Err(AdmissionError::WrongDomain {
                expected: domain,
                actual: admitted.permit.domain,
            }
            .into());
        }
        Ok(admitted)
    }
}

/// Only admitted work can be dispatched. Its permit cannot be detached.
pub struct AdmittedWork {
    permit: WorkPermit,
    cancellation: Cancellation,
    funding: Funding,
}
enum Funding {
    Payment,
    Grant {
        deadline: SystemTime,
        dispatch: Dispatch,
    },
}
impl std::fmt::Debug for AdmittedWork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmittedWork")
            .field("permit", &self.permit)
            .field("is_owed", &self.is_owed())
            .finish_non_exhaustive()
    }
}
impl AdmittedWork {
    fn payment(permit: WorkPermit, cancellation: Cancellation) -> Self {
        Self {
            permit,
            cancellation,
            funding: Funding::Payment,
        }
    }
    pub fn is_owed(&self) -> bool {
        matches!(self.funding, Funding::Payment)
    }

    /// A queued grant can expire or be revoked before it owns an active worker.
    pub fn deadline(&self) -> Option<SystemTime> {
        match &self.funding {
            Funding::Payment => None,
            Funding::Grant { deadline, .. } => Some(*deadline),
        }
    }
    pub fn cancelled(&self) -> impl Future<Output = ()> + Send + 'static {
        cancelled(self.cancellation.clone(), self.permit.stop.clone())
    }
    /// Separate a grant's admission permit from its durable dispatch future so
    /// capacity can be released immediately if execution is ruled out while
    /// keeping sole ownership of an in-flight commit.
    pub fn prepare_dispatch(self, now: SystemTime) -> Result<PreparedDispatch, BackendFault> {
        if self.cancellation.is_cancelled()
            || self
                .permit
                .stop
                .as_ref()
                .is_some_and(Cancellation::is_cancelled)
        {
            return Err(AdmissionError::Cancelled.into());
        }
        match self.funding {
            Funding::Payment => Ok(PreparedDispatch::Immediate(RunningWork {
                _permit: self.permit,
                deadline: None,
                cancellation: self.cancellation,
            })),
            Funding::Grant { deadline, dispatch } => {
                if now >= deadline {
                    return Err(AdmissionError::Deadline.into());
                }
                let stop = self.permit.stop.clone();
                Ok(PreparedDispatch::Pending {
                    permit: self.permit,
                    dispatch: GrantDispatch {
                        deadline,
                        cancellation: self.cancellation,
                        stop,
                        dispatch,
                    },
                })
            }
        }
    }

    /// Durably authorize dispatch before any backend preparation or execution.
    /// A grant whose deadline has passed at `now` is not dispatched. A write
    /// that outlives the deadline is refused by [`RunningWork::check_active`].
    pub async fn dispatch(self, now: SystemTime) -> Result<RunningWork, BackendFault> {
        match self.prepare_dispatch(now)? {
            PreparedDispatch::Immediate(running) => Ok(running),
            PreparedDispatch::Pending {
                permit,
                mut dispatch,
            } => {
                dispatch.commit().await?;
                dispatch.into_running(permit)
            }
        }
    }
}

/// Capacity permit separated from a grant's durable dispatch transition.
pub enum PreparedDispatch {
    Immediate(RunningWork),
    Pending {
        permit: WorkPermit,
        dispatch: GrantDispatch,
    },
}

/// Durable grant dispatch transition owned independently of [`WorkPermit`].
pub struct GrantDispatch {
    deadline: SystemTime,
    cancellation: Cancellation,
    stop: Option<Cancellation>,
    dispatch: Dispatch,
}

impl GrantDispatch {
    pub fn cancellation(&self) -> Cancellation {
        self.cancellation.clone()
    }
    pub fn cancelled(&self) -> impl Future<Output = ()> + Send + 'static {
        cancelled(self.cancellation.clone(), self.stop.clone())
    }
    pub async fn commit(&mut self) -> Result<(), BackendFault> {
        (&mut self.dispatch).await
    }
    pub fn into_running(self, permit: WorkPermit) -> Result<RunningWork, BackendFault> {
        if self.cancellation.is_cancelled()
            || self.stop.as_ref().is_some_and(Cancellation::is_cancelled)
        {
            return Err(AdmissionError::Cancelled.into());
        }
        Ok(RunningWork {
            _permit: permit,
            deadline: Some(self.deadline),
            cancellation: self.cancellation,
        })
    }
}

/// Owned by the physical invocation until worker teardown has finished.
#[derive(Debug)]
pub struct RunningWork {
    _permit: WorkPermit,
    deadline: Option<SystemTime>,
    cancellation: Cancellation,
}
impl RunningWork {
    pub fn deadline(&self) -> Option<SystemTime> {
        self.deadline
    }
    /// Wait for authority cancellation without releasing physical ownership.
    pub async fn cancelled(&self) {
        cancelled(self.cancellation.clone(), self._permit.stop.clone()).await;
    }
    /// Check authority and operator cancellation without polling a future.
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
            || self
                ._permit
                .stop
                .as_ref()
                .is_some_and(Cancellation::is_cancelled)
    }
    /// Whether the work may still run at `now`: neither cancelled nor past its deadline.
    pub fn check_active(&self, now: SystemTime) -> Result<(), BackendFault> {
        if self.is_cancelled() {
            return Err(AdmissionError::Cancelled.into());
        }
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            Err(AdmissionError::Deadline.into())
        } else {
            Ok(())
        }
    }
}

async fn cancelled(authority: Cancellation, operator: Option<Cancellation>) {
    match operator {
        Some(stop) => {
            tokio::select! { () = authority.cancelled() => {}, () = stop.cancelled() => {} }
        }
        None => authority.cancelled().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        error::Error,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::Poll,
        time::Duration,
    };
    use tokio::sync::Semaphore;

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn permit(capacity: &Arc<Semaphore>, domain: CapacityDomain) -> WorkPermit {
        WorkPermit::new(domain, capacity.clone().try_acquire_owned().unwrap())
    }

    #[tokio::test]
    async fn payment_waits_for_capacity_and_holds_it_until_execution_ends() {
        let capacity = Arc::new(Semaphore::new(0));
        let mut waiting = std::pin::pin!(
            WorkAdmission::payment(
                hellas_auth::ProducerSigningKey::from_secret_bytes([1; 32])
                    .unwrap()
                    .public_key()
            )
            .reserve(CapacityDomain::Fetch, async {
                Ok(WorkPermit::new(
                    CapacityDomain::Fetch,
                    capacity.clone().acquire_owned().await.unwrap(),
                ))
            })
        );
        assert!(matches!(futures::poll!(&mut waiting), Poll::Pending));
        capacity.add_permits(1);
        let admitted = waiting.await.unwrap();
        assert_eq!(capacity.available_permits(), 0);
        let running = admitted.dispatch(at(0)).await.unwrap();
        assert_eq!(capacity.available_permits(), 0);
        drop(running);
        assert_eq!(capacity.available_permits(), 1);
    }

    #[tokio::test]
    async fn grants_keep_the_acceptance_reservation_and_dispatch_before_execution() {
        for cancel in [true, false] {
            let capacity = Arc::new(Semaphore::new(1));
            let dispatched = Arc::new(AtomicBool::new(false));
            let observed = dispatched.clone();
            let (commit, committed) = tokio::sync::oneshot::channel();
            let admission = WorkAdmission::grant(
                permit(&capacity, CapacityDomain::Fetch),
                at(10),
                Cancellation::new(),
                async move {
                    committed.await.unwrap();
                    observed.store(true, Ordering::SeqCst);
                    Ok(())
                },
            );
            let admitted = admission
                .reserve(CapacityDomain::Fetch, async {
                    panic!("grant reserved payment capacity")
                })
                .await
                .unwrap();
            assert!(!dispatched.load(Ordering::SeqCst));
            let mut dispatch = Box::pin(admitted.dispatch(at(0)));
            assert!(futures::poll!(&mut dispatch).is_pending());
            assert_eq!(capacity.available_permits(), 0);
            assert!(!dispatched.load(Ordering::SeqCst));
            if cancel {
                drop(dispatch);
                assert!(commit.send(()).is_err());
                assert!(!dispatched.load(Ordering::SeqCst));
                assert_eq!(capacity.available_permits(), 1);
                continue;
            }
            commit.send(()).unwrap();
            let running = dispatch.await.unwrap();
            assert!(dispatched.load(Ordering::SeqCst));
            assert_eq!(capacity.available_permits(), 0);
            drop(running);
            assert_eq!(capacity.available_permits(), 1);
        }
    }

    #[tokio::test]
    async fn expired_grants_release_capacity_without_dispatching() {
        let capacity = Arc::new(Semaphore::new(1));
        let admission = WorkAdmission::grant(
            permit(&capacity, CapacityDomain::Gpu),
            at(10),
            Cancellation::new(),
            async { panic!("expired grant dispatched") },
        );
        let admitted = admission
            .reserve(CapacityDomain::Gpu, async { panic!("reserved twice") })
            .await
            .unwrap();
        let error = admitted.dispatch(at(10)).await.unwrap_err();
        assert!(matches!(
            error.source().unwrap().downcast_ref::<AdmissionError>(),
            Some(AdmissionError::Deadline)
        ));
        assert_eq!(capacity.available_permits(), 1);

        // A write can finish after the grant expires. It must not leave a
        // running permit even though its dispatch record is now durable.
        let admitted = WorkAdmission::grant(
            permit(&capacity, CapacityDomain::Gpu),
            at(10),
            Cancellation::new(),
            async { Ok(()) },
        )
        .reserve(CapacityDomain::Gpu, async { panic!("reserved twice") })
        .await
        .unwrap();
        let running = admitted.dispatch(at(9)).await.unwrap();
        let error = running.check_active(at(10)).unwrap_err();
        assert!(matches!(
            error.source().unwrap().downcast_ref::<AdmissionError>(),
            Some(AdmissionError::Deadline)
        ));
        drop(running);
        assert_eq!(capacity.available_permits(), 1);
    }

    #[tokio::test]
    async fn cancellation_survives_dispatch_and_keeps_capacity_until_teardown() {
        for stage in ["queued", "committing", "running"] {
            let capacity = Arc::new(Semaphore::new(1));
            let cancellation = Cancellation::new();
            let (commit, committed) = tokio::sync::oneshot::channel();
            let admitted = WorkAdmission::grant(
                permit(&capacity, CapacityDomain::Fetch),
                at(30),
                cancellation.clone(),
                async {
                    committed.await.unwrap();
                    Ok(())
                },
            )
            .reserve(CapacityDomain::Fetch, async { panic!("reserved twice") })
            .await
            .unwrap();
            if stage == "queued" {
                cancellation.cancel();
                assert!(admitted.dispatch(at(0)).await.is_err());
            } else {
                let mut dispatch = Box::pin(admitted.dispatch(at(0)));
                assert!(futures::poll!(&mut dispatch).is_pending());
                if stage == "committing" {
                    cancellation.cancel();
                    assert!(futures::poll!(&mut dispatch).is_pending());
                    assert_eq!(capacity.available_permits(), 0);
                    commit.send(()).unwrap();
                    assert!(dispatch.await.is_err());
                } else {
                    commit.send(()).unwrap();
                    let running = dispatch.await.unwrap();
                    assert!(running.check_active(at(0)).is_ok());
                    let mut waiting = Box::pin(running.cancelled());
                    assert!(futures::poll!(&mut waiting).is_pending());
                    cancellation.cancel();
                    waiting.await;
                    assert!(running.check_active(at(0)).is_err());
                    assert_eq!(capacity.available_permits(), 0);
                    drop(running);
                }
            }
            assert_eq!(capacity.available_permits(), 1);
        }
    }

    #[tokio::test]
    async fn the_wrong_capacity_domain_is_refused_and_released() {
        let capacity = Arc::new(Semaphore::new(1));
        let error = WorkAdmission::payment(
            hellas_auth::ProducerSigningKey::from_secret_bytes([1; 32])
                .unwrap()
                .public_key(),
        )
        .reserve(CapacityDomain::Gpu, async {
            Ok(permit(&capacity, CapacityDomain::Fetch))
        })
        .await
        .unwrap_err();
        assert!(matches!(
            error.source().unwrap().downcast_ref::<AdmissionError>(),
            Some(AdmissionError::WrongDomain { .. })
        ));
        assert_eq!(capacity.available_permits(), 1);
    }
    #[tokio::test]
    async fn operator_cancellation_retains_the_selected_backend_until_teardown() {
        for dispatched in [false, true] {
            let capacity = Arc::new(Semaphore::new(1));
            let backend = Arc::new(42u64);
            let retained = Arc::downgrade(&backend);
            let stop = Cancellation::new();
            let admitted = WorkAdmission::reserved(
                permit(&capacity, CapacityDomain::Fetch)
                    .retaining(Arc::new(ReservedExecution {
                        execute: Box::new(move |_, _| {
                            let backend = backend.clone();
                            Box::pin(async move {
                                drop(backend);
                                Ok(vec![])
                            })
                        }),
                    }))
                    .cancellable(stop.clone()),
            )
            .reserve(CapacityDomain::Fetch, async { panic!("reserved twice") })
            .await
            .unwrap();
            if dispatched {
                let running = admitted.dispatch(at(0)).await.unwrap();
                stop.cancel();
                running.cancelled().await;
                assert!(running.check_active(at(0)).is_err());
                assert!(retained.upgrade().is_some());
                assert_eq!(capacity.available_permits(), 0);
                drop(running);
            } else {
                stop.cancel();
                admitted.cancelled().await;
                assert!(retained.upgrade().is_some());
                assert!(admitted.dispatch(at(0)).await.is_err());
            }
            assert!(retained.upgrade().is_none());
            assert_eq!(capacity.available_permits(), 1);
        }
    }
}
