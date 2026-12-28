#[cfg(feature = "otel")]
use crate::ExecutorMetrics;
#[cfg(feature = "compute")]
use crate::catena;
use crate::{
    BoundHttpRoute, ExecutorError,
    http_route::{AdmittedFetch, Projected},
};
use commonware_runtime::Clock as _;
use hellas_auth::ProducerSigningKey;
use hellas_channel::work::{
    Admitted, BackendFault, PaidProgress, WorkBackend,
    admission::{
        AdmissionError, BackendKey, CapacityDomain, PreparedDispatch, RunningWork, WorkPermit,
    },
};
use hellas_rpc::{
    OutputEventEnvelope,
    protocol::invocation::{
        PreparedInvocation, fetch,
        output::{FailureReason, MAX_CHUNK_BYTES, OutputStream},
    },
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::sync::Semaphore;

#[cfg(feature = "compute")]
pub const DEFAULT_GPU_SESSION_PROGRAMS: usize = 8;
#[cfg(feature = "compute")]
pub const DEFAULT_GPU_SESSION_ASSET_BYTES: u64 = 128 * 1024 * 1024 * 1024;
/// How long one job may hold the GPU before its program starts to load: opening
/// content, waiting for the program cache and compiling. `execution_timeout_ms`
/// starts after that, so a cold compile does not use up the time a buyer paid
/// for. The slowest cold compile recorded for a supported model is ten minutes.
#[cfg(feature = "compute")]
pub const DEFAULT_PREPARATION_TIMEOUT: Duration = Duration::from_secs(30 * 60);
#[cfg(feature = "compute")]
#[derive(Clone, Debug)]
pub struct GpuConfig {
    pub gpu: catena::Gpu,
    pub session_programs: usize,
    pub session_asset_bytes: u64,
}
#[cfg(feature = "compute")]
impl GpuConfig {
    pub fn new(gpu: catena::Gpu) -> Self {
        Self {
            gpu,
            session_programs: DEFAULT_GPU_SESSION_PROGRAMS,
            session_asset_bytes: DEFAULT_GPU_SESSION_ASSET_BYTES,
        }
    }
}
#[derive(Clone)]
pub struct ExecutorSpawnConfig {
    #[cfg(feature = "compute")]
    pub queue_capacity: usize,
    #[cfg(feature = "otel")]
    pub metrics: Arc<ExecutorMetrics>,
    pub producer_key: Arc<ProducerSigningKey>,
    /// The Fetch this executor serves; without one, Compute only.
    pub fetch_route: Option<BoundHttpRoute>,
    pub fetch_max_in_flight: usize,
    pub fetch_queue_capacity: usize,
    /// The GPU this executor runs Compute on; without one, Fetch only.
    #[cfg(feature = "compute")]
    pub gpu_config: Option<GpuConfig>,
    #[cfg(feature = "compute")]
    pub preparation_timeout: Duration,
}
impl ExecutorSpawnConfig {
    pub fn capacity_total(active: usize, queued: usize) -> Result<usize, ExecutorError> {
        active
            .checked_add(queued)
            .filter(|total| *total <= Semaphore::MAX_PERMITS)
            .ok_or_else(|| ExecutorError::ResourceExhausted("executor capacity overflow".into()))
    }

    pub fn new(producer_key: Arc<ProducerSigningKey>, fetch_route: Option<BoundHttpRoute>) -> Self {
        Self {
            #[cfg(feature = "compute")]
            queue_capacity: hellas_rpc::DEFAULT_EXECUTION_QUEUE_CAPACITY,
            #[cfg(feature = "otel")]
            metrics: Arc::new(ExecutorMetrics::default()),
            producer_key,
            fetch_route,
            fetch_max_in_flight: hellas_rpc::DEFAULT_FETCH_MAX_IN_FLIGHT,
            fetch_queue_capacity: hellas_rpc::DEFAULT_FETCH_QUEUE_CAPACITY,
            #[cfg(feature = "compute")]
            gpu_config: None,
            #[cfg(feature = "compute")]
            preparation_timeout: DEFAULT_PREPARATION_TIMEOUT,
        }
    }
}
struct Capacity {
    admitted: Arc<Semaphore>,
    active: Arc<Semaphore>,
}

pub struct Executor {
    config: ExecutorSpawnConfig,
    /// Arms each execution's deadline.
    clock: ExecutorClock,
    fetch_capacity: Capacity,
    #[cfg(feature = "compute")]
    gpu_capacity: Capacity,
    #[cfg(feature = "compute")]
    compute: Option<Arc<Compute>>,
}
#[cfg(feature = "compute")]
struct Compute {
    dialect: crate::GpuDialect,
    evaluator: String,
    pool: catena::pool::Pool,
    assets: catena::assets::Assets,
}
#[derive(Clone)]
pub struct ExecutorHandle {
    inner: Arc<Executor>,
}

impl Executor {
    pub async fn spawn_configured(
        config: ExecutorSpawnConfig,
        context: commonware_runtime::tokio::Context,
    ) -> Result<ExecutorHandle, ExecutorError> {
        Self::spawn_configured_with_clock(config, ExecutorClock::Runtime(Arc::new(context))).await
    }

    pub(crate) async fn spawn_configured_with_clock(
        config: ExecutorSpawnConfig,
        clock: ExecutorClock,
    ) -> Result<ExecutorHandle, ExecutorError> {
        if config.fetch_max_in_flight == 0 {
            return Err(ExecutorError::ResourceExhausted(
                "Fetch concurrency must be positive".into(),
            ));
        }
        let capacity = |active, queued| -> Result<Capacity, ExecutorError> {
            let total = ExecutorSpawnConfig::capacity_total(active, queued)?;
            Ok(Capacity {
                admitted: Arc::new(Semaphore::new(total)),
                active: Arc::new(Semaphore::new(active)),
            })
        };
        #[cfg(feature = "compute")]
        let compute = match &config.gpu_config {
            Some(gpu) => Some(Arc::new(Compute {
                evaluator: gpu.gpu.evaluator(),
                pool: catena::pool::Pool::new(1, gpu.session_programs, gpu.gpu.ordinal)
                    .map_err(|e| ExecutorError::Execution(e.to_string()))?,
                assets: catena::assets::Assets::new(gpu.session_asset_bytes, gpu.gpu.dialect),
                dialect: gpu.gpu.dialect,
            })),
            None => None,
        };
        Ok(ExecutorHandle {
            inner: Arc::new(Self {
                fetch_capacity: capacity(config.fetch_max_in_flight, config.fetch_queue_capacity)?,
                #[cfg(feature = "compute")]
                gpu_capacity: capacity(1, config.queue_capacity)?,
                #[cfg(feature = "compute")]
                compute,
                config,
                clock,
            }),
        })
    }
}
impl ExecutorHandle {
    pub async fn reserve(&self, backend: &BackendKey) -> Result<WorkPermit, BackendFault> {
        let domain = backend.domain();
        let permit = self
            .serving(backend)?
            .acquire_owned()
            .await
            .map_err(|_| AdmissionError::Closed)?;
        Ok(WorkPermit::new(domain, permit))
    }
    /// The capacity for `backend`, if this executor serves it.
    fn serving(&self, backend: &BackendKey) -> Result<Arc<Semaphore>, BackendFault> {
        if let BackendKey::Fetch { service, method } = backend
            && !(self.inner.config.fetch_route.as_ref())
                .is_some_and(|route| route.serves(service, method))
        {
            return Err(AdmissionError::Unsupported(CapacityDomain::Fetch).into());
        }
        Ok(self.capacity(backend.domain())?.admitted.clone())
    }
    fn capacity(&self, domain: CapacityDomain) -> Result<&Capacity, BackendFault> {
        match domain {
            CapacityDomain::Fetch => Ok(&self.inner.fetch_capacity),
            #[cfg(feature = "compute")]
            CapacityDomain::Gpu
                if self
                    .inner
                    .compute
                    .as_ref()
                    .is_some_and(|compute| compute.pool.available()) =>
            {
                Ok(&self.inner.gpu_capacity)
            }
            _ => Err(AdmissionError::Unsupported(domain).into()),
        }
    }
    async fn invoke(
        &self,
        input: Admitted<PreparedInvocation>,
        progress: Option<PaidProgress>,
    ) -> Result<Vec<OutputEventEnvelope>, BackendFault> {
        #[cfg(feature = "otel")]
        let name = match input.capacity_domain() {
            CapacityDomain::Gpu => "compute",
            CapacityDomain::Fetch => "fetch",
        };
        #[cfg(feature = "otel")]
        self.inner.config.metrics.record_execution_started(name);
        let result = self.run(input, progress).await;
        #[cfg(feature = "otel")]
        self.inner
            .config
            .metrics
            .record_execution_finished(name, result.is_ok());
        result
    }
    async fn run(
        &self,
        input: Admitted<PreparedInvocation>,
        progress: Option<PaidProgress>,
    ) -> Result<Vec<OutputEventEnvelope>, BackendFault> {
        let domain = input.capacity_domain();
        // Bind a Fetch to its route before it waits for a permit or charges a grant.
        let fetch = match domain {
            CapacityDomain::Gpu => None,
            CapacityDomain::Fetch => {
                let route = self.inner.config.fetch_route.as_ref();
                let route = route.ok_or(AdmissionError::Unsupported(domain))?;
                let fetch = route.admit(input.invocation(), input.facts());
                Some(fetch.map_err(BackendFault::caused_by)?)
            }
        };
        let capacity = self.capacity(domain)?;
        let input = input
            .reserve(async {
                capacity
                    .admitted
                    .clone()
                    .acquire_owned()
                    .await
                    .map(|permit| WorkPermit::new(domain, permit))
                    .map_err(|_| AdmissionError::Closed.into())
            })
            .await?;
        #[cfg(feature = "compute")]
        let setup_entries = input.pure_setup_entries().clone();
        let (prepared, limits, content, admission) = input.into_parts_and_admission();
        #[cfg(not(feature = "compute"))]
        let _content = content;
        if prepared.request.runner_public_key != self.inner.config.producer_key.public_key() {
            return Err(BackendFault::caused_by(ExecutorError::PolicyDenied(
                "invocation names a different provider".into(),
            )));
        }
        let clock = &self.inner.clock;
        let expired = sleep_until(clock, admission.deadline());
        let active = tokio::select! {
            permit = capacity.active.clone().acquire_owned() => permit.map_err(|_| AdmissionError::Closed)?,
            () = admission.cancelled() => return Err(AdmissionError::Cancelled.into()),
            () = expired => return Err(AdmissionError::Deadline.into()),
        };
        // Capture the absolute preparation deadline at permit acquisition,
        // capped by the grant deadline, so grant dispatch waits and preparation
        // share one bounded budget.
        let acquired_at = clock.current();
        let grant_deadline = admission.deadline();
        #[cfg(feature = "compute")]
        let preparation_deadline = match domain {
            CapacityDomain::Gpu => execution_deadline(
                acquired_at,
                grant_deadline,
                self.inner.config.preparation_timeout,
            )
            .or(grant_deadline),
            CapacityDomain::Fetch => grant_deadline,
        };
        #[cfg(not(feature = "compute"))]
        let preparation_deadline = grant_deadline;
        let running = match admission.prepare_dispatch(acquired_at)? {
            PreparedDispatch::Immediate(running) => {
                running.check_active(clock.current())?;
                Arc::new(running)
            }
            PreparedDispatch::Pending {
                permit,
                mut dispatch,
            } => {
                if preparation_deadline.is_some_and(|deadline| acquired_at >= deadline) {
                    dispatch.cancellation().cancel();
                    drop((active, permit));
                    return Err(AdmissionError::Deadline.into());
                }
                // Supervise grant dispatch from permit acquisition. On cancel
                // or expiry, free BOTH the active permit and WorkPermit (with
                // any gateway slot) immediately while draining the journal
                // commit under this same owner.
                let cancelled = dispatch.cancelled();
                let stop = tokio::select! {
                    biased;
                    () = cancelled => Some(AdmissionError::Cancelled),
                    () = sleep_until(clock, preparation_deadline) => Some(AdmissionError::Deadline),
                    result = dispatch.commit() => {
                        result?;
                        None
                    }
                };
                if let Some(error) = stop {
                    dispatch.cancellation().cancel();
                    drop((active, permit));
                    let _ = dispatch.commit().await;
                    return Err(error.into());
                }
                let running = dispatch.into_running(permit)?;
                let now = clock.current();
                running.check_active(now)?;
                if preparation_deadline.is_some_and(|deadline| now >= deadline) {
                    return Err(AdmissionError::Deadline.into());
                }
                Arc::new(running)
            }
        };
        let grant = running.deadline();
        let timeout = Duration::from_millis(limits.execution_timeout_ms);
        match domain {
            #[cfg(not(feature = "compute"))]
            CapacityDomain::Gpu => Err(AdmissionError::Unsupported(domain).into()),
            #[cfg(feature = "compute")]
            CapacityDomain::Gpu => {
                let Some(compute) = self.inner.compute.clone() else {
                    return Err(AdmissionError::Unsupported(domain).into());
                };
                let cancel = catena::Cancellation::default();
                let _cancel_on_drop = cancel.drop_guard();
                let executor = self.inner.clone();
                let physical = running.clone();
                let control = cancel.clone();
                // The execution timeout starts at the agreed transition into
                // module load; everything from permit acquisition until then
                // shares `preparation_deadline` (capped by any grant deadline).
                let (phase, load_started) =
                    PreparationPhase::new(preparation_deadline, grant, timeout, cancel.clone());
                let worker_phase = phase.clone();
                let worker_clock = clock.clone();
                let task = tokio::spawn(async move {
                    let opened = {
                        let opening = async {
                            catena::program::BoundProgram::open(
                                &content,
                                &prepared,
                                &limits,
                                &compute.evaluator,
                            )
                            .await
                            .map_err(|error| error.to_string())
                        };
                        // The caller below cancels on admission cancellation or
                        // a deadline, and the drop guard if the caller goes away.
                        // Dropping `opening` abandons its wait for authority or
                        // storage; a disk read it already started finishes on
                        // its own and never touches the GPU.
                        tokio::select! {
                            biased;
                            () = control.cancelled() => {
                                Err("compute preparation cancelled".into())
                            }
                            result = opening => result,
                        }
                    };
                    // The owned task retains admission and the GPU slot until the
                    // compile child and the runtime worker have stopped.
                    tokio::task::spawn_blocking(move || {
                        let _active = active;
                        let _physical = physical;
                        let result = (|| {
                            let loaded = (|| {
                                let (environment, sources, readers) = opened?;
                                if control.is_cancelled() {
                                    return Err("compute preparation cancelled".into());
                                }
                                let program = catena::program::BoundProgram::compile_cancellable(
                                    environment,
                                    sources,
                                    &prepared,
                                    &limits,
                                    &std::env::current_exe()?,
                                    &control,
                                    compute.dialect,
                                )?;
                                let worker = compute
                                    .pool
                                    .lease_cancellable(program.module(), control.clone())?;
                                worker_phase.enter_execution(worker_clock.current())?;
                                Ok::<_, Box<dyn std::error::Error>>((program, worker, readers))
                            })();
                            let (program, mut worker, mut readers) = match loaded {
                                Ok(loaded) => loaded,
                                Err(error) => {
                                    // Accepted work owes B a signed terminal, an
                                    // invalid plan included: B retires it unpaid.
                                    tracing::warn!(%error, "compute preparation failed");
                                    let reason = worker_phase
                                        .finish_failed(worker_clock.current())
                                        .map_or(FailureReason::Compilation, |i| i.reason());
                                    let (_, events) = OutputStream::new(
                                        &prepared.request,
                                        &executor.config.producer_key,
                                        hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES,
                                    )?
                                    .fail(reason)?;
                                    if let Some(progress) = &progress {
                                        progress(events.last().unwrap().clone())?;
                                    }
                                    return Ok(events);
                                }
                            };
                            catena::driver::execute_signed_with_check(
                                &mut worker,
                                &program,
                                &prepared,
                                &limits,
                                &compute.assets,
                                &setup_entries,
                                &mut readers,
                                &executor.config.producer_key,
                                || worker_phase.check_execution_deadline(worker_clock.current()),
                                |event| {
                                    if let Some(progress) = &progress {
                                        progress(event)?;
                                    }
                                    Ok(())
                                },
                            )
                            .map(|(_, events)| events)
                        })();
                        result.map_err(|error: Box<dyn std::error::Error>| {
                            ExecutorError::Execution(error.to_string())
                        })
                    })
                    .await
                    .map_err(|error| ExecutorError::Execution(error.to_string()))?
                });
                let result =
                    supervise_compute(clock, &phase, load_started, running.cancelled(), task).await;
                result
                    .map_err(BackendFault::caused_by)?
                    .map_err(|e| BackendFault::caused_by(ExecutorError::Execution(e.to_string())))
            }
            CapacityDomain::Fetch => {
                let _active = active;
                let deadline =
                    execution_deadline(clock.current(), grant, timeout).ok_or_else(|| {
                        BackendFault::caused_by(ExecutorError::InvalidInput(
                            "execution deadline overflow".into(),
                        ))
                    })?;
                let fetch = fetch.ok_or(AdmissionError::Unsupported(domain))?;
                self.run_fetch(prepared, fetch, running, deadline, progress)
                    .await
            }
        }
    }
    async fn run_fetch(
        &self,
        prepared: PreparedInvocation,
        fetch: AdmittedFetch,
        running: Arc<RunningWork>,
        deadline: SystemTime,
        progress: Option<PaidProgress>,
    ) -> Result<Vec<OutputEventEnvelope>, BackendFault> {
        let invalid = |e: &dyn std::fmt::Display| {
            BackendFault::caused_by(ExecutorError::InvalidInput(e.to_string()))
        };
        let AdmittedFetch {
            mut response,
            admission,
            facts,
        } = fetch;
        let key = &self.inner.config.producer_key;
        let mut stream =
            OutputStream::admitted(&prepared.request, key, facts).map_err(|e| invalid(&e))?;
        let expired = self.inner.clock.sleep_until(deadline);
        tokio::pin!(expired);
        let (mut events, mut payload_bytes, mut offset) = (0u32, 0u64, 0u64);
        let terminal = 'response: loop {
            // Biased: a terminal ready only once the deadline has passed is late.
            let next = tokio::select! {
                biased;
                () = running.cancelled() => break Err(FailureReason::Cancelled),
                () = &mut expired => break Err(FailureReason::ExecutionTimeout),
                payload = response.next() => payload,
            };
            match next {
                Ok(Projected::Event(payload)) => {
                    let frame = fetch::frame_event(&payload).map_err(|e| invalid(&e))?;
                    events += 1;
                    payload_bytes += payload.len() as u64;
                    // The last admitted event is the terminal's.
                    if events >= admission.limits.max_output_events
                        || payload_bytes > facts.limits.max_output_bytes
                    {
                        break Err(FailureReason::OutputLimit);
                    }
                    for chunk in frame.chunks(MAX_CHUNK_BYTES) {
                        let Ok(event) = stream.push(
                            fetch::RESPONSE_EVENTS,
                            fetch::RESPONSE_EVENTS_FORMAT,
                            offset,
                            chunk,
                        ) else {
                            break 'response Err(FailureReason::OutputLimit);
                        };
                        offset += chunk.len() as u64;
                        if let Some(progress) = &progress {
                            progress(event)?;
                        }
                    }
                }
                Ok(Projected::Terminal(terminal)) => break Ok(terminal),
                Err(error) => {
                    tracing::warn!(position = payload_bytes, %error, "Fetch provider failed");
                    break Err(match error.kind() {
                        crate::FetchProviderErrorKind::CallerLimit => FailureReason::CallerLimit,
                        crate::FetchProviderErrorKind::Rejected => FailureReason::UpstreamRejected,
                        crate::FetchProviderErrorKind::Unavailable => FailureReason::Unavailable,
                        crate::FetchProviderErrorKind::Failed => FailureReason::Execution,
                    });
                }
            }
        };
        let result = match terminal {
            Ok(terminal) => {
                let mut output = fetch::output(&[], &terminal).map_err(|e| invalid(&e))?;
                output.artifacts = stream.artifacts();
                // Nothing is signed as a success that its admission would refuse.
                let refused = fetch::validate_output(
                    &prepared,
                    &admission,
                    response.response_headers(),
                    facts.limits.max_output_bytes,
                    &key.public_key(),
                    &output,
                )
                .err()
                .map(|_| FailureReason::OutputLimit);
                stream.finish_or_fail_checked(output, MAX_CHUNK_BYTES, || {
                    if running.is_cancelled() {
                        Some(FailureReason::Cancelled)
                    } else if self.inner.clock.current() >= deadline {
                        Some(FailureReason::ExecutionTimeout)
                    } else {
                        refused
                    }
                })
            }
            Err(reason) => stream.fail(reason),
        };
        result.map(|(_, events)| events).map_err(|e| invalid(&e))
    }
}
#[derive(Clone)]
pub(crate) enum ExecutorClock {
    Runtime(Arc<commonware_runtime::tokio::Context>),
    #[cfg(test)]
    Manual(ManualClock),
}

impl ExecutorClock {
    fn current(&self) -> SystemTime {
        match self {
            Self::Runtime(context) => context.current(),
            #[cfg(test)]
            Self::Manual(clock) => clock.current(),
        }
    }

    fn sleep_until(&self, deadline: SystemTime) -> impl Future<Output = ()> + Send + 'static {
        let runtime = match self {
            Self::Runtime(context) => Some(context.sleep_until(deadline)),
            #[cfg(test)]
            Self::Manual(_) => None,
        };
        #[cfg(test)]
        let manual = match self {
            Self::Manual(clock) => Some(clock.sleep_until(deadline)),
            Self::Runtime(_) => None,
        };
        async move {
            if let Some(sleep) = runtime {
                sleep.await;
            }
            #[cfg(test)]
            if let Some(sleep) = manual {
                sleep.await;
            }
        }
    }
}

#[cfg(feature = "compute")]
enum PhaseState {
    Preparing(Option<tokio::sync::oneshot::Sender<Option<SystemTime>>>),
    Executing(Option<SystemTime>),
    Done,
}

/// Coordinates the single agreed preparation-to-load transition and absolute
/// deadlines across worker and supervisor even when supervision is descheduled.
#[cfg(feature = "compute")]
struct PreparationPhase {
    deadline: Option<SystemTime>,
    grant: Option<SystemTime>,
    execution_timeout: Duration,
    cancel: catena::Cancellation,
    state: std::sync::Mutex<PhaseState>,
}

#[cfg(feature = "compute")]
impl PreparationPhase {
    fn new(
        deadline: Option<SystemTime>,
        grant: Option<SystemTime>,
        execution_timeout: Duration,
        cancel: catena::Cancellation,
    ) -> (
        Arc<Self>,
        tokio::sync::oneshot::Receiver<Option<SystemTime>>,
    ) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let phase = Arc::new(Self {
            deadline,
            grant,
            execution_timeout,
            cancel,
            state: std::sync::Mutex::new(PhaseState::Preparing(Some(tx))),
        });
        (phase, rx)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PhaseState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn enter_execution(
        &self,
        now: SystemTime,
    ) -> Result<Option<SystemTime>, catena::driver::Interruption> {
        let mut state = self.lock();
        if let Some(interruption) = self.cancel.interruption() {
            if matches!(*state, PhaseState::Preparing(_)) {
                *state = PhaseState::Done;
            }
            return Err(interruption);
        }
        match &mut *state {
            PhaseState::Preparing(tx) => {
                if self.deadline.is_some_and(|d| now >= d) {
                    *state = PhaseState::Done;
                    self.cancel.time_out();
                    return Err(catena::driver::Interruption::TimedOut);
                }
                let exec =
                    execution_deadline(now, self.grant, self.execution_timeout).or(self.grant);
                if let Some(tx) = tx.take() {
                    let _ = tx.send(exec);
                }
                *state = PhaseState::Executing(exec);
                Ok(exec)
            }
            PhaseState::Executing(exec) => Ok(*exec),
            PhaseState::Done => Err(catena::driver::Interruption::TimedOut),
        }
    }

    fn expire_preparation(&self) -> Result<Option<SystemTime>, bool> {
        let mut state = self.lock();
        match *state {
            PhaseState::Preparing(_) => {
                *state = PhaseState::Done;
                self.cancel.time_out();
                Err(true)
            }
            PhaseState::Executing(exec) => Ok(exec),
            PhaseState::Done => Err(self.cancel.is_cancelled()),
        }
    }

    fn check_execution_deadline(&self, now: SystemTime) -> Option<catena::driver::Interruption> {
        let mut state = self.lock();
        if let Some(interruption) = self.cancel.interruption() {
            return Some(interruption);
        }
        if let PhaseState::Executing(Some(deadline)) = *state
            && now >= deadline
        {
            *state = PhaseState::Done;
            self.cancel.time_out();
            return Some(catena::driver::Interruption::TimedOut);
        }
        None
    }

    fn finish_failed(&self, now: SystemTime) -> Option<catena::driver::Interruption> {
        let mut state = self.lock();
        if let Some(interruption) = self.cancel.interruption() {
            if matches!(*state, PhaseState::Preparing(_)) {
                *state = PhaseState::Done;
            }
            return Some(interruption);
        }
        if matches!(*state, PhaseState::Preparing(_)) {
            *state = PhaseState::Done;
            if self.deadline.is_some_and(|d| now >= d) {
                self.cancel.time_out();
                return Some(catena::driver::Interruption::TimedOut);
            }
        }
        None
    }
}

#[cfg(feature = "compute")]
async fn supervise_compute<T>(
    clock: &ExecutorClock,
    phase: &PreparationPhase,
    load_started: tokio::sync::oneshot::Receiver<Option<SystemTime>>,
    cancelled: impl Future<Output = ()>,
    mut task: tokio::task::JoinHandle<T>,
) -> Result<T, tokio::task::JoinError> {
    let expired = async {
        let exec = tokio::select! {
            () = sleep_until(clock, phase.deadline) => match phase.expire_preparation() {
                Ok(exec) => exec,
                Err(true) => return,
                Err(false) => std::future::pending().await,
            },
            started = load_started => match started {
                Ok(exec) => exec,
                Err(_) => std::future::pending().await,
            },
        };
        sleep_until(clock, exec).await;
    };
    tokio::select! {
        result = &mut task => result,
        () = cancelled => { phase.cancel.cancel(); task.await }
        () = expired => { phase.cancel.time_out(); task.await }
    }
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct ManualClock(pub(crate) tokio::sync::watch::Sender<SystemTime>);

#[cfg(test)]
impl ManualClock {
    fn current(&self) -> SystemTime {
        *self.0.borrow()
    }
    fn sleep_until(&self, dl: SystemTime) -> impl Future<Output = ()> + Send + 'static {
        let mut rx = self.0.subscribe();
        async move {
            let _ = rx.wait_for(|now| *now >= dl).await;
        }
    }
}

/// One execution's deadline: the grant's, or `timeout` from `now`, whichever
/// comes first. `None` when `now + timeout` is not a representable time.
fn execution_deadline(
    now: SystemTime,
    grant: Option<SystemTime>,
    timeout: Duration,
) -> Option<SystemTime> {
    let own = now.checked_add(timeout)?;
    Some(grant.map_or(own, |grant| grant.min(own)))
}

/// Waits until `deadline`; forever without one.
fn sleep_until(
    clock: &ExecutorClock,
    deadline: Option<SystemTime>,
) -> impl Future<Output = ()> + Send + 'static {
    let expired = deadline.map(|deadline| clock.sleep_until(deadline));
    async move {
        match expired {
            Some(expired) => expired.await,
            None => std::future::pending().await,
        }
    }
}

impl WorkBackend for ExecutorHandle {
    fn try_admit(
        &self,
        backend: &BackendKey,
        _caller: hellas_auth::PublicKey,
    ) -> Result<WorkPermit, BackendFault> {
        let domain = backend.domain();
        let permit = self
            .serving(backend)?
            .try_acquire_owned()
            .map_err(|_| AdmissionError::Capacity)?;
        Ok(WorkPermit::new(domain, permit))
    }
    async fn execute(
        &self,
        input: Admitted<PreparedInvocation>,
    ) -> Result<Vec<OutputEventEnvelope>, BackendFault> {
        self.invoke(input, None).await
    }
    async fn execute_stream(
        &self,
        input: Admitted<PreparedInvocation>,
        progress: PaidProgress,
    ) -> Result<Vec<OutputEventEnvelope>, BackendFault> {
        self.invoke(input, Some(progress)).await
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;

    #[test]
    fn an_execution_ends_at_the_earlier_of_its_grant_and_its_timeout() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let timeout = Duration::from_secs(30);
        let deadline = |grant| execution_deadline(now, grant, timeout);
        assert_eq!(deadline(None), Some(now + timeout));
        let soon = now + Duration::from_secs(10);
        assert_eq!(deadline(Some(soon)), Some(soon));
        let later = now + Duration::from_secs(60);
        assert_eq!(deadline(Some(later)), Some(now + timeout));
    }
}

#[cfg(all(test, feature = "compute"))]
mod content_tests {
    use super::*;
    use hellas_channel::test_support::channel as fixture;
    use hellas_rpc::protocol::invocation::InvocationPolicy;
    use hellas_store::content::{DiskStore, IndexMode, LocalStore, Reservations, Scope};

    async fn empty_store(root: &std::path::Path) -> DiskStore {
        let store = DiskStore::open(
            hellas_private::StoreLocation::for_test(root),
            vec![],
            IndexMode::Resume,
            None,
            Reservations::ram(hellas_channel::content::DEFAULT_MAX_STAGING_BYTES),
            false,
        )
        .await
        .unwrap();
        store.finish_recovery().await.unwrap();
        store
    }
    fn gpu() -> GpuConfig {
        GpuConfig::new(catena::Gpu {
            dialect: crate::GpuDialect::Hip,
            ordinal: 0,
            arch: "gfx1151".into(),
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_a_blocked_preopen_keeps_physical_execution_capacity_until_preparation_stops()
     {
        let root = tempfile::tempdir().unwrap();
        let node = empty_store(root.path()).await;
        hellas_channel::content::upload_object(
            &node,
            &fixture::environment().canonical_bytes().unwrap(),
        )
        .await
        .unwrap();
        let key = Arc::new(ProducerSigningKey::generate());
        let mut config = ExecutorSpawnConfig::new(key.clone(), None);
        config.queue_capacity = 0;
        config.gpu_config = Some(gpu());
        let context = hellas_channel::test_support::context();
        let executor = Executor::spawn_configured(config, context).await.unwrap();
        let mut prepared = fixture::bundle(1);
        prepared.request.runner_public_key = key.public_key();
        let (entered, blocked) = tokio::sync::oneshot::channel();
        let entered = Arc::new(std::sync::Mutex::new(Some(entered)));
        let (release, held) = std::sync::mpsc::channel();
        let held = Arc::new(std::sync::Mutex::new(held));
        let scope = Scope::Owner.bind(
            move || {
                let (entered, held) = (entered.clone(), held.clone());
                async move {
                    Ok(move || {
                        if let Some(entered) = entered.lock().unwrap().take() {
                            let _ = entered.send(());
                        }
                        held.lock()
                            .unwrap()
                            .recv()
                            .map_err(|_| hellas_store::content::Error::Denied)?;
                        Ok(())
                    })
                }
            },
            std::future::pending,
        );
        let backend = executor.clone();
        let executing = tokio::spawn(async move {
            backend
                .execute(Admitted::new(
                    prepared,
                    fixture::work_policy().limits,
                    CapacityDomain::Gpu,
                    (LocalStore::Disk(node), scope),
                    hellas_channel::work::admission::WorkAdmission::payment(
                        hellas_auth::ProducerSigningKey::from_secret_bytes([1; 32])
                            .unwrap()
                            .public_key(),
                    ),
                ))
                .await
        });
        blocked.await.unwrap();
        executing.abort();
        assert!(executing.await.unwrap_err().is_cancelled());
        assert_eq!(executor.inner.gpu_capacity.active.available_permits(), 0);
        assert_eq!(executor.inner.gpu_capacity.admitted.available_permits(), 0);
        release.send(()).unwrap();
        // The first blocked Core read completed; later checks must not block.
        drop(release);
        async {
            while executor.inner.gpu_capacity.admitted.available_permits() == 0
                || executor.inner.gpu_capacity.active.available_permits() == 0
            {
                tokio::task::yield_now().await;
            }
        }
        .await;
        assert_eq!(executor.inner.gpu_capacity.active.available_permits(), 1);
    }

    #[tokio::test]
    async fn content_lost_after_admission_still_signs_one_failure() {
        let key = Arc::new(ProducerSigningKey::generate());
        let mut config = ExecutorSpawnConfig::new(key.clone(), None);
        config.gpu_config = Some(gpu());
        let context = hellas_channel::test_support::context();
        let executor = Executor::spawn_configured(config, context).await.unwrap();
        let limits = fixture::work_policy().limits;
        let policy = InvocationPolicy {
            admissions: vec![hellas_rpc::protocol::invocation::Admission::evaluator(
                fixture::evaluator(),
            )],
            limits,
        };
        let mut prepared = fixture::bundle(1);
        prepared.request.runner_public_key = key.public_key();
        prepared.application_policy = hellas_rpc::JsonBytes(policy.canonical_bytes().unwrap());
        let root = tempfile::tempdir().unwrap();
        let payer = ProducerSigningKey::from_secret_bytes([1; 32]).unwrap();
        let published = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = published.clone();
        let events = executor
            .execute_stream(
                Admitted::new(
                    prepared.clone(),
                    limits,
                    CapacityDomain::Gpu,
                    (
                        LocalStore::Disk(empty_store(root.path()).await),
                        Scope::Owner,
                    ),
                    hellas_channel::work::admission::WorkAdmission::payment(payer.public_key()),
                ),
                Arc::new(move |_| {
                    observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(())
                }),
            )
            .await
            .unwrap();
        let output = prepared
            .verify_output(&policy, &payer.public_key(), &key.public_key(), &events)
            .unwrap()
            .output;
        assert_eq!(
            output.outcome,
            hellas_rpc::protocol::invocation::output::Outcome::Failed(FailureReason::Compilation)
        );
        assert_eq!(events.len(), 1);
        assert_eq!(published.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn agreed_deadlines_prevent_late_execution_and_false_cancellation() {
        use catena::driver::Interruption::TimedOut;
        let ms = Duration::from_millis;
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(9);
        let clock = ManualClock(tokio::sync::watch::channel(t0).0);
        let clk = ExecutorClock::Manual(clock.clone());
        let cancel = catena::Cancellation::default();
        let (p0, g0) = (Some(t0 + ms(100)), Some(t0 + ms(250)));
        let (ph, rx) = PreparationPhase::new(p0, g0, ms(200), cancel.clone());
        let task = tokio::spawn(async move {
            cancel.cancelled().await;
            cancel.interruption()
        });
        let mut sup = Box::pin(supervise_compute(
            &clk,
            &ph,
            rx,
            std::future::pending(),
            task,
        ));
        assert!(futures_util::poll!(&mut sup).is_pending());
        assert_eq!(ph.enter_execution(t0 + ms(99)), Ok(g0));
        clock.0.send_replace(t0 + ms(249));
        assert!(futures_util::poll!(&mut sup).is_pending());
        clock.0.send_replace(t0 + ms(250));
        assert_eq!(sup.await.unwrap(), Some(TimedOut));
        let p = PreparationPhase::new(p0, None, ms(200), Default::default()).0;
        assert_eq!(p.enter_execution(t0 + ms(100)), Err(TimedOut));
        assert_eq!(p.finish_failed(t0 + ms(100)), Some(TimedOut));
    }
}
