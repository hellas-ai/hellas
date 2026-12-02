#[cfg(feature = "otel")]
use crate::ExecutorMetrics;
#[cfg(feature = "compute")]
use crate::catena;
use crate::{ExecutorError, FetchCall, FetchRoute, FetchRouteRegistry, ProjectedFetch};
use commonware_runtime::Clock as _;
use futures_util::StreamExt;
use hellas_auth::ProducerSigningKey;
use hellas_channel::work::{
    Admitted, BackendFault, PaidProgress, WorkBackend,
    admission::{AdmissionError, CapacityDomain, RunningWork, WorkPermit},
};
use hellas_rpc::{
    OutputEventEnvelope,
    protocol::invocation::{
        Admission, InvocationPolicy, Limits, PreparedInvocation, fetch,
        output::{FailureReason, OutputStream},
    },
};
use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::Semaphore;

#[cfg(feature = "compute")]
pub const DEFAULT_GPU_SESSION_PROGRAMS: usize = 8;
#[cfg(feature = "compute")]
pub const DEFAULT_GPU_SESSION_ASSET_BYTES: u64 = 128 * 1024 * 1024 * 1024;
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
    pub queue_capacity: usize,
    #[cfg(feature = "otel")]
    pub metrics: Arc<ExecutorMetrics>,
    pub producer_key: Arc<ProducerSigningKey>,
    pub fetch_routes: FetchRouteRegistry,
    pub fetch_max_in_flight: usize,
    pub fetch_queue_capacity: usize,
    /// The GPU this executor runs Compute on; without one, Fetch only.
    #[cfg(feature = "compute")]
    pub gpu_config: Option<GpuConfig>,
}
impl ExecutorSpawnConfig {
    pub fn capacity_total(active: usize, queued: usize) -> Result<usize, ExecutorError> {
        active
            .checked_add(queued)
            .filter(|total| *total <= Semaphore::MAX_PERMITS)
            .ok_or_else(|| ExecutorError::ResourceExhausted("executor capacity overflow".into()))
    }

    pub fn new(producer_key: Arc<ProducerSigningKey>, fetch_routes: FetchRouteRegistry) -> Self {
        Self {
            queue_capacity: hellas_rpc::DEFAULT_EXECUTION_QUEUE_CAPACITY,
            #[cfg(feature = "otel")]
            metrics: Arc::new(ExecutorMetrics::default()),
            producer_key,
            fetch_routes,
            fetch_max_in_flight: hellas_rpc::DEFAULT_FETCH_MAX_IN_FLIGHT,
            fetch_queue_capacity: hellas_rpc::DEFAULT_FETCH_QUEUE_CAPACITY,
            #[cfg(feature = "compute")]
            gpu_config: None,
        }
    }
    /// Whether this build executes Compute; without it, Fetch only.
    pub fn supports_compute(&self) -> bool {
        cfg!(feature = "compute")
    }
}
pub struct Executor {
    config: ExecutorSpawnConfig,
    /// Arms each execution's deadline.
    context: commonware_runtime::tokio::Context,
    fetch_capacity: Arc<Semaphore>,
    #[cfg(feature = "compute")]
    gpu_capacity: Arc<Semaphore>,
    fetch_active: Arc<Semaphore>,
    gpu_active: Arc<Semaphore>,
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
pub(crate) struct FetchProviderFailure {
    pub position: u64,
    pub error: crate::FetchProviderError,
}

impl Executor {
    pub async fn spawn_configured(
        config: ExecutorSpawnConfig,
        context: commonware_runtime::tokio::Context,
    ) -> Result<ExecutorHandle, ExecutorError> {
        if config.fetch_max_in_flight == 0 {
            return Err(ExecutorError::ResourceExhausted(
                "Fetch concurrency must be positive".into(),
            ));
        }
        let capacity = |active: usize, queued: usize| -> Result<Arc<Semaphore>, ExecutorError> {
            let total = ExecutorSpawnConfig::capacity_total(active, queued)?;
            Ok(Arc::new(Semaphore::new(total)))
        };
        #[cfg(feature = "compute")]
        let compute = match &config.gpu_config {
            Some(gpu) => Some(Arc::new(Compute {
                evaluator: gpu.gpu.evaluator(),
                pool: catena::pool::Pool::new(1, gpu.session_programs)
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
                fetch_active: Arc::new(Semaphore::new(config.fetch_max_in_flight)),
                gpu_active: Arc::new(Semaphore::new(1)),
                #[cfg(feature = "compute")]
                compute,
                config,
                context,
            }),
        })
    }
}
impl ExecutorHandle {
    pub async fn reserve(
        &self,
        backend: &hellas_channel::work::admission::BackendKey,
    ) -> Result<WorkPermit, BackendFault> {
        let domain = backend.domain();
        let permit = self
            .capacity(domain)?
            .acquire_owned()
            .await
            .map_err(|_| AdmissionError::Closed)?;
        Ok(WorkPermit::new(domain, permit))
    }
    fn capacity(&self, domain: CapacityDomain) -> Result<Arc<Semaphore>, BackendFault> {
        match domain {
            CapacityDomain::Fetch => Ok(self.inner.fetch_capacity.clone()),
            #[cfg(feature = "compute")]
            CapacityDomain::Gpu
                if self
                    .inner
                    .compute
                    .as_ref()
                    .is_some_and(|compute| compute.pool.available()) =>
            {
                Ok(self.inner.gpu_capacity.clone())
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
        let capacity = self.capacity(domain)?;
        let input = input
            .reserve(async {
                capacity
                    .acquire_owned()
                    .await
                    .map(|permit| WorkPermit::new(domain, permit))
                    .map_err(|_| AdmissionError::Closed.into())
            })
            .await?;
        #[cfg(feature = "compute")]
        let setup_entries = input.pure_setup_entries().clone();
        let (prepared, limits, content, admission) = input.into_parts_and_admission();
        if prepared.request.runner_public_key != self.inner.config.producer_key.public_key() {
            return Err(BackendFault::caused_by(ExecutorError::PolicyDenied(
                "invocation names a different provider".into(),
            )));
        }
        let active = match domain {
            CapacityDomain::Gpu => self.inner.gpu_active.clone(),
            CapacityDomain::Fetch => self.inner.fetch_active.clone(),
        };
        let context = &self.inner.context;
        let expired = sleep_until(
            context,
            admission
                .deadline()
                .map(|grant| on_runtime_clock(context, grant)),
        );
        let active = tokio::select! {
            permit = active.acquire_owned() => permit.map_err(|_| AdmissionError::Closed)?,
            () = admission.cancelled() => return Err(AdmissionError::Cancelled.into()),
            () = expired => return Err(AdmissionError::Deadline.into()),
        };
        let running = Arc::new(admission.dispatch().await?);
        running.check_active()?;
        let grant = running
            .deadline()
            .map(|grant| on_runtime_clock(context, grant));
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
                // The execution timeout starts when the module load starts:
                // compiling is bounded only by the grant (Decision 41).
                let (load_starts, load_started) = tokio::sync::oneshot::channel();
                let mut task = tokio::spawn(async move {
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
                        tokio::pin!(opening);
                        // The caller below cancels on admission cancellation or
                        // the deadline, and the drop guard if the caller goes away.
                        tokio::select! {
                            result = &mut opening => result,
                            () = control.cancelled() => opening.await,
                        }
                    };
                    // The owned task retains admission and the GPU slot through
                    // every outstanding preparation worker, including cancellation.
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
                                Ok::<_, Box<dyn std::error::Error>>((program, worker, readers))
                            })();
                            let (program, mut worker, mut readers) = match loaded {
                                Ok(loaded) => loaded,
                                Err(error) => {
                                    // Accepted work owes B a signed terminal, an
                                    // invalid plan included: B retires it unpaid.
                                    tracing::warn!(%error, "compute preparation failed");
                                    let reason = control
                                        .interruption()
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
                            let _ = load_starts.send(());
                            catena::driver::execute_signed(
                                &mut worker,
                                &program,
                                &prepared,
                                &limits,
                                &compute.assets,
                                &setup_entries,
                                &mut readers,
                                &executor.config.producer_key,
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
                // Until the load starts only the grant bounds the run; from then
                // the one deadline, which is never later than the grant.
                let expired = async {
                    tokio::select! {
                        () = sleep_until(context, grant) => {}
                        Ok(()) = load_started => {
                            let deadline = execution_deadline(context.current(), grant, timeout);
                            sleep_until(context, deadline.or(grant)).await;
                        }
                    }
                };
                let result = tokio::select! {
                    result = &mut task => result,
                    () = running.cancelled() => { cancel.cancel(); task.await },
                    () = expired => { cancel.time_out(); task.await },
                };
                result
                    .map_err(BackendFault::caused_by)?
                    .map_err(|e| BackendFault::caused_by(ExecutorError::Execution(e.to_string())))
            }
            CapacityDomain::Fetch => {
                let _active = active;
                let deadline =
                    execution_deadline(context.current(), grant, timeout).ok_or_else(|| {
                        BackendFault::caused_by(ExecutorError::InvalidInput(
                            "execution deadline overflow".into(),
                        ))
                    })?;
                self.run_fetch(prepared, limits, content, running, deadline, progress)
                    .await
            }
        }
    }
    async fn run_fetch(
        &self,
        prepared: PreparedInvocation,
        limits: Limits,
        _content: (
            hellas_store::content::LocalStore,
            hellas_store::content::Scope,
        ),
        running: Arc<RunningWork>,
        deadline: SystemTime,
        progress: Option<PaidProgress>,
    ) -> Result<Vec<OutputEventEnvelope>, BackendFault> {
        let invalid = |e: &dyn std::fmt::Display| {
            BackendFault::caused_by(ExecutorError::InvalidInput(e.to_string()))
        };
        let policy = InvocationPolicy::from_canonical_bytes(prepared.application_policy.as_bytes())
            .map_err(|e| invalid(&e))?;
        let artifact = prepared
            .input
            .artifacts
            .first()
            .ok_or_else(|| invalid(&"missing Fetch request"))?;
        let events: Vec<hellas_rpc::InputEventEnvelope> =
            hellas_rpc::value::decode_canonical_dag_cbor(artifact.bytes.as_bytes())
                .map_err(|e| invalid(&e))?;
        let request = hellas_rpc::fetch::verify_input_events(&events).map_err(|e| invalid(&e))?;
        let caller = request.caller_key;
        let manifest = prepared.manifest();
        let bounds = policy.admit(&prepared, &caller).map_err(|e| invalid(&e))?;
        let admissions = policy
            .admissions
            .iter()
            .filter_map(|a| match a {
                Admission::Fetch { admission }
                    if fetch::validate_input(
                        &prepared,
                        admission,
                        limits.max_output_bytes,
                        &caller,
                    )
                    .is_ok() =>
                {
                    Some((a, admission))
                }
                _ => None,
            })
            .map(|(a, admission)| {
                let bounds = InvocationPolicy {
                    admissions: vec![a.clone()],
                    limits,
                }
                .classify_manifest(manifest)?;
                Ok((admission, bounds))
            })
            .collect::<Result<Vec<_>, hellas_rpc::value::CanonicalDecodeError>>()
            .map_err(|e| invalid(&e))?;
        let entry = self
            .inner
            .config
            .fetch_routes
            .entry(&FetchRoute::new(&request.service, &request.method))
            .ok_or_else(|| invalid(&"Fetch route unavailable"))?;
        if entry.execution_environment() != prepared.request.execution_environment {
            return Err(invalid(&"Fetch route manifest mismatch"));
        }
        let call = FetchCall::new(
            request.service,
            request.method,
            request.body,
            request.input_commitment,
        );
        let session = entry
            .adaptor_factory
            .create(&call)
            .map_err(|e| invalid(&e))?;
        entry
            .capabilities
            .validate(&session.request_view)
            .map_err(|e| invalid(&e))?;
        let projected = crate::fetch_execution::project_fetch(
            entry.provider.clone(),
            session.provider_request,
            session.projector,
        );
        tokio::pin!(projected);
        let key = &self.inner.config.producer_key;
        let budget = bounds.max_transcript_payload_bytes as usize;
        let mut stream =
            OutputStream::new(&prepared.request, key, budget).map_err(|e| invalid(&e))?;
        // Size a real largest failure envelope; eight bytes cover sequence growth.
        // Fixed-width digests, keys and signatures keep their encoded widths.
        let (_, failure) = OutputStream::new(&prepared.request, key, budget)
            .map_err(|e| invalid(&e))?
            .fail(FailureReason::ExecutionTimeout)
            .map_err(|e| invalid(&e))?;
        prepared
            .verify_output(&policy, &caller, &key.public_key(), &failure)
            .map_err(|e| invalid(&e))?;
        let failure_frame = hellas_rpc::canonical_dag_cbor(&failure[0])
            .map_err(|e| invalid(&e))?
            .len() as u64
            + 8;
        let retained = |event: &OutputEventEnvelope| {
            event
                .retained_heap_bytes()
                .and_then(|n| n.checked_add(4 * std::mem::size_of::<OutputEventEnvelope>()))
                .map(|n| n as u64)
                .unwrap_or(u64::MAX)
        };
        let failure_heap = retained(&failure[0]);
        let fits = |logical: u64, envelopes: u64, frame: u64, encoded: u64, heap: u64| {
            admissions.iter().any(|(admission, bounds)| {
                logical <= u64::from(admission.limits.max_output_events)
                    && envelopes <= bounds.max_output_events
                    && frame.max(failure_frame) <= u64::from(bounds.max_encoded_result_frame)
                    && encoded.saturating_add(failure_frame) <= bounds.max_spool_bytes
                    && heap.saturating_add(failure_heap) <= bounds.max_spool_bytes
            })
        };
        if !fits(1, 1, 0, 9, 0) {
            return Err(invalid(&"Fetch bounds cannot hold a signed failure"));
        }
        let mut published = Vec::new();
        // Nine bytes is the largest CBOR array header, independent of event count.
        let mut encoded = 9u64;
        let mut heap = 0u64;
        let mut largest_frame = 0u64;
        let mut payload_bytes = 0u64;
        let expired = self.inner.context.sleep_until(deadline);
        tokio::pin!(expired);
        let mut payloads = Vec::new();
        let mut offset = 0;
        let terminal = 'response: loop {
            // Biased: a terminal ready only once the deadline has passed is late.
            let next = tokio::select! {
                biased;
                () = running.cancelled() => break Err(FailureReason::Cancelled),
                () = &mut expired => break Err(FailureReason::ExecutionTimeout),
                event = projected.next() => event,
            };
            match next {
                Some(Ok(ProjectedFetch::Event(payload))) => {
                    let frame = fetch::frame_event(&payload).map_err(|e| invalid(&e))?;
                    if payload_bytes.saturating_add(payload.len() as u64) > limits.max_output_bytes
                    {
                        break Err(FailureReason::OutputLimit);
                    }
                    payload_bytes += payload.len() as u64;
                    for chunk in frame.chunks(64 * 1024) {
                        let event = match stream.push(
                            fetch::RESPONSE_EVENTS,
                            fetch::RESPONSE_EVENTS_FORMAT,
                            offset,
                            chunk,
                        ) {
                            Ok(event) => event,
                            Err(_) => break 'response Err(FailureReason::OutputLimit),
                        };
                        let frame_bytes = hellas_rpc::canonical_dag_cbor(&event)
                            .map_err(|e| invalid(&e))?
                            .len() as u64;
                        let event_heap = retained(&event);
                        if !fits(
                            payloads.len() as u64 + 2,
                            published.len() as u64 + 2,
                            largest_frame.max(frame_bytes),
                            encoded.saturating_add(frame_bytes),
                            heap.saturating_add(event_heap),
                        ) {
                            // Discard this signed but unpublished candidate before failing.
                            stream = OutputStream::resume(
                                &prepared.request,
                                key,
                                published.clone(),
                                budget,
                            )
                            .map_err(|e| invalid(&e))?;
                            break 'response Err(FailureReason::OutputLimit);
                        }
                        largest_frame = largest_frame.max(frame_bytes);
                        encoded += frame_bytes;
                        heap += event_heap;
                        if let Some(progress) = &progress {
                            progress(event.clone())?;
                        }
                        published.push(event);
                        offset += chunk.len() as u64;
                    }
                    payloads.push(payload);
                }
                Some(Ok(ProjectedFetch::Terminal(terminal))) => break Ok(terminal),
                Some(Err(error)) => {
                    tracing::warn!(position = error.position, error = %error.error, "Fetch provider failed");
                    break Err(match error.error.kind() {
                        crate::FetchProviderErrorKind::CallerLimit => FailureReason::CallerLimit,
                        crate::FetchProviderErrorKind::Failed => FailureReason::Execution,
                    });
                }
                None => break Err(FailureReason::Execution),
            }
        };
        let output = match terminal {
            Ok(terminal) => {
                let output = fetch::output(&payloads, &terminal).map_err(|e| invalid(&e))?;
                stream.finish_or_fail(output, 64 * 1024)
            }
            Err(reason) => stream.fail(reason),
        };
        let (_, events) = output.map_err(|e| invalid(&e))?;
        if prepared
            .verify_output(&policy, &caller, &key.public_key(), &events)
            .is_err()
        {
            return OutputStream::resume(&prepared.request, key, published, budget)
                .map_err(|e| invalid(&e))?
                .fail(FailureReason::OutputLimit)
                .map(|(_, events)| events)
                .map_err(|e| invalid(&e));
        }
        Ok(events)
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
    context: &commonware_runtime::tokio::Context,
    deadline: Option<SystemTime>,
) -> impl Future<Output = ()> + Send + 'static {
    let expired = deadline.map(|deadline| context.sleep_until(deadline));
    async move {
        match expired {
            Some(expired) => expired.await,
            None => std::future::pending().await,
        }
    }
}

/// Channel admission still carries grant deadlines as monotonic `Instant`s;
/// this places one on the runtime clock, and goes once admission carries
/// `SystemTime`.
fn on_runtime_clock(context: &commonware_runtime::tokio::Context, grant: Instant) -> SystemTime {
    context.current() + grant.saturating_duration_since(Instant::now())
}

impl WorkBackend for ExecutorHandle {
    fn try_admit(
        &self,
        backend: &hellas_channel::work::admission::BackendKey,
        _caller: hellas_auth::PublicKey,
    ) -> Result<WorkPermit, BackendFault> {
        let domain = backend.domain();
        let permit = self
            .capacity(domain)?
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
    use hellas_store::content::{DiskStore, IndexMode, LocalStore, Reservations, Scope};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_a_blocked_preopen_keeps_physical_execution_capacity_until_preparation_stops()
     {
        let root = tempfile::tempdir().unwrap();
        let node = DiskStore::open(
            hellas_private::StoreLocation::for_test(root.path()),
            vec![],
            IndexMode::Resume,
            None,
            Reservations::ram(hellas_channel::content::DEFAULT_MAX_STAGING_BYTES),
            false,
        )
        .await
        .unwrap();
        node.finish_recovery().await.unwrap();
        hellas_channel::content::upload_object(
            &node,
            &fixture::environment().canonical_bytes().unwrap(),
        )
        .await
        .unwrap();
        let key = Arc::new(ProducerSigningKey::generate());
        let mut config = ExecutorSpawnConfig::new(key.clone(), FetchRouteRegistry::new());
        config.queue_capacity = 0;
        config.gpu_config = Some(GpuConfig::new(catena::Gpu {
            dialect: crate::GpuDialect::Hip,
            arch: "gfx1151".into(),
        }));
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
        assert_eq!(executor.inner.gpu_active.available_permits(), 0);
        assert_eq!(executor.inner.gpu_capacity.available_permits(), 0);
        release.send(()).unwrap();
        // The first blocked Core read completed; later checks must not block.
        drop(release);
        async {
            while executor.inner.gpu_capacity.available_permits() == 0
                || executor.inner.gpu_active.available_permits() == 0
            {
                tokio::task::yield_now().await;
            }
        }
        .await;
        assert_eq!(executor.inner.gpu_active.available_permits(), 1);
    }
}
