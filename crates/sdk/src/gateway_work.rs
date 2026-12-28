//! The gateway backend: every HTTP request becomes one job on the job
//! commands' target, run through [`Target::invoke`]. Admission, streamed
//! output and shutdown are shared here.
pub(crate) mod provider;
use crate::execution::ExecutionError;
#[cfg(test)]
use crate::job::Job;
use crate::job::{JobError, JobInput};
use crate::node::grant::{GrantChannelKey, GrantChannels};
use crate::node::paid::{ResidentPaid, SlotAdmission};
use crate::node::{GrantTarget, Target};
use futures::stream::BoxStream;
use hellas_authority::model::grant::records::GrantPolicy;
use hellas_client::fetch::admit_routed_fetch;
use hellas_client::grant::GrantClientError;
#[cfg(test)]
use hellas_fetch::http::HttpFetchRequest;
use hellas_gateway::{
    ComputeEvent, PaymentRequired, WorkEvent, WorkExecutionBackend, WorkFetchRequest,
    WorkGatewayBusy, WorkGatewayError, WorkOutputStream, WorkShutdownError,
};
use hellas_rpc::output::OutputEvent;
use hellas_rpc::protocol::invocation::output::{ArtifactChunk, ArtifactPrefix, InvocationOutput};
use hellas_rpc::protocol::invocation::{Admission, InvocationPolicy, fetch::FetchRoutePolicy};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};

// A complete image burst can retain prefixes, an integer-array CBOR
// transcript and decoded pixels together before the consumer polls.
pub const OUTPUT_BUFFER_BYTES: usize = 16 << 20;
pub const OUTPUT_EVENT_OVERHEAD: usize = 1024;
pub const OUTPUT_BUFFER_EVENTS: usize = OUTPUT_BUFFER_BYTES / OUTPUT_EVENT_OVERHEAD;
pub type BufferedEvent<E, X> = (Result<E, X>, OwnedSemaphorePermit);
fn output_error(
    error: impl std::error::Error + Send + Sync + 'static,
) -> hellas_gateway::WorkGatewayError {
    hellas_gateway::WorkGatewayError::Execution(Box::new(error))
}
pub(crate) fn fetch_prefix(
    chunk: hellas_rpc::protocol::invocation::output::ArtifactChunk,
    pending: &mut Vec<u8>,
) -> Result<Vec<hellas_rpc::output::OutputEvent>, hellas_gateway::WorkGatewayError> {
    use hellas_rpc::protocol::invocation::fetch;
    if chunk.name != fetch::RESPONSE_EVENTS || chunk.format != fetch::RESPONSE_EVENTS_FORMAT {
        return Err(output_error(std::io::Error::other(
            "Fetch artifact identity",
        )));
    }
    pending.extend_from_slice(chunk.bytes.as_bytes());
    let mut events = Vec::new();
    let mut consumed = 0;
    while let Some(header) = pending.get(consumed..consumed + 4) {
        let length = u32::from_be_bytes(header.try_into().map_err(output_error)?) as usize;
        if length > hellas_rpc::fetch::MAX_FETCH_OUTPUT_PAYLOAD_BYTES {
            return Err(output_error(std::io::Error::other(
                "Fetch frame exceeds payload bound",
            )));
        }
        let start = consumed + 4;
        let end = start + length;
        if pending.len() < end {
            break;
        }
        events.push(
            hellas_rpc::fetch::decode_fetch_event_payload(&pending[start..end])
                .map_err(output_error)?,
        );
        consumed = end;
    }
    pending.drain(..consumed);
    Ok(events)
}
pub(crate) fn fetch_terminal(
    output: &hellas_rpc::protocol::invocation::output::InvocationOutput,
    provider: &hellas_auth::PublicKey,
) -> Result<hellas_rpc::output::OutputEvent, hellas_gateway::WorkGatewayError> {
    use hellas_rpc::protocol::invocation::output::{FailureReason, Outcome};
    // The signed prefix already delivered is the output.
    if output.outcome == Outcome::Failed(FailureReason::CallerLimit) {
        return Err(hellas_gateway::WorkGatewayError::Cut);
    }
    let response = hellas_rpc::protocol::invocation::fetch::decode_output(output, provider)
        .map_err(output_error)?;
    let (_, terminal) = response.output_event_payloads();
    Ok(hellas_rpc::fetch::decode_fetch_terminal_payload(terminal)
        .map_err(output_error)?
        .to_output_event())
}

pub fn emit<E, X>(
    sender: &mpsc::Sender<BufferedEvent<E, X>>,
    overflow: &watch::Sender<bool>,
    budget: &Arc<Semaphore>,
    event: Result<E, X>,
    bytes: usize,
) {
    if *overflow.borrow() || sender.is_closed() {
        return;
    }
    let bytes = bytes.saturating_add(OUTPUT_EVENT_OVERHEAD);
    let permits = u32::try_from(bytes)
        .ok()
        .and_then(|n| budget.clone().try_acquire_many_owned(n).ok());
    let Some(permits) = permits else {
        overflow.send_replace(true);
        return;
    };
    if matches!(
        sender.try_send((event, permits)),
        Err(mpsc::error::TrySendError::Full(_))
    ) {
        overflow.send_replace(true);
    }
}
pub fn response_stream<E: Send + 'static, X: Send + 'static>(
    mut receiver: mpsc::Receiver<BufferedEvent<E, X>>,
    mut overflow: watch::Receiver<bool>,
    slow_consumer: fn() -> X,
) -> BoxStream<'static, Result<E, X>> {
    Box::pin(async_stream::try_stream! {
        loop {
            if *overflow.borrow() { receiver.close(); Err(slow_consumer())?; }
            let event = tokio::select! {
                biased;
                _ = overflow.changed(), if overflow.has_changed().is_ok() => continue,
                event = receiver.recv() => event,
            };
            match event { Some((event, permit)) => { drop(permit); yield event?; }, None => return }
        }
    })
}

/// Gateway events derived from one invocation's signed output.
pub trait GatewayEvent: serde::Serialize + Send + Sized + 'static {
    fn prefix(chunk: ArtifactChunk, pending: &mut Vec<u8>) -> Result<Vec<Self>, WorkGatewayError>;
    fn completed(
        output: &InvocationOutput,
        provider: &hellas_auth::PublicKey,
    ) -> Result<Self, WorkGatewayError>;
    fn bytes(&self) -> usize {
        serde_json::to_vec(self).map_or(OUTPUT_BUFFER_BYTES, |bytes| bytes.len())
    }
}
impl GatewayEvent for OutputEvent {
    fn prefix(chunk: ArtifactChunk, pending: &mut Vec<u8>) -> Result<Vec<Self>, WorkGatewayError> {
        fetch_prefix(chunk, pending)
    }
    fn completed(
        output: &InvocationOutput,
        provider: &hellas_auth::PublicKey,
    ) -> Result<Self, WorkGatewayError> {
        fetch_terminal(output, provider)
    }
}
impl GatewayEvent for ComputeEvent {
    fn bytes(&self) -> usize {
        // These events are held as Rust buffers, never JSON. Decimal JSON
        // expansion would reject a valid transcript + full output completion.
        match self {
            ComputeEvent::Output(chunk) => chunk
                .name
                .capacity()
                .saturating_add(chunk.format.capacity())
                .saturating_add(chunk.bytes.0.capacity()),
            ComputeEvent::Done { output, .. } => output.artifacts.iter().fold(
                output.metadata.0.capacity().saturating_add(
                    output
                        .artifacts
                        .capacity()
                        .saturating_mul(std::mem::size_of::<
                            hellas_rpc::protocol::invocation::Artifact,
                        >()),
                ),
                |bytes, artifact| {
                    bytes
                        .saturating_add(artifact.name.capacity())
                        .saturating_add(artifact.format.capacity())
                        .saturating_add(artifact.bytes.0.capacity())
                },
            ),
        }
    }
    fn prefix(chunk: ArtifactChunk, pending: &mut Vec<u8>) -> Result<Vec<Self>, WorkGatewayError> {
        let _ = pending;
        Ok(vec![ComputeEvent::Output(chunk)])
    }
    fn completed(
        output: &InvocationOutput,
        provider: &hellas_auth::PublicKey,
    ) -> Result<Self, WorkGatewayError> {
        Ok(ComputeEvent::Done {
            output: output.clone(),
            provider: *provider,
        })
    }
}

/// What one event charges against the requester's output budget.
fn event_bytes<E: GatewayEvent>(event: &WorkEvent<E>) -> usize {
    match event {
        WorkEvent::Accepted(provenance) => {
            std::mem::size_of_val(&provenance.commitment_id) + provenance.provider.bytes().len()
        }
        WorkEvent::Output(event) => event.bytes(),
        WorkEvent::Transcript(transcript) => transcript.len(),
    }
}

/// What a requester's consumer reads: work events, or the source's failure.
pub type RequestStream<E, X> = BoxStream<'static, Result<WorkEvent<E>, X>>;

/// The listening side of one accepted request.
pub struct Requester<E, X> {
    job: Arc<hellas_gateway::jobs::Job>,
    sender: mpsc::Sender<BufferedEvent<WorkEvent<E>, X>>,
    overflow: watch::Sender<bool>,
    budget: Arc<Semaphore>,
}
impl<E, X> Clone for Requester<E, X> {
    fn clone(&self) -> Self {
        Self {
            job: self.job.clone(),
            sender: self.sender.clone(),
            overflow: self.overflow.clone(),
            budget: self.budget.clone(),
        }
    }
}
impl<E: GatewayEvent, X: std::fmt::Display + Send + 'static> Requester<E, X> {
    pub(crate) fn new(job: Arc<hellas_gateway::jobs::Job>) -> (Self, RequestStream<E, X>)
    where
        X: From<WorkGatewayError>,
    {
        let (sender, receiver) = mpsc::channel(OUTPUT_BUFFER_EVENTS);
        let (overflow, overflow_receiver) = watch::channel(false);
        let requester = Self {
            job: job.clone(),
            sender,
            overflow,
            budget: Arc::new(Semaphore::new(OUTPUT_BUFFER_BYTES)),
        };
        (
            requester,
            Box::pin(futures::StreamExt::take_until(
                response_stream(receiver, overflow_receiver, || {
                    X::from(WorkGatewayError::Execution(Box::new(
                        std::io::Error::other("gateway output consumer is too slow"),
                    )))
                }),
                async move { job.cancelled().await },
            )),
        )
    }
    pub(crate) fn emit(&self, event: Result<WorkEvent<E>, X>) {
        if self.job.is_cancelled() {
            return;
        }
        // The signed transcript is one mandatory evidence record whose size is
        // fixed by the job's authorised spool, not by how fast the consumer
        // reads. Charging it against the slow-consumer byte budget made a
        // verified, already-paid result undeliverable whenever the transcript
        // exceeded the whole queue, which then suppressed the completion too.
        // It is moved rather than copied, takes a queue slot, and a consumer
        // that stops reading still ends the stream.
        if matches!(&event, Ok(WorkEvent::Transcript(_))) {
            return self.emit_mandatory(event);
        }
        let bytes = match &event {
            Ok(event) => event_bytes(event),
            Err(error) => error.to_string().len(),
        };
        emit(&self.sender, &self.overflow, &self.budget, event, bytes);
    }
    /// Queues an event whose size is set by the job rather than by the reader.
    fn emit_mandatory(&self, event: Result<WorkEvent<E>, X>) {
        if *self.overflow.borrow() || self.sender.is_closed() {
            return;
        }
        let Ok(permits) = self.budget.clone().try_acquire_many_owned(0) else {
            self.overflow.send_replace(true);
            return;
        };
        if matches!(
            self.sender.try_send((event, permits)),
            Err(mpsc::error::TrySendError::Full(_))
        ) {
            self.overflow.send_replace(true);
        }
    }
    /// Reports the provider's acceptance as it happens, before any output.
    pub(crate) fn accepted(&self) -> crate::transact::Accepted {
        let requester = self.clone();
        Arc::new(move |provenance| {
            requester.job.accepted();
            requester.emit(Ok(WorkEvent::Accepted(provenance)));
        })
    }
    /// Signed prefixes, decoded and delivered as they arrive.
    pub(crate) fn progress(&self) -> hellas_channel::work::PaidProgress {
        let requester = self.clone();
        let state = std::sync::Mutex::new((ArtifactPrefix::default(), Vec::new()));
        Arc::new(move |envelope| {
            use hellas_channel::work::BackendFault;
            let mut state = state.lock().map_err(|_| {
                BackendFault::caused_by(std::io::Error::other("prefix lock poisoned"))
            })?;
            let (prefix, pending) = &mut *state;
            let chunk = prefix.push(&envelope).map_err(BackendFault::caused_by)?;
            for event in E::prefix(chunk, pending).map_err(BackendFault::caused_by)? {
                requester.emit(Ok(WorkEvent::Output(event)));
            }
            Ok(())
        })
    }
    #[cfg(test)]
    pub(crate) fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }
    /// Disconnecting stops a request before its proposal and, for grant
    /// work, cancels it at the provider after acceptance.
    pub(crate) fn stop(&self) -> crate::execution::Stop {
        let sender = self.sender.clone();
        let job = self.job.clone();
        crate::execution::stop_on(async move {
            tokio::select! { _ = sender.closed() => {}, _ = job.cancelled() => {} }
        })
    }
    pub(crate) fn observers(&self) -> crate::execution::ExecutionObservers {
        crate::execution::ExecutionObservers {
            verified: Some({
                let job = self.job.clone();
                Arc::new(move |policy, facts, output| {
                    job.verified_http_result(policy, facts, output)
                })
            }),
            progress: Some(self.progress()),
            accepted: Some(self.accepted()),
        }
    }
    /// Queue the signed transcript, then the completion.
    pub(crate) fn delivery(&self) -> crate::execution::Delivery<'static>
    where
        X: From<WorkGatewayError>,
    {
        let requester = self.clone();
        Box::new(move |completed| {
            requester.emit(Ok(WorkEvent::Transcript(completed.transcript.clone())));
            requester.emit(
                E::completed(&completed.output, &completed.provider_key)
                    .map(WorkEvent::Output)
                    .map_err(Into::into),
            );
            Ok(())
        })
    }
}

/// What HTTP asks for, before any source has matched it to a policy.
#[expect(clippy::large_enum_variant, reason = "one owned input per request")]
pub enum WorkRequest {
    /// The contract comes from the admitting policy.
    Fetch(WorkFetchRequest),
    /// A complete input; any admitting provider may run it.
    Job(JobInput, hellas_store::content::SourceHints),
}

impl WorkRequest {
    pub(crate) fn source_hints(&self) -> hellas_store::content::SourceHints {
        match self {
            Self::Job(_, hints) => hints.clone(),
            Self::Fetch(_) => Default::default(),
        }
    }

    /// Prepare routed or fully addressed Fetch requests under the client's
    /// admission rules. Other inputs need only the policy check.
    pub fn admitted(
        &self,
        policy: &InvocationPolicy,
        assurance: hellas_rpc::Assurance,
        retain: bool,
    ) -> Result<JobInput, JobError> {
        match self {
            Self::Fetch(request) => admit_routed_fetch(
                policy,
                &request.service,
                &request.method,
                &request.body,
                None,
                assurance,
                retain,
            ),
            Self::Job(
                JobInput::Fetch {
                    target,
                    contract,
                    service,
                    method,
                    request,
                    assurance,
                },
                _,
            ) => admit_routed_fetch(
                policy,
                service,
                method,
                request,
                Some((contract, *target)),
                *assurance,
                retain,
            ),
            Self::Job(input, _) => {
                input.admits(policy, retain)?;
                Ok(input.clone())
            }
        }
    }
}

/// One gateway table entry: a target, or why it is unavailable, and its
/// scheduling and health state.
pub(crate) struct BackendRoute {
    id: String,
    instance: u64,
    jobs: Arc<hellas_gateway::jobs::Jobs>,
    published: Arc<std::sync::Mutex<std::collections::BTreeMap<String, u64>>>,
    evaluator: Option<String>,
    slots: Arc<Semaphore>,
    capacity: usize,
    down: Arc<std::sync::atomic::AtomicBool>,
    error: Arc<std::sync::Mutex<Option<String>>>,
    target: Result<Target, String>,
}

struct SessionUse(Arc<std::sync::atomic::AtomicUsize>);
impl Drop for SessionUse {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

impl BackendRoute {
    pub(crate) fn paid(&self) -> Option<&ResidentPaid> {
        match &self.target {
            Ok(Target::Paid(paid)) => paid.resident(),
            _ => None,
        }
    }

    pub(crate) fn grant(&self) -> Option<&GrantTarget> {
        match &self.target {
            Ok(Target::Grant(grant)) => Some(grant),
            _ => None,
        }
    }

    pub(crate) fn error(&self) -> Option<String> {
        let stored = self.error.lock().unwrap();
        if let Some(paid) = self.paid() {
            if let Err(error) = paid.channels.admitting() {
                return Some(error.to_string());
            }
            if paid
                .failure_generation
                .load(std::sync::atomic::Ordering::Acquire)
                != paid.channels.generation()
            {
                return None;
            }
        }
        stored.clone()
    }
}

pub fn grant_routes(
    policy: &GrantPolicy,
    id: &str,
    model: Option<&str>,
) -> Result<Vec<hellas_gateway::Route>, WorkGatewayError> {
    offered_routes(&policy.invocation_policy, id, model)
}

/// Gateway routes for an offered resource, carried by a grant's access
/// bundle or a paid provider's quote. The operations that accept a wire
/// format form one route serving every text protocol; each other operation
/// is its own route. A route's models key it; one that names none serves
/// `model` as named. An operation whose path has a segment has no route.
pub fn offered_routes(
    policy: &InvocationPolicy,
    id: &str,
    model: Option<&str>,
) -> Result<Vec<hellas_gateway::Route>, WorkGatewayError> {
    let mut offered = policy.admissions.iter().filter_map(|entry| match entry {
        Admission::Fetch { admission } => match (&admission.route, admission.resource.as_deref()) {
            (FetchRoutePolicy::SealedRoute { service, method }, Some(resource)) => {
                Some((service, method, &resource.terms))
            }
            _ => None,
        },
        _ => None,
    });
    let Some(first @ (service, method, terms)) = offered.next() else {
        return Ok(vec![]);
    };
    if offered.any(|other| other != first) {
        return Err(rejected(std::io::Error::other(
            "the HTTP resource seals no one route",
        )));
    }
    let route = |operation: &hellas_fetch::resource::Operation| {
        let mut route = hellas_gateway::HttpRoute {
            path: http_route_path(&operation.path).into(),
            method: operation.method.clone(),
            url: format!("{}{}", terms.origin, operation.path),
            tls: terms.tls.clone(),
            headers: vec![],
            max_response_bytes: operation.max_response_bytes,
            models: operation.listed_models().map(<[String]>::to_vec),
            operation: Some(operation.clone()),
        };
        // A bodiless request names no model to key it by.
        if let Some(name) = model.filter(|_| operation.max_request_body_bytes > 0) {
            match &mut route.models {
                Some(models) => {
                    models.retain(|m| m == name);
                    if models.is_empty() {
                        return None;
                    }
                }
                None => route.models = Some(vec![name.into()]),
            }
        }
        Some(route)
    };
    let target = |route: hellas_gateway::HttpRoute, formats| hellas_gateway::Route {
        backends: vec![id.into()],
        presentation: hellas_gateway::Presentation::Http {
            targets: [(
                id.into(),
                hellas_gateway::HttpTarget {
                    service: service.clone(),
                    method: method.clone(),
                    route,
                    formats,
                },
            )]
            .into(),
        },
    };
    let formats: Vec<_> = terms
        .operations
        .iter()
        .flat_map(|operation| {
            operation
                .formats
                .iter()
                .map(move |dialect| (operation, *dialect))
        })
        .filter_map(|(operation, dialect)| {
            Some(hellas_gateway::Format {
                seller: hellas_adaptors::seller::Seller {
                    dialect,
                    quirks: operation.quirks.clone(),
                },
                route: route(operation)?,
            })
        })
        .collect();
    let mut routes = vec![];
    if let Some(first) = formats.first() {
        let mut key = first.route.clone();
        key.models = formats
            .iter()
            .map(|f| f.route.models.as_ref())
            .collect::<Option<Vec<_>>>()
            .map(|sets| {
                sets.into_iter()
                    .flatten()
                    .cloned()
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect()
            });
        routes.push(target(key, formats));
    }
    for operation in &terms.operations {
        if operation.formats.is_empty()
            && !operation.path.contains('{')
            && let Some(route) = route(operation)
        {
            routes.push(target(route, vec![]));
        }
    }
    Ok(routes)
}

/// Versioned model APIs have the same local path regardless of upstream prefix.
pub(crate) fn http_route_path(upstream_path: &str) -> &str {
    upstream_path
        .rfind("/v1/")
        .map_or(upstream_path, |offset| &upstream_path[offset..])
}

/// A configured execution destination. Ids are scoped to one daemon document.
pub struct BackendEntry {
    /// The resolved target, or why it is unavailable.
    pub target: Result<Target, String>,
    pub evaluator: Option<String>,
    pub max_in_flight: std::num::NonZeroUsize,
}

pub struct ExecutorGateway {
    backends: std::collections::BTreeMap<String, Arc<BackendRoute>>,
    signer: Arc<hellas_auth::ProducerSigningKey>,
    pub jobs: Arc<hellas_gateway::jobs::Jobs>,
    grants: Arc<std::sync::Mutex<GrantChannels>>,
    published: Arc<std::sync::Mutex<std::collections::BTreeMap<String, u64>>>,
}
impl ExecutorGateway {
    pub(crate) fn backend(&self, id: &str) -> Option<&BackendRoute> {
        self.backends.get(id).map(AsRef::as_ref)
    }

    /// The available target configured under `id`.
    pub fn target(&self, id: &str) -> Option<&Target> {
        self.backends.get(id)?.target.as_ref().ok()
    }

    pub fn new(
        backends: std::collections::BTreeMap<String, BackendEntry>,
        signer: Arc<hellas_auth::ProducerSigningKey>,
        context: commonware_runtime::tokio::Context,
    ) -> Arc<Self> {
        Self::prepare(
            backends,
            signer,
            Arc::new(hellas_gateway::jobs::Jobs::new(Default::default(), context)),
            None,
            &Default::default(),
            &[],
            None,
        )
    }

    pub(crate) fn prepare(
        backends: std::collections::BTreeMap<String, BackendEntry>,
        signer: Arc<hellas_auth::ProducerSigningKey>,
        jobs: Arc<hellas_gateway::jobs::Jobs>,
        previous: Option<&Self>,
        reuse: &std::collections::BTreeSet<String>,
        identities: &[hellas_gateway::BackendInfo],
        shared_grants: Option<Arc<std::sync::Mutex<GrantChannels>>>,
    ) -> Arc<Self> {
        let grants: Arc<std::sync::Mutex<GrantChannels>> = shared_grants
            .or_else(|| previous.map(|old| old.grants.clone()))
            .unwrap_or_default();
        let published = previous
            .map(|old| old.published.clone())
            .unwrap_or_default();
        let mut channels = grants.lock().unwrap();
        channels.retain(|_, channel| channel.strong_count() > 0);
        let mut resolved: std::collections::BTreeMap<_, _> = previous
            .into_iter()
            .flat_map(|previous| previous.backends.iter())
            .filter(|(id, _)| reuse.contains(*id))
            .map(|(id, inner)| (id.clone(), inner.clone()))
            .collect();
        resolved.extend(backends.into_iter().map(|(id, entry)| {
            let instance = identities
                .iter()
                .find(|info| info.id == id)
                .map_or_else(rand::random, |info| info.instance);
            let capacity = entry.max_in_flight.get();
            let slots = match previous
                .and_then(|previous| previous.backends.get(&id))
                .filter(|old| old.instance == instance)
            {
                Some(old) => {
                    assert_eq!(old.capacity, capacity, "an instance keeps its capacity");
                    old.slots.clone()
                }
                None => Arc::new(Semaphore::new(capacity)),
            };
            let mut target = entry.target;
            let reason = target.as_ref().err().cloned();
            let (mut down, mut error) = (
                Arc::new(std::sync::atomic::AtomicBool::new(reason.is_some())),
                Arc::new(std::sync::Mutex::new(reason)),
            );
            match &mut target {
                Ok(Target::Grant(grant)) => {
                    grant.scoped = false;
                    if let Some(key) = GrantChannelKey::from_options(&grant.options) {
                        let retained = channels.entry(key).or_default();
                        if let Some(channel) = retained.upgrade() {
                            grant.channel = channel;
                        } else {
                            *retained = Arc::downgrade(&grant.channel);
                        }
                    }
                    grant
                        .channel
                        .retired
                        .store(false, std::sync::atomic::Ordering::Release);
                    down = grant.channel.down.clone();
                    error = grant.channel.error.clone();
                }
                Ok(Target::Paid(paid)) => paid.instance = instance,
                _ => {}
            }
            let backend = Arc::new(BackendRoute {
                id: id.clone(),
                instance,
                jobs: jobs.clone(),
                published: published.clone(),
                evaluator: entry.evaluator,
                slots,
                capacity,
                down,
                error,
                target,
            });
            if let Some(paid) = backend.paid() {
                paid.channels.register(&backend);
                backend.down.store(
                    backend.error().is_some(),
                    std::sync::atomic::Ordering::Release,
                );
            }
            (id, backend)
        }));
        for channel in channels.values().filter_map(std::sync::Weak::upgrade) {
            channel.members.lock().unwrap().clear();
        }
        for (id, backend) in &resolved {
            if let Some(grant) = backend.grant() {
                grant.channel.members.lock().unwrap().insert(id.clone());
            }
        }
        drop(channels);
        let gateway = Arc::new(Self {
            backends: resolved,
            signer,
            jobs,
            grants,
            published,
        });
        if previous.is_none() {
            gateway.publish_instances();
        }
        gateway
    }

    pub(crate) fn publish_instances(&self) {
        let mut published = self.published.lock().unwrap();
        published.clear();
        for (id, backend) in &self.backends {
            published.insert(id.clone(), backend.instance);
        }
    }

    pub(crate) async fn retire(&self, next: &Self) -> Result<(), WorkShutdownError> {
        next.publish_instances();
        let mut failure = None;
        for (id, backend) in &self.backends {
            if next
                .backends
                .get(id)
                .is_some_and(|next| next.instance == backend.instance)
            {
                continue;
            }
            backend.slots.close();
            if let Some(grant) = backend.grant() {
                let retained = next.backends.values().any(|next| {
                    next.grant()
                        .is_some_and(|other| Arc::ptr_eq(&grant.channel, &other.channel))
                });
                grant
                    .channel
                    .retired
                    .store(!retained, std::sync::atomic::Ordering::Release);
            }
            if let Err(error) = backend.close_sessions().await {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    fn request<E: GatewayEvent>(
        &self,
        id: &str,
        request_job: Arc<hellas_gateway::jobs::Job>,
        request: WorkRequest,
    ) -> Result<WorkOutputStream<E>, WorkGatewayError> {
        let inner = self
            .backends
            .get(id)
            .ok_or(WorkGatewayError::Unsupported)?
            .clone();
        let permit = inner
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| WorkGatewayError::PreProposal(Box::new(WorkGatewayBusy.into())))?;
        let session_use = inner.use_session();
        let (requester, stream) = Requester::<E, WorkGatewayError>::new(request_job.clone());
        let signer = self.signer.clone();
        let jobs = self.jobs.clone();
        request_job
            .spawn(id, async move {
                let _permit = permit;
                let stop = requester.stop();
                let generation = std::sync::atomic::AtomicU64::new(0);
                let on_healthy = |generation| inner.health(None, generation);
                let displayed = requester
                    .job
                    .backend_data
                    .lock()
                    .unwrap()
                    .remove::<crate::node::paid::DisplayedQuote>()
                    .filter(|terms| terms.backend == inner.id);
                let run = match &inner.target {
                    Ok(target) => {
                        target
                            .invoke(crate::node::invoke::Run {
                                context: jobs.context(),
                                request: &request,
                                saved_job: None,
                                price: None,
                                quote: displayed,
                                signer: &signer,
                                deadline: None,
                                stop,
                                proposed: requester.job.proposal(),
                                observers: requester.observers(),
                                deliver: Some(requester.delivery()),
                                attempt: None,
                                on_healthy: Some(&on_healthy),
                                generation: Some(&generation),
                            })
                            .await
                    }
                    Err(reason) => Err(crate::execution::AttemptError::PreProposal(Box::new(
                        ExecutionError::Local(reason.clone()),
                    ))),
                };
                let generation = generation.load(std::sync::atomic::Ordering::Acquire);
                let result = match run {
                    Ok(_) => Ok(()),
                    Err(crate::execution::AttemptError::PreProposal(error)) => {
                        requester.job.pre_proposal_failure();
                        inner.note_failure(&error, true, generation);
                        Err(WorkGatewayError::PreProposal(Box::new(
                            pre_proposal_gateway_error(*error),
                        )))
                    }
                    Err(crate::execution::AttemptError::Committed(error)) => {
                        inner.note_failure(&error, false, generation);
                        Err(gateway_error(*error))
                    }
                    Err(crate::execution::AttemptError::Stopped(
                        crate::execution::RequestStopped::Disconnected,
                    )) => {
                        requester.job.stopped();
                        Ok(())
                    }
                    Err(crate::execution::AttemptError::Stopped(error)) => {
                        Err(gateway_error(error.into()))
                    }
                };
                drop(session_use);
                // Session ownership ends before the task releases its scheduling permit.
                if let Err(error) = finish_job(&requester.job, result, inner.close_sessions().await)
                {
                    requester.emit(Err(error));
                }
            })
            .map_err(|error| WorkGatewayError::PreProposal(Box::new(error.into())))?;
        Ok(stream)
    }
}
impl BackendRoute {
    async fn close_sessions(&self) -> Result<(), WorkShutdownError> {
        use std::sync::atomic::Ordering;
        if let Some(grant) = self.grant() {
            grant.channel.close_if_idle().await?;
        }
        if let Some(paid) = self.paid() {
            // Retirement and the last user synchronize on the slot lock,
            // never blocked by an in-flight opener or retained recovery.
            if !self.slots.is_closed() && paid.active.load(Ordering::Acquire) != 0 {
                return Ok(());
            }
            let mut slot = paid.slot.lock().await;
            if self.slots.is_closed() && paid.active.load(Ordering::Acquire) == 0 {
                slot.take();
                paid.release_owner();
            }
        }
        Ok(())
    }
    fn use_session(&self) -> Option<SessionUse> {
        let active = &self.paid()?.active;
        active.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Some(SessionUse(active.clone()))
    }

    pub(crate) fn note_failure(&self, error: &ExecutionError, pre_proposal: bool, generation: u64) {
        use crate::paid_client::PaidClientError;
        use hellas_channel::work::{ProposeError, WorkRefusal};
        let waiting = matches!(
            error,
            ExecutionError::Paid(
                PaidClientError::AwaitingSettlement(_) | PaidClientError::ChannelUnobserved { .. }
            ) | ExecutionError::Transaction(crate::transact::TransactError::Client(
                PaidClientError::Propose(ProposeError::Refused {
                    refusal: WorkRefusal::NotReady,
                    ..
                })
            ))
        );
        if waiting || backend_failed(error, pre_proposal) {
            if !waiting && let Some(paid) = self.paid() {
                let mut reopen = paid.reopen.lock().unwrap();
                if generation == paid.channels.generation() {
                    *reopen = Some(generation);
                }
            }
            self.health(Some(error.to_string()), generation);
        }
    }

    fn is_published(&self) -> bool {
        if self.slots.is_closed() {
            return false;
        }
        self.published.lock().unwrap().get(&self.id) == Some(&self.instance)
    }

    pub(crate) fn channel_changed(&self) {
        if self.slots.is_closed() {
            return;
        }
        self.jobs.change(|| {
            if !self.is_published() {
                return Vec::new();
            }
            let error = self.error();
            let down = error.is_some();
            if self.down.swap(down, std::sync::atomic::Ordering::AcqRel) == down {
                return Vec::new();
            }
            vec![hellas_gateway::jobs::Event::Backend {
                id: self.id.clone(),
                down,
                reason: error.unwrap_or_else(|| "channel settled".into()),
            }]
        });
    }

    pub(crate) fn health(&self, error: Option<String>, generation: u64) {
        self.jobs.change(|| {
            if !self.is_published() {
                return Vec::new();
            }
            let mut stored = self.error.lock().unwrap();
            let mut same_channel = true;
            if let Some(paid) = self.paid() {
                if generation != paid.channels.generation() {
                    return Vec::new();
                }
                same_channel = paid
                    .failure_generation
                    .swap(generation, std::sync::atomic::Ordering::AcqRel)
                    == generation;
            }
            if same_channel && *stored == error {
                return Vec::new();
            }
            *stored = error;
            drop(stored);
            let error = self.error();
            let down = error.is_some();
            self.down.store(down, std::sync::atomic::Ordering::Release);
            let ids = match self.grant() {
                Some(grant) => {
                    let published = self.published.lock().unwrap();
                    grant
                        .channel
                        .members
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|id| published.contains_key(*id))
                        .cloned()
                        .collect()
                }
                None => vec![self.id.clone()],
            };
            ids.into_iter()
                .map(|id| hellas_gateway::jobs::Event::Backend {
                    id,
                    down,
                    reason: error.clone().unwrap_or_else(|| "session opened".into()),
                })
                .collect()
        });
    }
}
fn finish_job(
    job: &hellas_gateway::jobs::Job,
    result: Result<(), WorkGatewayError>,
    closed: Result<(), WorkShutdownError>,
) -> Result<(), WorkGatewayError> {
    if let Err(error) = closed {
        tracing::warn!(%error, "session close retains recovery obligations");
    }
    if !matches!(&result, Err(WorkGatewayError::PreProposal(_))) {
        job.finish(if result.is_ok() {
            hellas_gateway::jobs::Outcome::Completed
        } else {
            hellas_gateway::jobs::Outcome::Failed
        });
    }
    result
}

fn backend_failed(error: &ExecutionError, pre_proposal: bool) -> bool {
    use crate::paid_client::PaidClientError as P;
    use GrantClientError as G;
    use hellas_authority::model::grant::records::GrantError;
    use hellas_channel::work::{DeliverError, ProposeError};
    use hellas_channel::work_store::StorageOutcome;
    use hellas_rpc::pb::work::GrantRefusalCode;
    if let Some(outcome) = error.storage_outcome() {
        return outcome != StorageOutcome::Rejected;
    }
    match error {
        ExecutionError::Paid(error)
        | ExecutionError::Transaction(crate::transact::TransactError::Client(error)) => matches!(
            error,
            P::Connect { .. }
                | P::OfferUnavailable { .. }
                | P::Query(hellas_chain::QueryError::ReadUnavailableTimeout { .. })
                | P::OfferRefused(_)
                | P::FundingTimeout { .. }
                | P::SetupEnded(_)
                | P::Endpoint(_)
                | P::ProviderIdentityPoisoned
                | P::Store(_)
                | P::Client(_)
                | P::Payment(_)
                | P::Timeout { .. }
                | P::Propose(
                    ProposeError::Transport(_) | ProposeError::Endpoint(_) | ProposeError::Conflict
                )
                | P::Deliver(DeliverError::Transport(_))
        ),
        ExecutionError::RecoveryRequired | ExecutionError::Io(_) => true,
        // A refusal of the request itself says nothing about the provider:
        // the next, well-formed request must not wait for a fresh session.
        ExecutionError::Grant(G::Refused { code, .. }) => {
            (pre_proposal && !refuses_the_request(*code))
                || *code == GrantRefusalCode::StaleGeneration
        }
        ExecutionError::Grant(error) => matches!(
            error,
            G::Grant(GrantError::Generation)
                | G::RecoveryRequired
                | G::Timeout { .. }
                | G::Wire(_)
                | G::Client(_)
        ),
        _ => false,
    }
}
impl WorkExecutionBackend for ExecutorGateway {
    fn backends(&self) -> Vec<hellas_gateway::BackendInfo> {
        self.backends
            .iter()
            .map(|(id, backend)| {
                let error = backend.error();
                hellas_gateway::BackendInfo {
                    id: id.clone(),
                    instance: backend.instance,
                    evaluator: backend.evaluator.clone(),
                    max_in_flight: backend.capacity,
                    in_flight: backend.capacity - backend.slots.available_permits(),
                    down: error.is_some(),
                    error,
                }
            })
            .collect()
    }
    fn max_steps<'a>(
        &'a self,
        id: &'a str,
        request_job: &'a hellas_gateway::jobs::Job,
    ) -> futures::future::BoxFuture<'a, Result<Option<u64>, WorkGatewayError>> {
        Box::pin(async move {
            if request_job.is_cancelled() {
                return Err(WorkGatewayError::Busy(WorkGatewayBusy));
            }
            let backend = self.backends.get(id).ok_or(WorkGatewayError::Unsupported)?;
            if let Some(paid) = backend.paid() {
                let generation = paid.channels.generation();
                let refused = |error: ExecutionError| {
                    let uncertain = error.storage_outcome()
                        == Some(hellas_channel::work_store::StorageOutcome::Uncertain);
                    backend.note_failure(&error, !uncertain, generation);
                    if uncertain {
                        gateway_error(error)
                    } else {
                        WorkGatewayError::PreProposal(Box::new(gateway_error(error)))
                    }
                };
                // Released before quoting: a slow provider or retained replay must not hold up quotes.
                let published = tokio::select! {
                    biased;
                    () = request_job.cancelled() => {
                        return Err(WorkGatewayError::Busy(WorkGatewayBusy));
                    }
                    held = paid.slot.lock() => held.clone(),
                };
                let session_terms = match published {
                    Some(published) => {
                        let admission = tokio::select! {
                            biased;
                            () = request_job.cancelled() => {
                                return Err(WorkGatewayError::Busy(WorkGatewayBusy));
                            }
                            _ = async {
                                match &published.observer {
                                    Some(obs) => obs.stopped().await,
                                    None => std::future::pending().await,
                                }
                            } => {
                                paid.channels.admitting().map_err(|e| refused(e.into()))?;
                                SlotAdmission::Settled
                            }
                            result = paid.slot_admission(&published) => result.map_err(refused)?,
                        };
                        (admission == SlotAdmission::Admitting).then(|| {
                            (
                                published.descriptor.invocation_policy().limits.step_bound(),
                                published.descriptor.fixed_price(),
                            )
                        })
                    }
                    None => None,
                };
                let (steps, price, quote) = if let Some((steps, price)) = session_terms {
                    (steps, price, None)
                } else if let Some(channel) =
                    paid.channels.admitting().map_err(|e| refused(e.into()))?
                {
                    (
                        channel.descriptor.invocation_policy().limits.step_bound(),
                        channel.descriptor.fixed_price(),
                        None,
                    )
                } else if let Some(policy) = &paid.policy {
                    (
                        policy.limits.step_bound(),
                        paid.options.expected_price,
                        None,
                    )
                } else {
                    let quote = tokio::select! {
                        biased;
                        () = request_job.cancelled() => {
                            return Err(WorkGatewayError::Busy(WorkGatewayBusy));
                        }
                        result = paid.quote(None) => result.map_err(|e| refused(e.into()))?,
                    };
                    (
                        quote.policy.invocation_policy.limits.step_bound(),
                        quote.policy.fixed_price,
                        Some(quote),
                    )
                };
                request_job.backend_data.lock().unwrap().insert(
                    crate::node::paid::DisplayedQuote {
                        backend: id.into(),
                        instance: backend.instance,
                        generation,
                        price,
                        max_price: paid.options.expected_price,
                        quote,
                    },
                );
                return Ok(Some(steps));
            }
            let Ok(target) = &backend.target else {
                return Ok(None);
            };
            tokio::select! {
                biased;
                () = request_job.cancelled() => Err(WorkGatewayError::Busy(WorkGatewayBusy)),
                result = target.render_policy() => result
                    .map(|policy| policy.map(|policy| policy.limits.step_bound()))
                    .map_err(|error| {
                        WorkGatewayError::PreProposal(Box::new(gateway_error(
                            error.into_execution(),
                        )))
                    }),
            }
        })
    }
    fn fetch(
        &self,
        backend: &str,
        request_job: Arc<hellas_gateway::jobs::Job>,
        request: WorkFetchRequest,
    ) -> Result<WorkOutputStream<OutputEvent>, WorkGatewayError> {
        self.request(backend, request_job, WorkRequest::Fetch(request))
    }
    fn run(
        &self,
        backend: &str,
        request_job: Arc<hellas_gateway::jobs::Job>,
        job: hellas_client::model::ComputeJob,
    ) -> Result<WorkOutputStream<ComputeEvent>, WorkGatewayError> {
        let evaluator = self
            .backends
            .get(backend)
            .and_then(|b| b.evaluator.clone())
            .ok_or(WorkGatewayError::Unsupported)?;
        self.request(
            backend,
            request_job,
            WorkRequest::Job(
                JobInput::Compute {
                    evaluator,
                    environment: job.environment,
                    plan: job.plan,
                    inputs: job.inputs,
                    content: Arc::new(job.content),
                },
                Default::default(),
            ),
        )
    }
}

impl ExecutorGateway {
    /// Stop admission now, then finish accepted jobs and their funding obligations.
    pub fn drain(&self) -> impl Future<Output = Result<(), WorkShutdownError>> + '_ {
        for backend in self.backends.values() {
            backend.slots.close();
            if let Some(grant) = backend.grant() {
                grant
                    .channel
                    .retired
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }
        self.jobs.close();
        async move {
            let mut drained = self.jobs.drain().await;
            for backend in self.backends.values() {
                if let Err(error) = backend.close_sessions().await {
                    drained = drained.and(Err(error));
                }
                if let Some(paid) = backend.paid() {
                    paid.release_owner();
                    if paid.standalone {
                        paid.channels.shutdown().await;
                    }
                }
            }
            drained
        }
    }
}

fn execution(e: impl std::error::Error + Send + Sync + 'static) -> WorkGatewayError {
    WorkGatewayError::Execution(Box::new(e))
}
fn rejected(e: impl std::error::Error + Send + Sync + 'static) -> WorkGatewayError {
    WorkGatewayError::Rejected(Box::new(e))
}

fn pre_proposal_gateway_error(error: ExecutionError) -> WorkGatewayError {
    use crate::client_owner::ClientOwnerError;
    use crate::coin_owner::CoinOwnerError;
    use crate::paid_client::PaidClientError;
    use crate::transact::TransactError;
    use hellas_channel::work::ProposeError;
    use hellas_channel::work_store::{ChannelStateError, WorkStoreError};

    let paid_error = match &error {
        ExecutionError::Paid(paid) | ExecutionError::Transaction(TransactError::Client(paid)) => {
            paid
        }
        _ => return gateway_error(error),
    };
    match paid_error {
        PaidClientError::Propose(ProposeError::Store(WorkStoreError::Channel(
            ChannelStateError::OverCredit {
                ledger: "capacity", ..
            },
        ))) => PaymentRequired::ChannelCapacity.into(),
        PaidClientError::Owner(ClientOwnerError::Plan(CoinOwnerError::Insufficient { .. })) => {
            PaymentRequired::BuyerFunds.into()
        }
        _ => gateway_error(error),
    }
}

/// A provider's refusal of the request itself (its shape, resource or
/// bounds) is the caller's to fix: it reaches the caller as a rejection and
/// leaves the backend up, so the next request reuses the session instead of
/// waiting for every job on it to end. Capacity, authority and store
/// refusals still count against the backend.
#[cfg(test)]
#[test]
fn a_refused_request_leaves_its_backend_up() {
    use hellas_rpc::pb::work::GrantRefusalCode as C;
    let refused = |code| {
        ExecutionError::Grant(GrantClientError::Refused {
            code,
            current_revision: 0,
            proposal_nonce_high_water: 0,
            terminal: None,
            limit: None,
        })
    };
    for code in [
        C::Malformed,
        C::OutOfScope,
        C::Origin,
        C::PathMethod,
        C::Tls,
        C::Headers,
        C::GenerationCap,
        C::StreamUsage,
        C::ResponseCap,
    ] {
        assert!(!backend_failed(&refused(code), true), "{code:?}");
        assert!(
            matches!(gateway_error(refused(code)), WorkGatewayError::Rejected(_)),
            "{code:?}"
        );
    }
    for code in [C::QueueCapacity, C::Unauthorized, C::StorageUnavailable] {
        assert!(backend_failed(&refused(code), true), "{code:?}");
        assert!(!backend_failed(&refused(code), false), "{code:?}");
    }
    assert!(backend_failed(&refused(C::StaleGeneration), false));
}

#[cfg(test)]
#[test]
fn only_funding_exhaustion_is_payment_required_before_proposal() {
    use crate::client_owner::ClientOwnerError;
    use crate::coin_owner::CoinOwnerError;
    use crate::paid_client::PaidClientError;
    use crate::transact::TransactError;
    use hellas_channel::work::ProposeError;
    use hellas_channel::work_store::{ChannelStateError, WorkStoreError};

    let over_credit = |ledger| {
        ExecutionError::Transaction(TransactError::Client(PaidClientError::Propose(
            ProposeError::Store(WorkStoreError::Channel(ChannelStateError::OverCredit {
                ledger,
                used: 200,
                reserved: 0,
                price: 20,
                limit: 200,
            })),
        )))
    };
    assert!(matches!(
        pre_proposal_gateway_error(over_credit("capacity")),
        WorkGatewayError::PaymentRequired(PaymentRequired::ChannelCapacity)
    ));
    assert!(matches!(
        gateway_error(over_credit("capacity")),
        WorkGatewayError::Execution(_)
    ));
    assert!(matches!(
        pre_proposal_gateway_error(over_credit("compute")),
        WorkGatewayError::Execution(_)
    ));
    let funding_error = ExecutionError::Paid(PaidClientError::Owner(ClientOwnerError::Plan(
        CoinOwnerError::Insufficient {
            required: 200,
            available: 0,
        },
    )));
    assert!(matches!(
        pre_proposal_gateway_error(funding_error),
        WorkGatewayError::PaymentRequired(PaymentRequired::BuyerFunds)
    ));
}

#[cfg(test)]
#[test]
fn unsupported_grant_and_paid_methods_report_an_incompatible_peer() {
    use crate::paid_client::PaidClientError;
    use crate::transact::TransactError;
    use hellas_channel::work::ProposeError;
    use hellas_channel::work_handshake::SetupExchangeError;
    use hellas_client::ClientError;
    use hellas_wire::WireStatus;

    let status = || WireStatus::unimplemented("peer diagnostic");
    for error in [
        GrantClientError::Wire(status()).into(),
        GrantClientError::Client(ClientError::wire("open failed", status())).into(),
        PaidClientError::Setup(SetupExchangeError::Transport(status())).into(),
        PaidClientError::Client(ClientError::source(
            "proposal failed",
            ProposeError::Transport(status()),
        ))
        .into(),
        TransactError::Client(PaidClientError::Propose(ProposeError::Transport(status()))).into(),
    ] {
        assert!(matches!(
            gateway_error(error),
            WorkGatewayError::IncompatiblePeer
        ));
    }
}

/// What every presentation reports for a failed run.
fn gateway_error(error: ExecutionError) -> WorkGatewayError {
    if error.unsupported_method() {
        return WorkGatewayError::IncompatiblePeer;
    }
    match error {
        ExecutionError::Grant(error) => grant_error(error),
        ExecutionError::Paid(ref e)
        | ExecutionError::Transaction(crate::transact::TransactError::Client(ref e))
            if e.timed_out() =>
        {
            WorkGatewayError::Timeout(Box::new(error))
        }
        #[cfg(feature = "compute")]
        ExecutionError::LocalAdmission(_) => WorkGatewayBusy.into(),
        ExecutionError::Job(error) => rejected(error),
        ExecutionError::Identity => rejected(ExecutionError::Identity),
        ExecutionError::Stopped(error) => WorkGatewayError::Timeout(Box::new(error)),
        error => execution(error),
    }
}

fn grant_dial_failed(error: &GrantClientError) -> bool {
    matches!(error, GrantClientError::Client(hellas_client::ClientError::Source { source, .. })
        if source.is::<iroh::endpoint::ConnectError>())
}

fn grant_error(e: GrantClientError) -> WorkGatewayError {
    use hellas_rpc::pb::work::{GrantRefusalCode as C, WorkRefused};
    let code = match &e {
        GrantClientError::Refused { code, .. } => Some(*code),
        GrantClientError::Wire(status)
        | GrantClientError::Client(hellas_client::ClientError::Wire { source: status, .. })
            if status.code() == hellas_wire::WireCode::DeadlineExceeded =>
        {
            return WorkGatewayError::Timeout(Box::new(e));
        }
        GrantClientError::Wire(status)
        | GrantClientError::Client(hellas_client::ClientError::Wire { source: status, .. })
            if matches!(
                status.code(),
                hellas_wire::WireCode::PermissionDenied | hellas_wire::WireCode::Unauthenticated
            ) =>
        {
            Some(C::Unauthorized)
        }
        GrantClientError::Store(store) => WorkRefused::from(store)
            .grant
            .and_then(|r| C::try_from(r.code).ok()),
        GrantClientError::Grant(grant) => WorkRefused::from(
            &hellas_authority::work_store::grant::NodeStoreError::Grant(grant.clone()),
        )
        .grant
        .and_then(|r| C::try_from(r.code).ok()),
        _ => None,
    };
    if matches!(
        e,
        GrantClientError::Timeout { .. } | GrantClientError::AdmissionExpired
    ) {
        return WorkGatewayError::Timeout(Box::new(e));
    }
    let unreachable = match &e {
        GrantClientError::Wire(status)
        | GrantClientError::Client(hellas_client::ClientError::Wire { source: status, .. }) => {
            status.code() == hellas_wire::WireCode::Unavailable
        }
        _ => grant_dial_failed(&e),
    };
    if unreachable {
        let reason = if grant_dial_failed(&e) {
            "provider_dial"
        } else {
            "wire_unavailable"
        };
        tracing::warn!(reason, "grant provider unavailable");
        return WorkGatewayError::Unreachable(Box::new(e));
    }
    if let Some(reason) = code {
        tracing::debug!(?reason, "grant request refused");
    }
    match code {
        Some(C::Budget) => WorkGatewayError::Quota(Box::new(e)),
        Some(C::Concurrency | C::QueueCapacity | C::StateCapacity) => WorkGatewayBusy.into(),
        Some(
            C::Unauthorized
            | C::Expired
            | C::Paused
            | C::Revoked
            | C::Quarantined
            | C::StaleGeneration
            | C::StaleRevision,
        ) => WorkGatewayError::Denied(Box::new(e)),
        Some(code) if refuses_the_request(code) => rejected(e),
        _ => execution(e),
    }
}

/// Whether a grant refusal is the provider's verdict on the request: its
/// shape, its resource or its bounds, which the caller must change.
fn refuses_the_request(code: hellas_rpc::pb::work::GrantRefusalCode) -> bool {
    use hellas_rpc::pb::work::GrantRefusalCode as C;
    matches!(
        code,
        C::Malformed
            | C::OutOfScope
            | C::Origin
            | C::PathMethod
            | C::Tls
            | C::Headers
            | C::GenerationCap
            | C::StreamUsage
            | C::ResponseCap
    )
}
#[cfg(test)]
mod grant_tests;

#[cfg(test)]
mod output_tests {
    use super::*;
    use futures::StreamExt;

    type TestRequester = Requester<OutputEvent, WorkGatewayError>;

    #[test]
    fn fetch_prefix_preserves_batched_events_and_split_trailing_frames() {
        use hellas_rpc::protocol::invocation::fetch;
        let expected: Vec<_> = (0..100)
            .map(|index| OutputEvent::TextDelta {
                index,
                delta: format!("delta {index}"),
                channel: hellas_rpc::output::TextChannel::Output,
            })
            .collect();
        let wire: Vec<_> = expected
            .iter()
            .flat_map(|event| {
                fetch::frame_event(&hellas_rpc::fetch::encode_fetch_event_payload(event).unwrap())
                    .unwrap()
            })
            .collect();
        for size in [1, 3, 127, wire.len() - 1, wire.len()] {
            let mut pending = Vec::new();
            let mut actual = Vec::new();
            let mut offset = 0;
            for bytes in wire.chunks(size) {
                actual.extend(
                    fetch_prefix(
                        ArtifactChunk {
                            name: fetch::RESPONSE_EVENTS.into(),
                            format: fetch::RESPONSE_EVENTS_FORMAT.into(),
                            offset,
                            bytes: hellas_rpc::JsonBytes(bytes.to_vec()),
                        },
                        &mut pending,
                    )
                    .unwrap(),
                );
                offset += bytes.len() as u64;
            }
            assert_eq!(actual, expected, "chunk size {size}");
            assert!(pending.is_empty());
        }
    }

    #[test]
    fn compute_preserves_named_buffers_and_raw_emissions() {
        let mut pending = Vec::new();
        for (name, offset) in [("transcription", 0), ("transcription", 3), ("emitted", 0)] {
            let chunk = ArtifactChunk {
                name: name.into(),
                format: "catena.bytes.v1".into(),
                offset,
                bytes: hellas_rpc::JsonBytes(vec![0, 255, 17]),
            };
            let events = ComputeEvent::prefix(chunk.clone(), &mut pending).unwrap();
            assert!(matches!(&events[..], [ComputeEvent::Output(output)] if output == &chunk));
        }
        // Emissions are values, not necessarily u32 tokenizer ids; chunk
        // boundaries may split a value. Only the presentation interprets them.
        let bytes = u64::MAX.to_le_bytes();
        for (offset, bytes) in [(0, &bytes[..3]), (3, &bytes[3..])] {
            let events = ComputeEvent::prefix(
                ArtifactChunk {
                    name: "emitted".into(),
                    format: "catena.u64le.v1".into(),
                    offset,
                    bytes: hellas_rpc::JsonBytes(bytes.to_vec()),
                },
                &mut pending,
            )
            .unwrap();
            assert!(matches!(&events[..], [ComputeEvent::Output(chunk)]
                if chunk.name == "emitted" && chunk.format == "catena.u64le.v1" && chunk.offset == offset && chunk.bytes.as_bytes() == bytes));
        }
        assert!(pending.is_empty());
    }

    #[test]
    fn compute_completion_preserves_buffers_failure_and_provider() {
        use hellas_rpc::protocol::invocation::{
            Artifact,
            compute::RunMetadata,
            output::{FailureReason, Outcome},
        };
        let provider = hellas_auth::ProducerSigningKey::from_secret_bytes([17; 32])
            .unwrap()
            .public_key();
        let mut output = InvocationOutput {
            outcome: Outcome::Succeeded,
            artifacts: vec![Artifact::new(
                "transcription",
                "catena.bytes.v1",
                vec![1, 2, 3],
            )],
            metadata: hellas_rpc::JsonBytes(
                hellas_rpc::canonical_dag_cbor(&RunMetadata {
                    steps: 0,
                    stop: None,
                })
                .unwrap(),
            ),
        };
        for failed in [false, true] {
            if failed {
                output.outcome = Outcome::Failed(FailureReason::Execution);
                output.metadata = hellas_rpc::JsonBytes(Vec::new());
            }
            let event = ComputeEvent::completed(&output, &provider).unwrap();
            assert!(
                matches!(event, ComputeEvent::Done { output: actual, provider: signer }
                if actual == output && signer == provider)
            );
        }
    }

    /// A delivered result the caller's cap cut ends its stream with the cut,
    /// which every presentation reports as a client error.
    #[test]
    fn a_cut_fetch_result_ends_with_the_cut() {
        use hellas_rpc::protocol::invocation::output::{FailureReason, Outcome};
        let provider = hellas_auth::ProducerSigningKey::from_secret_bytes([17; 32])
            .unwrap()
            .public_key();
        let mut output = InvocationOutput {
            outcome: Outcome::Failed(FailureReason::CallerLimit),
            artifacts: vec![],
            metadata: hellas_rpc::JsonBytes(Vec::new()),
        };
        assert!(matches!(
            OutputEvent::completed(&output, &provider),
            Err(WorkGatewayError::Cut)
        ));
        output.outcome = Outcome::Failed(FailureReason::Execution);
        assert!(matches!(
            OutputEvent::completed(&output, &provider),
            Err(WorkGatewayError::Execution(_))
        ));
    }

    fn text(delta: &str) -> OutputEvent {
        OutputEvent::TextDelta {
            index: 0,
            delta: delta.into(),
            channel: hellas_rpc::output::TextChannel::Output,
        }
    }

    #[tokio::test]
    async fn preserving_an_instance_keeps_its_in_flight_capacity() {
        let entry = || BackendEntry {
            target: Err("model unavailable".into()),
            evaluator: None,
            max_in_flight: std::num::NonZeroUsize::new(2).unwrap(),
        };
        let gateway = ExecutorGateway::new(
            [("local".into(), entry())].into(),
            Arc::new(hellas_auth::ProducerSigningKey::from_secret_bytes([1; 32]).unwrap()),
            hellas_channel::test_support::context(),
        );
        let first = gateway.backends["local"]
            .slots
            .clone()
            .acquire_owned()
            .await
            .unwrap();
        let second = gateway.backends["local"]
            .slots
            .clone()
            .acquire_owned()
            .await
            .unwrap();
        let next = ExecutorGateway::prepare(
            [("local".into(), entry())].into(),
            gateway.signer.clone(),
            gateway.jobs.clone(),
            Some(&gateway),
            &Default::default(),
            &gateway.backends(),
            None,
        );
        gateway.retire(&next).await.unwrap();
        assert_eq!(next.backends()[0].in_flight, 2);
        assert!(!next.backends["local"].slots.is_closed());
        drop((first, second));
        assert_eq!(next.backends()[0].in_flight, 0);
        next.drain().await.unwrap();
    }

    #[tokio::test]
    async fn close_failure_preserves_a_delivered_result_and_finishes_the_job() {
        let jobs = crate::test_support::jobs();
        let job = crate::test_support::request_job(&jobs);
        job.accepted();
        let (_, mut events) = jobs.watch(|_| ());
        assert!(finish_job(&job, Ok(()), Err(WorkShutdownError::Poisoned)).is_ok());
        assert!(jobs.watch(|jobs| jobs).0.is_empty());
        assert!(
            matches!(events.try_recv().unwrap(), hellas_gateway::jobs::Event::Job { job } if job.outcome == Some(hellas_gateway::jobs::Outcome::Completed))
        );
        jobs.drain().await.unwrap();
    }

    #[tokio::test]
    async fn pinned_clone_cannot_lease_a_cached_software_session() {
        let (_fixture, target, endpoint, _validator) =
            crate::paid_client::tests::concurrency::cached_paid_backend().await;
        let paid = target.resident().unwrap();
        let slot = paid.published_slot().await.unwrap();
        let mut pinned = paid.clone();
        pinned.options.apple_policy =
            hellas_client::ApplePolicy::from_requirements(None, Some(&[[1; 32].into()])).unwrap();
        assert_eq!(
            pinned.slot_admission(&slot).await.unwrap(),
            SlotAdmission::Reopen
        );
        assert_eq!(
            paid.slot_admission(&slot).await.unwrap(),
            SlotAdmission::Admitting
        );
        endpoint.close().await;
    }

    #[tokio::test]
    async fn completed_paid_users_close_even_before_their_permits_drop() {
        let (_fixture, target, endpoint, _validator) =
            crate::paid_client::tests::concurrency::cached_paid_backend().await;
        let gateway = ExecutorGateway::new(
            [(
                "paid".into(),
                BackendEntry {
                    target: Ok(Target::Paid(target)),
                    evaluator: None,
                    max_in_flight: std::num::NonZeroUsize::new(2).unwrap(),
                },
            )]
            .into(),
            Arc::new(hellas_auth::ProducerSigningKey::from_secret_bytes([1; 32]).unwrap()),
            hellas_channel::test_support::context(),
        );
        let backend = gateway.backend("paid").unwrap();
        let first = backend.slots.clone().acquire_owned().await.unwrap();
        let second = backend.slots.clone().acquire_owned().await.unwrap();
        let next = ExecutorGateway::prepare(
            Default::default(),
            gateway.signer.clone(),
            gateway.jobs.clone(),
            Some(&gateway),
            &Default::default(),
            &[],
            None,
        );
        let paid = backend.paid().unwrap();
        use futures::FutureExt as _;
        let held = paid.slot.lock().await;
        assert!(backend.close_sessions().now_or_never().is_none());
        let active = backend.use_session().unwrap();
        backend
            .close_sessions()
            .now_or_never()
            .expect("cleanup waited for another paid job")
            .unwrap();

        let mut retiring = std::pin::pin!(gateway.retire(&next));
        assert!(futures::poll!(&mut retiring).is_pending());
        // The last user leaves while retirement waits. Both permits are still held.
        drop((active, held));
        retiring.await.unwrap();
        assert!(
            paid.slot.lock().await.is_none(),
            "retired session must close once no user remains"
        );
        drop((first, second));
        gateway.drain().await.unwrap();
        endpoint.close().await;
    }

    #[tokio::test]
    async fn buffered_reconnect_burst_is_delivered_and_releases_byte_budget() {
        let (requester, mut response) = TestRequester::new(crate::test_support::job());
        let budget = requester.budget.clone();
        // Retained output can arrive in one burst before HTTP gets a poll.
        for position in 0..128 {
            requester.emit(Ok(WorkEvent::Output(text(&position.to_string()))));
        }
        drop(requester);
        let mut count = 0;
        while let Some(event) = response.next().await {
            event.unwrap();
            count += 1;
        }
        assert_eq!(count, 128);
        assert_eq!(budget.available_permits(), OUTPUT_BUFFER_BYTES);
    }

    #[tokio::test]
    async fn output_budget_includes_one_kib_per_event_and_accepts_exactly_sixteen_mib() {
        let limit = 16 << 20;
        for charged in [limit - 1, limit, limit + 1] {
            let (requester, _stream) = TestRequester::new(crate::test_support::job());
            let payload = charged - 1024 - text("").bytes();
            requester.emit(Ok(WorkEvent::Output(text(&"x".repeat(payload)))));
            assert_eq!(*requester.overflow.borrow(), charged > limit);
            let used = if charged > limit { 0 } else { charged };
            assert_eq!(requester.budget.available_permits(), limit - used);
        }
    }

    #[tokio::test]
    async fn mandatory_transcripts_use_one_of_16384_slots_and_zero_byte_permits() {
        let (requester, _stream) = TestRequester::new(crate::test_support::job());
        for count in 1..=16385 {
            requester.emit(Ok(WorkEvent::Transcript(vec![1])));
            assert_eq!(*requester.overflow.borrow(), count > 16384);
            assert_eq!(
                requester.sender.capacity(),
                16384usize.saturating_sub(count)
            );
            assert_eq!(requester.budget.available_permits(), 16 << 20);
        }
    }

    #[tokio::test]
    async fn a_transcript_larger_than_the_output_budget_is_delivered() {
        let (requester, mut response) = TestRequester::new(crate::test_support::job());
        // A job may be authorised to spool more evidence than the whole
        // slow-consumer queue holds. That evidence is mandatory and already
        // resident, so it must not be charged against the reader's budget;
        // otherwise a verified, already-paid result cannot be delivered and
        // its completion is suppressed with it.
        let transcript = vec![0xab; OUTPUT_BUFFER_BYTES + 4096];
        requester.emit(Ok(WorkEvent::Transcript(transcript.clone())));
        requester.emit(Ok(WorkEvent::Output(text("done"))));
        drop(requester);
        assert!(
            matches!(response.next().await.unwrap().unwrap(), WorkEvent::Transcript(actual) if actual == transcript),
            "the whole signed transcript is delivered"
        );
        assert!(
            matches!(
                response.next().await.unwrap().unwrap(),
                WorkEvent::Output(_)
            ),
            "and the completion follows it"
        );
        assert!(response.next().await.is_none());
    }

    #[tokio::test]
    async fn slow_reader_gets_an_error_without_blocking_payment() {
        let (requester, mut response) = TestRequester::new(crate::test_support::job());
        // A stalled reader cannot retain more than the byte budget, and the
        // synchronous producer callback still returns without waiting on it.
        let half = OUTPUT_BUFFER_BYTES / 2 - OUTPUT_EVENT_OVERHEAD - text("").bytes();
        for _ in 0..3 {
            requester.emit(Ok(WorkEvent::Output(text(&"x".repeat(half)))));
        }
        assert_eq!(requester.budget.available_permits(), 0);
        assert!(
            response
                .next()
                .await
                .unwrap()
                .unwrap_err()
                .to_string()
                .contains("too slow")
        );
        assert!(requester.is_closed());
        assert!(response.next().await.is_none());
    }

    #[tokio::test]
    async fn n6_retired_backend_late_failure_emits_no_stale_outage() {
        let (_f1, b1, ep1, _v1) =
            crate::paid_client::tests::concurrency::cached_paid_backend().await;
        let (_f2, b2, ep2, _v2) =
            crate::paid_client::tests::concurrency::cached_paid_backend().await;
        let signer = Arc::new(hellas_auth::ProducerSigningKey::from_secret_bytes([1; 32]).unwrap());
        let jobs = crate::test_support::jobs();
        let work_v1 = ExecutorGateway::prepare(
            [(
                "paid".into(),
                BackendEntry {
                    target: Ok(Target::Paid(b1)),
                    evaluator: None,
                    max_in_flight: std::num::NonZeroUsize::MIN,
                },
            )]
            .into(),
            signer.clone(),
            jobs.clone(),
            None,
            &Default::default(),
            &[hellas_gateway::BackendInfo {
                id: "paid".into(),
                instance: 11,
                evaluator: None,
                max_in_flight: 1,
                in_flight: 0,
                down: false,
                error: None,
            }],
            None,
        );
        let work_v2 = ExecutorGateway::prepare(
            [(
                "paid".into(),
                BackendEntry {
                    target: Ok(Target::Paid(b2)),
                    evaluator: None,
                    max_in_flight: std::num::NonZeroUsize::MIN,
                },
            )]
            .into(),
            signer,
            jobs.clone(),
            Some(&work_v1),
            &Default::default(),
            &[hellas_gateway::BackendInfo {
                id: "paid".into(),
                instance: 22,
                evaluator: None,
                max_in_flight: 1,
                in_flight: 0,
                down: false,
                error: None,
            }],
            None,
        );
        // Publish v2 BEFORE retiring v1 (even before v1's slots close!).
        work_v2.publish_instances();
        let (_, mut events) = jobs.watch(|_| ());
        work_v1
            .backend("paid")
            .unwrap()
            .note_failure(&ExecutionError::RecoveryRequired, false, 0);
        work_v1.backend("paid").unwrap().channel_changed();
        assert!(
            events.try_recv().is_err(),
            "retired backend must not publish stale outage events once v2 is live"
        );
        assert!(!work_v2.backends()[0].down);

        work_v1.retire(&work_v2).await.unwrap();
        work_v2.drain().await.unwrap();
        ep1.close().await;
        ep2.close().await;
    }
}

#[cfg(test)]
mod http_tests;
