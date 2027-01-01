//! The gateway backend: every HTTP request becomes one job on the job
//! commands' target, run by the same [`Executor`]. Admission, streamed
//! output and shutdown are shared here.
pub(crate) mod provider;
use crate::execution::{ExecutionError, Executor};
use crate::grant_client::GrantClientError;
use crate::job::{Job, JobError, JobInput};
use crate::paid_client::PaidWorkSession;
use futures::{future::BoxFuture, stream::BoxStream};
use hellas_authority::model::grant::records::GrantPolicy;
use hellas_client::fetch::admit_routed_fetch;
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
pub const OUTPUT_BUFFER_BYTES: usize = 4 * hellas_wire::frame::MAX_FRAME_BYTES;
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
    /// The signed transcript, then the completion. Queueing is the handoff.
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
            Box::pin(std::future::ready(Ok(())))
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
    pub(crate) fn paid_job(&self, session: &PaidWorkSession, price: u64) -> Result<Job, JobError> {
        let input = self.admitted(
            session.descriptor().invocation_policy(),
            session.assurance(),
            true,
        )?;
        Ok(Job::from_input(price, input)?.with_source_hints(self.source_hints()))
    }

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

/// A runtime backend and its shared scheduling state.
#[derive(Clone)]
pub struct Backend {
    id: String,
    instance: u64,
    /// The job table of the gateway that prepared this backend.
    jobs: Option<Arc<hellas_gateway::jobs::Jobs>>,
    evaluator: Option<String>,
    slots: Arc<Semaphore>,
    capacity: usize,
    down: Arc<std::sync::atomic::AtomicBool>,
    error: Arc<std::sync::Mutex<Option<String>>>,
    pub state: BackendState,
}

#[derive(Clone)]
pub enum BackendState {
    Unavailable(String),
    Local {
        execution: crate::execution::local::LocalExecution,
        timeout: std::time::Duration,
    },
    Fetch {
        execution: hellas_executor::ExecutorHandle,
        policy: InvocationPolicy,
    },
    Grant(Box<GrantBackend>),
    Paid(Box<PaidBackend>),
}

#[derive(Clone)]
pub struct PaidBackend {
    pub(crate) channels: Arc<crate::paid_client::ProviderChannels>,
    /// Absent until quoted; saved jobs already carry their policy.
    pub(crate) policy: Option<InvocationPolicy>,
    pub options: crate::paid_client::PaidWorkOptions,
    /// The provider admits few connections of one buyer, so all sessions share one.
    pub(crate) dialer: Arc<hellas_client::grant::link::WorkLink>,
    pub settlement_key: hellas_kernel::Secp256k1Signer,
    pub owner: Arc<crate::client_owner::ClientOwner>,
    /// Only a cache. Each request keeps its own reference through payment.
    pub(crate) session: Arc<std::sync::Mutex<Option<Arc<PaidWorkSession>>>>,
}
#[derive(Clone)]
struct RenderedQuote {
    backend: String,
    instance: u64,
    price: u64,
    quote: Option<crate::paid_client::PaidQuote>,
}
impl PaidBackend {
    async fn terms<'a>(
        &'a self,
        channel: Option<&'a hellas_channel::model::setup::WorkChannelDescriptor>,
        quote: &'a mut Option<crate::paid_client::PaidQuote>,
    ) -> Result<(&'a InvocationPolicy, u64), crate::paid_client::PaidClientError> {
        if let Some(channel) = channel {
            return Ok((channel.invocation_policy(), channel.fixed_price()));
        }
        if let Some(policy) = &self.policy {
            return Ok((policy, self.options.expected_price));
        }
        let quote = match quote {
            Some(quote) => quote,
            None => quote.insert(self.quote(None).await?),
        };
        Ok((&quote.policy.invocation_policy, quote.policy.fixed_price))
    }

    async fn quote(
        &self,
        deadline: Option<std::time::SystemTime>,
    ) -> Result<crate::paid_client::PaidQuote, crate::paid_client::PaidClientError> {
        crate::paid_client::request_quote(
            &self.options,
            &self.dialer,
            &self.settlement_key,
            self.owner.principal(),
            deadline,
        )
        .await
    }
}
#[derive(Clone)]
pub struct GrantBackend {
    pub options: crate::grant_client::GrantSessionOptions,
    pub transport: crate::grant_client::GrantTransport,
    pub policy: GrantPolicy,
    pub(crate) channel: Arc<GrantChannel>,
}

#[derive(Default)]
pub(crate) struct GrantChannel {
    session: tokio::sync::Mutex<Option<crate::grant_client::GrantSession>>,
    active: Arc<std::sync::atomic::AtomicUsize>,
    members: std::sync::Mutex<std::collections::BTreeSet<String>>,
    retired: std::sync::atomic::AtomicBool,
    down: Arc<std::sync::atomic::AtomicBool>,
    error: Arc<std::sync::Mutex<Option<String>>>,
}
// Standing resolves every offer generation for this client to the current channel.
#[derive(PartialEq, Eq, Hash)]
struct GrantChannelKey {
    home: std::path::PathBuf,
    network: hellas_kernel::NetworkId,
    provider: hellas_rpc::ContentId,
    grant: hellas_auth::authority::GrantId,
    client: hellas_authority::model::grant::ChannelClient,
}
type GrantChannels = std::collections::HashMap<GrantChannelKey, std::sync::Weak<GrantChannel>>;
struct SessionUse(Arc<std::sync::atomic::AtomicUsize>);
impl Drop for SessionUse {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}
impl GrantBackend {
    fn channel_key(&self) -> Option<GrantChannelKey> {
        let offer = self.options.target.offer();
        Some(GrantChannelKey {
            home: self.options.database.home().to_path_buf(),
            network: offer.network,
            provider: offer.provider.content_id(),
            grant: offer.grant.id,
            client: hellas_authority::model::grant::ChannelClient::new(
                self.options.principal,
                self.options.signer.public_key(),
            )
            .ok()?,
        })
    }
}

impl Backend {
    fn new(state: BackendState) -> Self {
        Self {
            id: String::new(),
            instance: 0,
            jobs: None,
            evaluator: None,
            slots: Arc::new(Semaphore::new(1)),
            capacity: 1,
            down: Default::default(),
            error: Default::default(),
            state,
        }
    }
    pub(crate) fn unavailable(reason: String) -> Self {
        let backend = Self::new(BackendState::Unavailable(reason.clone()));
        backend
            .down
            .store(true, std::sync::atomic::Ordering::Release);
        *backend.error.lock().unwrap() = Some(reason);
        backend
    }
    pub(crate) fn error(&self) -> Option<String> {
        if let BackendState::Paid(paid) = &self.state
            && let Err(error) = paid.channels.check()
        {
            return Some(error.to_string());
        }
        self.error.lock().unwrap().clone()
    }
    pub(crate) fn observed_paid(
        channels: Option<Arc<crate::paid_client::ProviderChannels>>,
        policy: Option<InvocationPolicy>,
        options: crate::paid_client::PaidWorkOptions,
        endpoint: iroh::Endpoint,
        settlement_key: hellas_kernel::Secp256k1Signer,
        owner: Arc<crate::client_owner::ClientOwner>,
    ) -> Self {
        let channels = channels.unwrap_or_else(|| {
            crate::paid_client::PayerChannels::default()
                .provider(&options.config, options.provider.node)
        });
        Self::new(BackendState::Paid(Box::new(PaidBackend {
            channels,
            policy,
            dialer: options.dialer(endpoint),
            options,
            settlement_key,
            owner,
            session: Default::default(),
        })))
    }
    pub fn grant(
        policy: GrantPolicy,
        options: crate::grant_client::GrantSessionOptions,
        transport: crate::grant_client::GrantTransport,
    ) -> Self {
        Self::new(BackendState::Grant(Box::new(GrantBackend {
            options,
            transport,
            policy,
            channel: Default::default(),
        })))
    }
    pub fn local(
        execution: crate::execution::local::LocalExecution,
        timeout: std::time::Duration,
    ) -> Self {
        Self::new(BackendState::Local { execution, timeout })
    }
    pub fn fetch(execution: hellas_executor::ExecutorHandle, policy: InvocationPolicy) -> Self {
        Self::new(BackendState::Fetch { execution, policy })
    }
    pub fn policy(&self) -> Option<&InvocationPolicy> {
        match &self.state {
            BackendState::Unavailable(_) | BackendState::Local { .. } => None,
            BackendState::Fetch { policy, .. } => Some(policy),
            BackendState::Grant(grant) => Some(&grant.policy.invocation_policy),
            BackendState::Paid(paid) => paid.policy.as_ref(),
        }
    }
    /// The invocation policy for rendering a new job. A grant's provider can revise its resource.
    pub async fn render_policy(&self) -> Result<Option<InvocationPolicy>, GrantClientError> {
        match &self.state {
            BackendState::Grant(grant) => grant
                .options
                .current_invocation_policy(grant.policy.resource, &grant.transport)
                .await
                .map(Some),
            _ => Ok(self.policy().cloned()),
        }
    }
    /// The endpoint requests reach their provider through, if remote.
    pub fn endpoint(&self) -> Option<&iroh::Endpoint> {
        match &self.state {
            BackendState::Paid(paid) => Some(&paid.dialer.endpoint),
            BackendState::Grant(grant) => match &grant.transport {
                crate::grant_client::GrantTransport::Remote(endpoint) => Some(endpoint),
                crate::grant_client::GrantTransport::Local(_) => None,
            },
            BackendState::Unavailable(_)
            | BackendState::Local { .. }
            | BackendState::Fetch { .. } => None,
        }
    }

    /// Quote paid work before rendering a job. Saved jobs already carry their
    /// price and can execute without requesting another quote.
    pub async fn quote(
        &mut self,
        deadline: Option<std::time::SystemTime>,
    ) -> Result<Option<crate::paid_client::PaidQuote>, crate::paid_client::PaidClientError> {
        let BackendState::Paid(paid) = &mut self.state else {
            return Ok(None);
        };
        let quote = paid.quote(deadline).await?;
        paid.options.expected_price = quote.policy.fixed_price;
        paid.policy = Some(quote.policy.invocation_policy.clone());
        Ok(Some(quote))
    }

    /// The one job `request` becomes under this target's terms.
    fn job(&self, request: &WorkRequest) -> Result<Job, ExecutionError> {
        use hellas_rpc::Assurance::ProducerSigned;
        let local_policy;
        let (policy, assurance) = match &self.state {
            BackendState::Unavailable(error) => {
                return Err(std::io::Error::other(error.clone()).into());
            }
            BackendState::Local { timeout, .. } => {
                let WorkRequest::Job(input, _) = request else {
                    return Err(
                        JobError::Invalid("local backend needs a Compute job".into()).into(),
                    );
                };
                local_policy = crate::execution::local::policy(input, *timeout)?;
                (&local_policy, ProducerSigned)
            }
            BackendState::Fetch { policy, .. } => (policy, ProducerSigned),
            BackendState::Grant(grant) => (
                &grant.policy.invocation_policy,
                grant.options.target.trust().required_assurance,
            ),
            BackendState::Paid(_) => return Err(ExecutionError::Identity),
        };
        let input = request.admitted(policy, assurance, false)?;
        Ok(Job::from_input(0, input)?)
    }

    /// The Fetch routes admitted by this backend, each once.
    pub fn fetch_routes(&self) -> Vec<FetchRoutePolicy> {
        let policy = self.policy();
        let mut routes = Vec::new();
        if let Some(policy) = policy {
            for admission in &policy.admissions {
                if let Admission::Fetch { admission } = admission {
                    let route = admission.route.clone();
                    if !routes.contains(&route) {
                        routes.push(route);
                    }
                }
            }
        }
        routes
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
    pub backend: Backend,
    pub evaluator: Option<String>,
    pub max_in_flight: std::num::NonZeroUsize,
}

pub struct ExecutorGateway {
    backends: std::collections::BTreeMap<String, Arc<Backend>>,
    signer: Arc<hellas_auth::ProducerSigningKey>,
    pub jobs: Arc<hellas_gateway::jobs::Jobs>,
    grants: Arc<std::sync::Mutex<GrantChannels>>,
}
impl ExecutorGateway {
    pub fn backend(&self, id: &str) -> Option<&Backend> {
        self.backends.get(id).map(AsRef::as_ref)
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
        )
    }

    pub(crate) fn prepare(
        backends: std::collections::BTreeMap<String, BackendEntry>,
        signer: Arc<hellas_auth::ProducerSigningKey>,
        jobs: Arc<hellas_gateway::jobs::Jobs>,
        previous: Option<&Self>,
        reuse: &std::collections::BTreeSet<String>,
    ) -> Arc<Self> {
        Self::prepare_identified(backends, signer, jobs, previous, reuse, &[])
    }

    pub(crate) fn prepare_identified(
        backends: std::collections::BTreeMap<String, BackendEntry>,
        signer: Arc<hellas_auth::ProducerSigningKey>,
        jobs: Arc<hellas_gateway::jobs::Jobs>,
        previous: Option<&Self>,
        reuse: &std::collections::BTreeSet<String>,
        identities: &[hellas_gateway::BackendInfo],
    ) -> Arc<Self> {
        let grants: Arc<std::sync::Mutex<GrantChannels>> =
            previous.map_or_else(Default::default, |old| old.grants.clone());
        let mut channels = grants.lock().unwrap();
        channels.retain(|_, channel| channel.strong_count() > 0);
        let mut resolved: std::collections::BTreeMap<_, _> = previous
            .into_iter()
            .flat_map(|previous| previous.backends.iter())
            .filter(|(id, _)| reuse.contains(*id))
            .map(|(id, inner)| (id.clone(), inner.clone()))
            .collect();
        resolved.extend(backends.into_iter().map(|(id, entry)| {
            let mut backend = entry.backend;
            backend.id = id.clone();
            backend.instance = identities
                .iter()
                .find(|info| info.id == id)
                .map_or_else(rand::random, |info| info.instance);
            backend.jobs = Some(jobs.clone());
            backend.evaluator = entry.evaluator;
            backend.capacity = entry.max_in_flight.get();
            backend.slots = match previous
                .and_then(|previous| previous.backends.get(&id))
                .filter(|old| old.instance == backend.instance)
            {
                Some(old) => {
                    assert_eq!(
                        old.capacity, backend.capacity,
                        "an instance keeps its capacity"
                    );
                    old.slots.clone()
                }
                None => Arc::new(Semaphore::new(backend.capacity)),
            };
            if let BackendState::Grant(grant) = &mut backend.state {
                if let Some(key) = grant.channel_key() {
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
                backend.down = grant.channel.down.clone();
                backend.error = grant.channel.error.clone();
            }
            let backend = Arc::new(backend);
            if let BackendState::Paid(paid) = &backend.state {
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
            if let BackendState::Grant(grant) = &backend.state {
                grant.channel.members.lock().unwrap().insert(id.clone());
            }
        }
        drop(channels);
        Arc::new(Self {
            backends: resolved,
            signer,
            jobs,
            grants,
        })
    }

    pub(crate) async fn retire(&self, next: &Self) -> Result<(), WorkShutdownError> {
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
            if let BackendState::Grant(grant) = &backend.state {
                let retained = next.backends.values().any(|next| {
                    matches!(&next.state,
                    BackendState::Grant(other) if Arc::ptr_eq(&grant.channel, &other.channel))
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
        // Routing waits for the slot. A caller that chose the backend itself
        // gets a free one or is refused.
        let permit = request_job
            .take_slot()
            .or_else(|| inner.slots.clone().try_acquire_owned().ok())
            .ok_or_else(|| WorkGatewayError::PreProposal(Box::new(WorkGatewayBusy.into())))?;
        let session_use = inner.use_session();
        let (requester, stream) = Requester::<E, WorkGatewayError>::new(request_job.clone());
        let signer = self.signer.clone();
        let jobs = self.jobs.clone();
        request_job
            .spawn(id, async move {
                let _permit = permit;
                if let Err(error) = inner
                    .run(
                        request,
                        requester.clone(),
                        &signer,
                        session_use,
                        jobs.context(),
                    )
                    .await
                {
                    requester.emit(Err(error));
                }
            })
            .map_err(|error| WorkGatewayError::PreProposal(Box::new(error.into())))?;
        Ok(stream)
    }
}
impl Backend {
    async fn close_sessions(&self) -> Result<(), WorkShutdownError> {
        use std::sync::atomic::Ordering;
        let BackendState::Grant(target) = &self.state else {
            return Ok(());
        };
        let channel = &target.channel;
        let idle = || {
            (channel.retired.load(Ordering::Acquire) || channel.down.load(Ordering::Acquire))
                && channel.active.load(Ordering::Acquire) == 0
        };
        if idle() {
            let mut session = channel.session.lock().await;
            if idle()
                && let Some(session) = session.take()
            {
                session
                    .shutdown()
                    .await
                    .map_err(|error| WorkShutdownError::Recovery(Arc::new(error)))?;
            }
        }
        Ok(())
    }
    fn use_session(&self) -> Option<SessionUse> {
        let active = match &self.state {
            BackendState::Grant(grant) => &grant.channel.active,
            _ => return None,
        };
        active.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Some(SessionUse(active.clone()))
    }

    fn note_failure(&self, error: &ExecutionError, pre_proposal: bool) {
        if backend_failed(error, pre_proposal) {
            self.health(Some(error.to_string()));
        }
    }

    fn prepared_jobs(&self) -> &hellas_gateway::jobs::Jobs {
        self.jobs
            .as_ref()
            .expect("a backend reports health only after its gateway prepared it")
    }

    pub(crate) fn observer_failed(&self) {
        if !self.slots.is_closed() {
            self.health(self.error());
        }
    }

    fn health(&self, error: Option<String>) {
        self.prepared_jobs().change(|| {
            let mut stored = self.error.lock().unwrap();
            if *stored == error {
                return Vec::new();
            }
            *stored = error;
            drop(stored);
            let error = self.error();
            let down = error.is_some();
            self.down.store(down, std::sync::atomic::Ordering::Release);
            let ids = match &self.state {
                BackendState::Grant(grant) => grant
                    .channel
                    .members
                    .lock()
                    .unwrap()
                    .iter()
                    .cloned()
                    .collect(),
                _ => vec![self.id.clone()],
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

    /// Runs one request on the gateway's `context`.
    async fn run<E: GatewayEvent>(
        &self,
        request: WorkRequest,
        requester: Requester<E, WorkGatewayError>,
        signer: &hellas_auth::ProducerSigningKey,
        session_use: Option<SessionUse>,
        context: &commonware_runtime::tokio::Context,
    ) -> Result<(), WorkGatewayError> {
        use crate::execution::AttemptError;
        let stop = requester.stop();
        let run = match &self.state {
            BackendState::Unavailable(error) => Err(AttemptError::PreProposal(Box::new(
                ExecutionError::Local(error.clone()),
            ))),
            BackendState::Paid(target) => {
                self.run_paid(target, &request, &stop, &requester, signer, context)
                    .await
            }
            BackendState::Grant(target) => {
                self.run_grant(target, &request, &stop, &requester, context)
                    .await
            }
            BackendState::Fetch { .. } | BackendState::Local { .. } => match self.job(&request) {
                Ok(job) => self.run_here(&job, stop, &requester, signer, context).await,
                Err(error) => Err(AttemptError::PreProposal(Box::new(error))),
            },
        };
        if !matches!(self.state, BackendState::Paid(_))
            && let Err(AttemptError::PreProposal(error) | AttemptError::Committed(error)) = &run
        {
            self.note_failure(error, matches!(run, Err(AttemptError::PreProposal(_))));
        }
        let result = match run {
            Ok(_) => Ok(()),
            Err(AttemptError::PreProposal(error)) => {
                requester.job.pre_proposal_failure();
                Err(WorkGatewayError::PreProposal(Box::new(gateway_error(
                    *error,
                ))))
            }
            Err(AttemptError::Committed(error)) => Err(gateway_error(*error)),
            Err(AttemptError::Stopped(crate::execution::RequestStopped::Disconnected)) => {
                requester.job.stopped();
                Ok(())
            }
            Err(AttemptError::Stopped(error)) => Err(gateway_error(error.into())),
        };
        drop(session_use);
        // Session ownership ends before the task releases its scheduling permit.
        finish_job(&requester.job, result, self.close_sessions().await)
    }

    async fn run_here<E: GatewayEvent>(
        &self,
        job: &Job,
        stop: crate::execution::Stop,
        requester: &Requester<E, WorkGatewayError>,
        signer: &hellas_auth::ProducerSigningKey,
        context: &commonware_runtime::tokio::Context,
    ) -> Result<crate::execution::Completed, crate::execution::AttemptError> {
        use crate::execution::AttemptError;
        let result = Executor::new(self.clone())
            .run(
                context,
                job,
                signer,
                None,
                stop,
                requester.observers(),
                requester.delivery(),
            )
            .await;
        result.map_err(|error| match error {
            ExecutionError::LocalAdmission(_) => AttemptError::PreProposal(Box::new(error)),
            ExecutionError::Stopped(stopped) => AttemptError::Stopped(stopped),
            _ => AttemptError::Committed(Box::new(error)),
        })
    }
    async fn paid_session(
        &self,
        target: &PaidBackend,
        request: &WorkRequest,
        rendered_price: Option<u64>,
        rendered_quote: &mut Option<crate::paid_client::PaidQuote>,
    ) -> Result<Arc<PaidWorkSession>, ExecutionError> {
        // A funded channel can regain room while another opening waits for finality.
        let mut opening = None;
        let mut observed = target.channels.admitting().await?;
        if observed.as_ref().is_none_or(|channel| !channel.ready()) {
            opening = Some(target.channels.opening.lock().await);
            observed = target.channels.admitting().await?;
        }
        {
            let mut cached = target.session.lock().unwrap();
            if let (Some(session), Some(channel)) = (&*cached, &observed)
                && session.setup_id() == channel.descriptor.channel().edge().into()
            {
                return Ok(session.clone());
            }
            cached.take();
        }
        let options = &target.options;
        let (policy, price) = target
            .terms(observed.as_ref().map(|c| &c.descriptor), rendered_quote)
            .await?;
        let input = request.admitted(policy, options.assurance, true)?;
        let job = Job::from_input(rendered_price.unwrap_or(price), input)?;
        let session = PaidWorkSession::open_inner(
            options.clone(),
            target.dialer.clone(),
            target.settlement_key.clone(),
            target.owner.clone(),
            crate::paid_client::OpenIntent {
                job: Some(Box::new(job)),
                allow_funding: true,
                quote: rendered_quote.take(),
                channels: Some(&target.channels),
                bound: observed.map(|c| c.descriptor.channel().edge().into()),
                ..Default::default()
            },
            crate::paid_client::SessionFundingOptions::default(),
            None,
        )
        .await?;
        let session = Arc::new(session);
        *target.session.lock().unwrap() = Some(session.clone());
        drop(opening);
        Ok(session)
    }

    // Only the current route session can change its health.
    fn paid_failure(
        &self,
        target: &PaidBackend,
        session: &Arc<PaidWorkSession>,
        error: &ExecutionError,
        pre: bool,
    ) {
        use crate::paid_client::PaidClientError;
        use crate::transact::TransactError;
        use hellas_channel::work::{ProposeError, WorkRefusal};

        let cached = target.session.lock().unwrap();
        if cached.as_ref().is_some_and(|s| Arc::ptr_eq(s, session))
            && (backend_failed(error, pre)
                || matches!(
                    error,
                    ExecutionError::Transaction(TransactError::Client(PaidClientError::Propose(
                        ProposeError::Refused {
                            refusal: WorkRefusal::NotReady,
                            ..
                        }
                    )))
                ))
        {
            self.health(Some(error.to_string()));
        }
    }

    async fn run_paid<E: GatewayEvent>(
        &self,
        target: &PaidBackend,
        request: &WorkRequest,
        stop: &crate::execution::Stop,
        requester: &Requester<E, WorkGatewayError>,
        signer: &hellas_auth::ProducerSigningKey,
        context: &commonware_runtime::tokio::Context,
    ) -> Result<crate::execution::Completed, crate::execution::AttemptError> {
        use crate::execution::{AttemptError, collect_paid, propose_paid, unless_stopped};
        let pre = |error: ExecutionError| AttemptError::PreProposal(Box::new(error));
        let rendered = requester
            .job
            .backend_data
            .lock()
            .unwrap()
            .remove::<RenderedQuote>()
            .filter(|terms| terms.backend == self.id && terms.instance == self.instance);
        let rendered_price = rendered.as_ref().map(|terms| terms.price);
        let mut quote = rendered.and_then(|terms| terms.quote);
        let proposed = requester.job.proposal();
        loop {
            let session = unless_stopped(
                stop,
                None,
                Box::pin(self.paid_session(target, request, rendered_price, &mut quote)),
            )
            .await?
            .map_err(|error| {
                self.note_failure(&error, true);
                pre(error)
            })?;
            let channel = session
                .managed_channel()
                .expect("gateway observes its channel");
            let turn = unless_stopped(stop, None, channel.proposals.lock()).await?;
            // Other requests can take the room while this one waits its turn. A
            // new channel has room, so only jobs can send a request back here.
            let price = session.descriptor().fixed_price();
            let full = session
                .with_state(|state| state.check_capacity(state.side(), price).is_err())
                .await
                .map_err(|e| pre(e.into()))?;
            if full || channel.unpayable.load(std::sync::atomic::Ordering::Relaxed) {
                continue;
            }
            let price = rendered_price.unwrap_or(price);
            let job = request
                .paid_job(&session, price)
                .map_err(|e| pre(e.into()))?;
            let result = async {
                let recovery = target.channels.take_up(&channel, &session);
                unless_stopped(stop, None, recovery)
                    .await?
                    .map_err(|e| pre(e.into()))?;
                let delivery = propose_paid(
                    &session,
                    &job,
                    signer,
                    (context, None, stop, &proposed),
                    None,
                )
                .await?;
                let carried = channel
                    .carry(delivery.work_id)
                    .expect("newly accepted job has one carrier");
                drop(turn);
                match collect_paid(delivery, context, None, &requester.observers()).await {
                    Ok(result) => Ok((result, carried)),
                    Err(error) => {
                        target.channels.finish(session.clone(), carried);
                        Err(error)
                    }
                }
            }
            .await;
            let (result, carried) = match result {
                Ok(answered) => answered,
                Err(error) => {
                    if let AttemptError::PreProposal(cause) | AttemptError::Committed(cause) =
                        &error
                    {
                        let pre = matches!(error, AttemptError::PreProposal(_));
                        self.paid_failure(target, &session, cause, pre);
                    }
                    target.channels.recover(target, channel);
                    return Err(error);
                }
            };
            let owed = result.payable.then_some(result.work_id);
            let completed = crate::execution::paid_completed(result);
            requester.delivery()(&completed).await.map_err(|error| {
                AttemptError::Committed(Box::new(ExecutionError::Delivery(error)))
            })?;
            // The client has its whole answer and waits for nothing more.
            if let Some(work) = owed
                && let Err(error) = session.pay_work(work).await
            {
                tracing::warn!(%work, %error, "paying for a delivered answer");
                self.paid_failure(target, &session, &error.into(), false);
                target.channels.finish(session.clone(), carried);
            } else {
                let cached = target.session.lock().unwrap();
                if cached.as_ref().is_some_and(|s| Arc::ptr_eq(s, &session)) {
                    self.health(None);
                }
            }
            return Ok(completed);
        }
    }

    async fn run_grant<E: GatewayEvent>(
        &self,
        target: &GrantBackend,
        request: &WorkRequest,
        stop: &crate::execution::Stop,
        requester: &Requester<E, WorkGatewayError>,
        context: &commonware_runtime::tokio::Context,
    ) -> Result<crate::execution::Completed, crate::execution::AttemptError> {
        use crate::execution::{AttemptError, unless_stopped};
        let pre = |error: ExecutionError| AttemptError::PreProposal(Box::new(error));
        let committed = |error: ExecutionError| AttemptError::Committed(Box::new(error));
        let GrantBackend {
            options,
            transport,
            policy,
            ..
        } = target;
        let mut guard = unless_stopped(stop, None, target.channel.session.lock()).await?;
        if guard
            .as_ref()
            .is_some_and(|session| !session.reusable_with(options))
        {
            if target
                .channel
                .active
                .load(std::sync::atomic::Ordering::Acquire)
                > 1
            {
                return Err(pre(ExecutionError::RecoveryRequired));
            }
            if let Some(session) = guard.take() {
                session
                    .shutdown()
                    .await
                    .map_err(|error| pre(error.into()))?;
            }
        }
        if guard.is_none() {
            let open = crate::grant_client::GrantSession::open(options.clone(), transport.clone());
            *guard = Some(
                unless_stopped(stop, None, open)
                    .await?
                    .map_err(|error| pre(error.into()))?,
            );
            self.health(None);
        }
        drop(guard);
        let proposed = requester.job.proposal();
        // A client that goes before the terminal no longer wants the result:
        // the provider cancels the job, and this request's slot is released
        // only once it has confirmed.
        let completed = crate::execution::run_grant(
            crate::execution::SessionSource::Shared(&target.channel.session),
            request,
            policy.resource,
            (context, None, stop, requester.observers(), &proposed),
            None,
        )
        .await?;
        // A failed request affects routing preference. Only the channel can
        // tell us that a proposal needs recovery before the next admission.
        if self.down.load(std::sync::atomic::Ordering::Acquire) {
            self.health(None);
        }
        requester.delivery()(&completed)
            .await
            .map_err(|error| committed(ExecutionError::Delivery(error)))?;
        Ok(completed)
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
    use crate::grant_client::GrantClientError as G;
    use crate::paid_client::PaidClientError as P;
    use hellas_authority::model::grant::records::GrantError;
    use hellas_channel::work::{DeliverError, ProposeError};
    use hellas_channel::work_store::WorkStoreError;
    use hellas_rpc::pb::work::GrantRefusalCode;
    match error {
        ExecutionError::Paid(error)
        | ExecutionError::Transaction(crate::transact::TransactError::Client(error)) => matches!(
            error,
            P::OfferUnavailable { .. }
                | P::Query(hellas_chain::QueryError::ReadUnavailableTimeout { .. })
                | P::OfferRefused(_)
                | P::FundingTimeout { .. }
                | P::SetupExpired
                | P::Endpoint(_)
                | P::Store(_)
                | P::Client(_)
                | P::Payment(_)
                | P::Timeout { .. }
                | P::Propose(
                    ProposeError::Transport(_)
                        | ProposeError::Endpoint(_)
                        | ProposeError::Conflict
                        | ProposeError::Store(WorkStoreError::Database(_) | WorkStoreError::Stale)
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
    fn slots(&self, backend: &str) -> Arc<Semaphore> {
        self.backends[backend].slots.clone()
    }
    fn max_steps<'a>(
        &'a self,
        id: &'a str,
        request_job: &'a hellas_gateway::jobs::Job,
    ) -> futures::future::BoxFuture<'a, Result<Option<u64>, WorkGatewayError>> {
        Box::pin(async move {
            let backend = self.backends.get(id).ok_or(WorkGatewayError::Unsupported)?;
            if let BackendState::Paid(paid) = &backend.state {
                let refused = |error: ExecutionError| {
                    backend.note_failure(&error, true);
                    WorkGatewayError::PreProposal(Box::new(gateway_error(error)))
                };
                let channel = paid
                    .channels
                    .admitting()
                    .await
                    .map_err(|e| refused(e.into()))?;
                let mut quote = None;
                let (policy, price) = paid
                    .terms(channel.as_ref().map(|c| &c.descriptor), &mut quote)
                    .await
                    .map_err(|e| refused(e.into()))?;
                let steps = policy.limits.step_bound();
                request_job
                    .backend_data
                    .lock()
                    .unwrap()
                    .insert(RenderedQuote {
                        backend: id.into(),
                        instance: backend.instance,
                        price,
                        quote,
                    });
                return Ok(Some(steps));
            }
            backend
                .render_policy()
                .await
                .map(|policy| policy.map(|policy| policy.limits.step_bound()))
                .map_err(|error| {
                    WorkGatewayError::PreProposal(Box::new(gateway_error(error.into())))
                })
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
    fn drain(&self) -> BoxFuture<'_, Result<(), WorkShutdownError>> {
        for backend in self.backends.values() {
            backend.slots.close();
            if let BackendState::Grant(grant) = &backend.state {
                grant
                    .channel
                    .retired
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }
        self.jobs.close();
        Box::pin(async move {
            let mut drained = self.jobs.drain().await;
            for backend in self.backends.values() {
                if let Err(error) = backend.close_sessions().await {
                    drained = drained.and(Err(error));
                }
                if let BackendState::Paid(paid) = &backend.state {
                    paid.channels.shutdown().await;
                }
            }
            drained
        })
    }
}

fn execution(e: impl std::error::Error + Send + Sync + 'static) -> WorkGatewayError {
    WorkGatewayError::Execution(Box::new(e))
}
fn rejected(e: impl std::error::Error + Send + Sync + 'static) -> WorkGatewayError {
    WorkGatewayError::Rejected(Box::new(e))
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
        ExecutionError::Grant(crate::grant_client::GrantClientError::Refused {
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
    use crate::client_owner::ClientOwnerError;
    use crate::coin_owner::CoinOwnerError;
    use crate::paid_client::PaidClientError;

    if error.unsupported_method() {
        return WorkGatewayError::IncompatiblePeer;
    }
    match error {
        ExecutionError::Paid(PaidClientError::Owner(ClientOwnerError::Plan(
            CoinOwnerError::Insufficient { .. },
        ))) => PaymentRequired.into(),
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
    matches!(
        error,
        GrantClientError::Client(hellas_client::ClientError::Connect { .. })
    )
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
            backend: Backend::unavailable("model unavailable".into()),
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
        let next = ExecutorGateway::prepare_identified(
            [("local".into(), entry())].into(),
            gateway.signer.clone(),
            gateway.jobs.clone(),
            Some(&gateway),
            &Default::default(),
            &gateway.backends(),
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
}

#[cfg(test)]
mod http_tests;
