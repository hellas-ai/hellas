//! Grant funding on Work. One provider writer owns authority and accounting;
//! bounded RAM owns bodies. Executor admission is reserved before co-signing.
#[cfg(test)]
use crate::model::grant::grant_work_id;
use crate::model::grant::records::grant_producer;
use crate::model::grant::{
    ChannelClient, ChannelId, GrantJobAuthorizationV1,
    records::{GrantError, GrantPolicy},
    standing::StandingLocator,
};
use commonware_runtime::Clock as _;
use futures::{FutureExt, future::BoxFuture};
use hellas_auth::authority::UnixMillis;
use hellas_auth::{Digest, ProducerSigningKey, PublicKey, Signature};
use hellas_channel::job::WorkContext;

use hellas_channel::model::work::{PrivateRecord, encode_transcript};
use hellas_channel::work::admission::{WorkAdmission, WorkPermit};
use hellas_channel::work::{BackendFault, PaidProgress, PaidResultStream, WorkBackend};
use hellas_rpc::OutputEventEnvelope;
use hellas_rpc::pb::work::Refusable;
use hellas_rpc::pb::work::{
    AcceptWorkRequest, AcceptWorkResponse, AdmitCertificateRequest, AdmitCertificateResponse,
    GetStandingRequest, GetStandingResponse, GrantRefusal, GrantRefusalCode, GrantTerminalMetadata,
    GrantTerminalState, StreamResultRequest, WorkAccepted, WorkRefusalCode, WorkRefused, WorkRoute,
    WorkStreamEvent, WorkStreamTerminal, accept_work_response, get_standing_response,
    work_stream_event,
};
use hellas_rpc::protocol::invocation::{CapacityDomain, PreparedInvocation};
use hellas_wire::{TransportContext, WireStatus};
use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::Poll,
    time::{Duration, SystemTime},
};
use tokio::sync::Notify;
use {
    crate::work_store::grant::GrantOutcome, crate::work_store::grant::GrantTerminal,
    crate::work_store::grant::NodeStore, crate::work_store::grant::NodeStoreError,
    crate::work_store::grant::SignedResult, crate::work_store::grant::refusal::refused,
    hellas_channel::work_store::JobPhase,
};
mod access;
mod cache;
mod cancel;
pub(crate) mod delivery;
pub(crate) use access::Access;
pub use access::{GrantWork, WORK_EXECUTE, allowance_resource};
pub(crate) use cache::ResultCache;
pub(crate) use delivery::Delivery;
mod content;

/// RAM one live compute job may reserve.
const MAX_COMPUTE_JOB_RAM: usize = 64 << 20;
/// The most RAM a Fetch job reserves: its prepared input at the request
/// ceiling twice (staged and decoded), the largest spool an admission can
/// sign, and its transient RAM (see [`fetch_transient_ram`]).
const FETCH_JOB_RAM: usize = 2 * hellas_rpc::fetch::prepared_input_bytes(
    hellas_fetch::http::MAX_FETCH_REQUEST_BODY_BYTES as u32,
) as usize
    + hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES
    + fetch_transient_ram(hellas_fetch::http::MAX_FETCH_REQUEST_BODY_BYTES);
/// Fetch admission verifies one inline request artifact. Its JSON cannot
/// exceed either the signed input containing it or the HTTP request limit.
const fn fetch_transient_ram(bytes: usize) -> usize {
    hellas_fetch::json::parsed_json_bytes(bytes) + hellas_rpc::fetch::MAX_FETCH_STREAM_BYTES
}
/// RAM live grant jobs and their retained results may reserve together:
/// sixteen maximum-size Fetch jobs or more smaller ones.
const MAX_RAM: usize = 16 * FETCH_JOB_RAM;
fn event_ram(event: &OutputEventEnvelope) -> usize {
    event.payload().len().saturating_mul(2).saturating_add(1024)
}
fn transcript_ram(events: &[OutputEventEnvelope]) -> usize {
    events.iter().fold(0usize, |bytes, event| {
        bytes.saturating_add(event_ram(event))
    })
}
type Admit = dyn Fn(&hellas_channel::work::admission::BackendKey, PublicKey) -> Result<WorkPermit, BackendFault>
    + Send
    + Sync;
type Run = dyn Fn(
        PreparedInvocation,
        GrantPolicy,
        hellas_rpc::protocol::invocation::AdmissionFacts,
        (
            hellas_store::content::LocalStore,
            hellas_store::content::Scope,
        ),
        WorkAdmission,
        PaidProgress,
    ) -> BoxFuture<'static, Result<Vec<OutputEventEnvelope>, BackendFault>>
    + Send
    + Sync;

#[derive(Clone)]
pub struct GrantService {
    owns_node: bool,
    node: crate::node::NodeCoordinator,
    inner: Arc<Mutex<Runtime>>,
    signer: Arc<ProducerSigningKey>,
    admit: Arc<Admit>,
    run: Arc<Run>,
    draining: Arc<tokio::sync::Mutex<()>>,
    addresses: Arc<Vec<String>>,
    pub(crate) content: hellas_store::content::DiskStore,
}
struct Runtime {
    contents: BTreeMap<Digest, (hellas_store::content::JobContent, [u8; 32], bool)>,
    live: BTreeMap<Digest, Live>,
    status: ServiceStatus,
    administration_failure: Arc<std::sync::OnceLock<Arc<NodeStoreError>>>,
    tasks: BTreeMap<Digest, tokio::task::JoinHandle<()>>,
}
struct Live {
    authorization: GrantJobAuthorizationV1,
    policy: GrantPolicy,
    facts: hellas_rpc::protocol::invocation::AdmissionFacts,
    cache: Arc<ResultCache>,
    prefix: cache::Prefix,
    reserved_ram: usize,
    terminal_read: bool,
    phase: LivePhase,
}
impl Live {
    fn ram(&self) -> usize {
        if self.phase.active() {
            self.reserved_ram
        } else {
            self.cache.bytes()
        }
    }
}
enum ServiceStatus {
    Serving,
    Draining,
    Stopped,
    Failed(Arc<NodeStoreError>),
}
impl ServiceStatus {
    fn check(&self) -> Result<(), NodeStoreError> {
        match self {
            Self::Failed(source) => Err(NodeStoreError::Completion(source.clone())),
            _ => Ok(()),
        }
    }
}
impl Runtime {
    fn fail(&mut self, error: NodeStoreError) -> NodeStoreError {
        if let ServiceStatus::Failed(source) = &self.status {
            return NodeStoreError::Completion(source.clone());
        }
        // A failed commit can leave acceptance unknown. Keep its staged
        // content until drain, but stop live output immediately.
        for live in self.live.values() {
            live.cache.cancel();
        }
        let source = self
            .administration_failure
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::new(error));
        self.status = ServiceStatus::Failed(source.clone());
        NodeStoreError::Completion(source)
    }
    fn reap(&mut self) {
        let mut failure = None;
        self.tasks.retain(|_, task| {
            if !task.is_finished() {
                return true;
            }
            match task.now_or_never() {
                Some(Ok(())) => false,
                Some(Err(error)) => {
                    failure = Some(error);
                    false
                }
                None => true,
            }
        });
        if let Some(error) = failure {
            self.fail(error.into());
        }
    }
}
enum LivePhase {
    Queued,
    Running,
    Completing,
    Finished(Box<SignedResult>),
    Refused(GrantRefusalCode),
}
impl LivePhase {
    fn active(&self) -> bool {
        matches!(self, Self::Queued | Self::Running | Self::Completing)
    }
    fn result(&self) -> Option<&SignedResult> {
        match self {
            Self::Finished(result) => Some(result),
            _ => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum ExecutionError {
    #[error("grant is no longer dispatchable")]
    NotDispatchable,
    #[error("grant input is missing")]
    MissingInput,
    #[error("backend ran without dispatch admission")]
    NotDispatched,
    #[error("grant output exceeds its resource bound")]
    OutputBound,
    #[error("grant execution deadline passed")]
    Deadline,
    #[error("grant backend panicked; sensitive details suppressed")]
    Panicked,
}

#[derive(Debug, thiserror::Error)]
enum CompletionError {
    #[error("provider is not configured")]
    ProviderUnavailable,
    #[error(transparent)]
    Backend(#[from] BackendFault),
    #[error("backend transcript differs from the streamed prefix")]
    Prefix,
    #[error("backend transcript exceeds the signed spool bound")]
    Spool,
    #[error(transparent)]
    Grant(#[from] GrantError),
    #[error(transparent)]
    Transcript(#[from] hellas_channel::model::work::PaidWorkError),
    #[error(transparent)]
    Signature(#[from] hellas_auth::signature::SignatureError),
}

impl GrantService {
    pub(crate) fn content_serving(&self, accepted: bool) -> Result<(), NodeStoreError> {
        let held = self
            .inner
            .lock()
            .map_err(|_| NodeStoreError::WriterPoisoned)?;
        held.status.check()?;
        if matches!(held.status, ServiceStatus::Serving)
            || accepted && matches!(held.status, ServiceStatus::Draining)
        {
            Ok(())
        } else {
            Err(hellas_auth::authority::AuthorityError::Denied.into())
        }
    }
    /// Shares this exact writer; the returned interface still requires an
    /// authenticated application caller for every authority mutation.
    pub fn node(&self) -> crate::node::NodeCoordinator {
        self.node.clone()
    }
    pub fn new<B: WorkBackend + Send + Sync + 'static>(
        store: NodeStore,
        signer: Arc<ProducerSigningKey>,
        backend: B,
        addresses: Vec<String>,
        context: commonware_runtime::tokio::Context,
        content: hellas_store::content::DiskStore,
    ) -> Result<Self, NodeStoreError> {
        if signer.public_key()
            != PublicKey::Secp256k1(grant_producer(store.state().provider()?)?.to_bytes())
        {
            return Err(GrantError::Signature.into());
        }
        let mut service = Self::build(
            crate::node::NodeCoordinator::new(store, context),
            signer,
            backend,
            addresses,
            content,
        );
        service.owns_node = true;
        Ok(service)
    }

    /// Attach execution to the host's existing writer. Restarting a provider
    /// never reopens or reinitializes that authority.
    pub async fn from_node<B: WorkBackend + Send + Sync + 'static>(
        node: crate::node::NodeCoordinator,
        enrollment: &hellas_rpc::ProviderEnrollmentBundle,
        signer: Arc<ProducerSigningKey>,
        backend: B,
        addresses: Vec<String>,
        content: hellas_store::content::DiskStore,
    ) -> Result<Self, NodeStoreError> {
        node.check_provider(enrollment).await?;
        if signer.public_key() != PublicKey::Secp256k1(grant_producer(enrollment)?.to_bytes()) {
            return Err(GrantError::Signature.into());
        }
        Ok(Self::build(node, signer, backend, addresses, content))
    }

    fn build<B: WorkBackend + Send + Sync + 'static>(
        node: crate::node::NodeCoordinator,
        signer: Arc<ProducerSigningKey>,
        backend: B,
        addresses: Vec<String>,
        content: hellas_store::content::DiskStore,
    ) -> Self {
        // NodeStore already requires initialized authority. Losing an administrator
        // does not cancel the node's persistent assignments or settlement duties.
        let backend = Arc::new(backend);
        let capacity = backend.clone();
        let run = Arc::new(
            move |input: PreparedInvocation,
                  policy: GrantPolicy,
                  facts,
                  content,
                  admission,
                  progress| {
                let backend = backend.clone();
                Box::pin(async move {
                    hellas_channel::work::run_admitted(
                        &*backend,
                        input,
                        &policy.invocation_policy,
                        facts,
                        content,
                        admission,
                        progress,
                    )
                    .await
                }) as BoxFuture<'static, _>
            },
        );
        Self {
            owns_node: false,
            inner: Arc::new(Mutex::new(Runtime {
                administration_failure: node.administration_failure.clone(),
                contents: BTreeMap::new(),
                live: BTreeMap::new(),
                status: ServiceStatus::Serving,
                tasks: BTreeMap::new(),
            })),
            node,
            signer,
            admit: Arc::new(move |backend, caller| capacity.try_admit(backend, caller)),
            run,
            draining: Arc::new(tokio::sync::Mutex::new(())),
            addresses: Arc::new(addresses),
            content,
        }
    }
    /// Internal serialized driver access. Public administration verifies its caller.
    /// The callback holds the writer; await only local store operations here.
    pub(crate) async fn administer<T>(
        &self,
        op: impl AsyncFnOnce(&mut NodeStore, UnixMillis) -> Result<T, NodeStoreError>,
    ) -> Result<T, NodeStoreError> {
        let _changed = self.node.store.announce();
        let (mut store, now) = self.node.lock().await.map_err(|error| match error {
            NodeStoreError::Storage(_) => self.write_error(error),
            _ => error,
        })?;
        self.inner
            .lock()
            .map_err(|_| NodeStoreError::WriterPoisoned)?
            .status
            .check()?;
        op(&mut store, now)
            .await
            .map_err(|error| self.write_error(error))
    }

    fn write_error(&self, error: NodeStoreError) -> NodeStoreError {
        // A lost commit must stop every admission until the writer is reopened.
        if error.storage_outcome() == Some(hellas_channel::work_store::StorageOutcome::Uncertain) {
            self.inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .fail(error)
        } else {
            error
        }
    }

    async fn standing(&self, access: &Access, request: &GetStandingRequest) -> GetStandingResponse {
        let mut decision = access.decision("work.standing");
        let result: Result<Vec<u8>, WorkRefused> = async {
            let locator = StandingLocator::decode(&request.locator)
                .map_err(|_| refused(GrantRefusalCode::Malformed))?;
            let store = self.node.writer().await?;
            access.observe(&mut decision, &store, self.node.observed_time(&store));
            access.authorize(&store, locator.grant, self.node.observed_time(&store))?;
            if Some(locator.client)
                != ChannelClient::of(access.caller(&store, self.node.observed_time(&store))?).ok()
            {
                return Err(refused(GrantRefusalCode::Unauthorized));
            }
            self.inner
                .lock()
                .map_err(|_| refused(GrantRefusalCode::StorageUnavailable))?
                .status
                .check()?;
            if !request
                .route
                .as_ref()
                .is_some_and(|r| r.selects_grant(locator.channel(store.state().network()).0))
            {
                return Err(refused(GrantRefusalCode::Unauthorized));
            }
            let standing = store.standing(
                locator,
                &self.signer,
                self.addresses.as_ref().clone(),
                self.node.now(),
            )?;
            access.authorize(&store, locator.grant, self.node.observed_time(&store))?;
            standing
                .encode()
                .map_err(|_| refused(GrantRefusalCode::StateCapacity))
        }
        .await;
        GetStandingResponse {
            outcome: Some(match decision.finish_work(result) {
                Ok(bytes) => get_standing_response::Outcome::Standing(bytes),
                Err(refusal) => get_standing_response::Outcome::Refused(refusal),
            }),
        }
    }
    async fn accept(&self, access: &Access, request: &AcceptWorkRequest) -> AcceptWorkResponse {
        let admission = self.node.configuration_admission().await;
        // Durable acceptance, RAM transfer and execution ownership complete
        // together even when the caller drops its response future.
        let service = self.clone();
        let access = access.clone();
        let request = request.clone();
        #[cfg(any(test, feature = "test-support"))]
        let pause = crate::test_support::GRANT_CONTENT_TRANSFER_PAUSE
            .try_with(Clone::clone)
            .ok();
        tokio::spawn(async move {
            let _admission = admission;
            let run = async {
                let result = service.accept_inner(&access, &request).await;
                AcceptWorkResponse {
                    outcome: Some(match result {
                        Ok(accepted) => accept_work_response::Outcome::Accepted(accepted),
                        Err(refusal) => accept_work_response::Outcome::Refused(refusal),
                    }),
                }
            };
            #[cfg(any(test, feature = "test-support"))]
            if let Some(pause) = pause {
                return crate::test_support::GRANT_CONTENT_TRANSFER_PAUSE
                    .scope(pause, run)
                    .await;
            }
            run.await
        })
        .await
        .unwrap_or_else(|_| AcceptWorkResponse {
            outcome: Some(accept_work_response::Outcome::Refused(refused(
                GrantRefusalCode::StorageUnavailable,
            ))),
        })
    }

    async fn accept_inner(
        &self,
        access: &Access,
        request: &AcceptWorkRequest,
    ) -> Result<WorkAccepted, WorkRefused> {
        let mut decision = access.decision("work.accept");
        let result = async {
            let a = GrantJobAuthorizationV1::decode(&request.authorization)
                .map_err(|_| refused(GrantRefusalCode::Malformed))?;
            let client_signature = signature(&request.client_signature)?;
            let mut store = self.node.writer().await?;
            access.observe(&mut decision, &store, self.node.observed_time(&store));
            let id =
                store.authenticate_proposal(&a, access.proposal_owner()?, &client_signature)?;
            let result = async {
                access.authorize(&store, a.grant_id, self.node.observed_time(&store))?;
                authorize_route(a.channel_id, request.route.as_ref())?;
                {
                    let mut held = self.inner
                        .lock()
                        .map_err(|_| refused(GrantRefusalCode::StorageUnavailable))?;
                    held.reap();
                    held.status.check()?;
                }
                let now = self.node.observed_time(&store);
                let caller = access.caller(&store, now)?;
                let client = ChannelClient::of(caller).map_err(NodeStoreError::from)?;
                if let Some(signature) = store
                    .precheck_acceptance(&a, client, &client_signature, now)
                    .await
                    .map_err(|error| self.write_error(error))?
                {
                    access.authorize(&store, a.grant_id, self.node.observed_time(&store))?;
                    return Ok(accepted(id, signature));
                }
                // Refresh after the durable probe; its wait must not extend the job deadline.
                let now = self.node.observed_time(&store);
                access.authorize(&store, a.grant_id, now)?;
                if now > a.acceptance_deadline_ms {
                    return Err(refused(GrantRefusalCode::Expired));
                }
                let reference =
                    hellas_rpc::protocol::content::decode_reference(&request.prepared_input)
                        .ok_or_else(|| refused(GrantRefusalCode::Malformed))?;
                if reference != a.input_content {
                    return Err(refused(GrantRefusalCode::Malformed));
                }
                let job_content = self.pending_content(a.channel_id, id)?;
                let local = hellas_store::content::LocalStore::Job(job_content.clone());
                let scope = job_content.scope().clone();
                let prepared_input = hellas_channel::content::read(
                    &local,
                    &scope,
                    reference,
                    hellas_channel::content::MAX_CONTENT_BYTES as u64,
                )
                .await
                .map_err(|_| refused(GrantRefusalCode::Malformed))?;
                let policy = store.state().policy_for(&a)?.clone();
                let input = PreparedInvocation::from_canonical_bytes(
                    &prepared_input,
                    hellas_channel::content::MAX_CONTENT_BYTES,
                )
                .map_err(|_| refused(GrantRefusalCode::Malformed))?;
                let context = WorkContext {
                    network: store.state().network(),
                    channel: a.channel_id.0,
                    client: client.signer(),
                    provider: grant_producer(store.state().provider()?)
                        .map_err(NodeStoreError::from)?,
                };
                let facts = hellas_channel::job::check_input(
                    &context,
                    &(&a).into(),
                    &policy.invocation_policy,
                    &input,
                )
                .map_err(NodeStoreError::from)?;
                let manifest = input.manifest();
                let objects = hellas_channel::content::work_closure(
                    &local,
                    &scope,
                    &policy.invocation_policy,
                    manifest,
                    a.input_content,
                )
                .await
                .map_err(|_| refused(GrantRefusalCode::Malformed))?;
                local
                    .require_complete(&scope, Some(objects))
                    .await
                    .map_err(|_| refused(GrantRefusalCode::Malformed))?;
                let ephemeral_bytes = local
                    .ephemeral_bytes(&scope)
                    .await
                    .map_err(|_| refused(GrantRefusalCode::StateCapacity))?;
                let (transient, job_limit) = match facts.capacity_domain {
                    CapacityDomain::Fetch => {
                        let bytes = prepared_input
                            .len()
                            .min(hellas_fetch::http::MAX_FETCH_REQUEST_BODY_BYTES);
                        (fetch_transient_ram(bytes), FETCH_JOB_RAM)
                    }
                    CapacityDomain::Gpu => (0, MAX_COMPUTE_JOB_RAM),
                };
                let reserve = input
                    .retained_heap_bytes()
                    .unwrap_or(usize::MAX)
                    .saturating_add(ephemeral_bytes.try_into().unwrap_or(usize::MAX))
                    .saturating_add(facts.max_spool_bytes.try_into().unwrap_or(usize::MAX))
                    .saturating_add(transient);
                {
                    let mut held = self
                        .inner
                        .lock()
                        .map_err(|_| refused(GrantRefusalCode::StorageUnavailable))?;
                    held.status.check()?;
                    if !matches!(held.status, ServiceStatus::Serving) {
                        return Err(refused(GrantRefusalCode::QueueCapacity));
                    }
                    // Release completed grant output after its final writer
                    // has gone. Keep unread results across accept → stream.
                    held.live.retain(|id, l| {
                        l.phase.active()
                            || (l.authorization.delivery_deadline_ms >= now
                                && l.cache.retained()
                                && (!l.terminal_read || store.delivering(*id)))
                    });
                    if held.live.len()
                        >= usize::from(crate::work_store::grant::ledger::MAX_CONCURRENT)
                        || reserve > job_limit
                        || held
                            .live
                            .values()
                            .fold(reserve, |n, l| n.saturating_add(l.ram()))
                            > MAX_RAM
                    {
                        return Err(refused(GrantRefusalCode::StateCapacity));
                    }
                }
                let domain = facts.capacity_domain;
                let permit = (self.admit)(
                    &hellas_channel::work::admission::BackendKey::of(&input)
                        .map_err(|_| refused(GrantRefusalCode::Malformed))?,
                    PublicKey::Secp256k1(client.signer().to_bytes()),
                )
                .map_err(|_| refused(GrantRefusalCode::QueueCapacity))?;
                if permit.domain() != domain {
                    return Err(refused(GrantRefusalCode::QueueCapacity));
                }
                let observed_at = self.node.context.current();
                let now = self.node.observed_time(&store);
                let deadline = observed_at
                    .checked_add(Duration::from_millis(
                        a.terminal_deadline_ms.0.saturating_sub(now.0),
                    ))
                    .ok_or_else(|| refused(GrantRefusalCode::Malformed))?;
                let cache =
                    ResultCache::new(a.terminal_deadline_ms, self.node.store.changed().clone());
                let work = GrantWork {
                    service: self.clone(),
                    access: access.clone(),
                };
                let (scope, _) =
                    work.content_work_locked(&mut store, scope, a, cache.cancellation())?;
                let content = (local, scope);
                let application = access.application(&store, now)?;
                let execution = crate::work_store::grant::ExecutionRecord::capture(
                    store.state(),
                    application,
                    a.grant_id,
                    now,
                )?;
                let signature = store
                    .accept_checked(a, client_signature, facts, execution, &self.signer, now)
                    .await
                    .map_err(|error| self.write_error(error))?;
                #[cfg(any(test, feature = "test-support"))]
                crate::test_support::pause_grant_content_transfer().await;
                self.inner
                    .lock()
                    .map_err(|_| refused(GrantRefusalCode::StorageUnavailable))?
                    .contents
                    .remove(&a.channel_id.0);
                job_content
                    .store()
                    .accept_work(job_content.scope())
                    .await
                    .map_err(|_| refused(GrantRefusalCode::StorageUnavailable))?;
                let registered_at = self.node.observed_time(&store);
                let cancellation =
                    store.register_execution(id, a, access.clone(), &cache, registered_at);
                cache.monitor(self.node.context.clone(), access.disconnected.clone());
                let mut held = self
                    .inner
                    .lock()
                    .map_err(|_| refused(GrantRefusalCode::StorageUnavailable))?;
                held.live.insert(
                    id,
                    Live {
                        authorization: a,
                        policy: policy.clone(),
                        facts,
                        cache,
                        terminal_read: false,
                        prefix: Default::default(),
                        reserved_ram: reserve,
                        phase: LivePhase::Queued,
                    },
                );
                let service = self.clone();
                let execution_access = access.clone();
                let dispatch_cancel = cancellation.clone();
                let admission =
                    WorkAdmission::grant(permit, deadline, cancellation.clone(), async move {
                        let mut store = tokio::select! {
                            biased;
                            () = dispatch_cancel.cancelled() => {
                                return Err(hellas_channel::work::admission::AdmissionError::Cancelled.into());
                            }
                            store = service.node.store.lock() => {
                                store.map_err(|_| {
                                    BackendFault::caused_by(NodeStoreError::WriterPoisoned)
                                })?
                            }
                        };
                        if dispatch_cancel.is_cancelled() {
                            return Err(
                                hellas_channel::work::admission::AdmissionError::Cancelled.into(),
                            );
                        }
                        service
                            .inner
                            .lock()
                            .map_err(|_| BackendFault::caused_by(NodeStoreError::WriterPoisoned))?
                            .status
                            .check()
                            .map_err(BackendFault::caused_by)?;
                        execution_access
                            .authorize_channel(&store, a.channel_id, service.node.observed_time(&store))
                            .map_err(BackendFault::caused_by)?;
                        // Consume Accepted exactly once before any backend preparation.
                        let job = store
                            .state()
                            .channel(a.channel_id)
                            .and_then(|c| c.job_book().job_by_id(id));
                        if job.is_none_or(|j| j.phase() != JobPhase::Accepted) {
                            return Err(BackendFault::caused_by(ExecutionError::NotDispatchable));
                        }
                        let now = service.node.observed_time(&store);
                        let application = execution_access
                            .application(&store, now)
                            .map_err(BackendFault::caused_by)?;
                        store
                            .dispatch(application, a.channel_id, id, now)
                            .await
                            .map_err(|error| BackendFault::caused_by(service.write_error(error)))?;
                        service
                            .inner
                            .lock()
                            .map_err(|_| BackendFault::caused_by(NodeStoreError::WriterPoisoned))?
                            .live
                            .get_mut(&id)
                            .ok_or_else(|| BackendFault::caused_by(ExecutionError::MissingInput))?
                            .phase = LivePhase::Running;
                        Ok(())
                    });
                let service = self.clone();
                let progress_service = self.clone();
                let progress = Arc::new(move |event| progress_service.progress(id, event));
                let task = tokio::spawn(async move {
                    let _changed = service.node.store.announce();
                    let execution = async {
                        (service.run)(input.clone(), policy, facts, content, admission, progress)
                            .await
                    };
                    let execution = std::panic::AssertUnwindSafe(execution).catch_unwind();
                    tokio::pin!(execution);
                    let output = tokio::select! {
                        result = &mut execution => result,
                        () = service.monitor_execution(id, cancellation) => execution.await,
                    }
                    .unwrap_or_else(|_| Err(BackendFault::caused_by(ExecutionError::Panicked)));
                    // Retain live RAM accounting until the physical content owner is gone.
                    if let Err(error) = job_content.end().await {
                        tracing::warn!(?id, %error, "grant job content could not be released");
                    }
                    if let Err(error) = service.finish(id, &input, output).await {
                        tracing::error!(?id, %error, "grant completion could not be made durable");
                        let mut held = service.inner.lock().unwrap_or_else(PoisonError::into_inner);
                        held.fail(error);
                        if let Some(live) = held.live.get_mut(&id) {
                            live.phase = LivePhase::Refused(GrantRefusalCode::StorageUnavailable);
                        }
                    }
                });
                held.tasks.insert(id, task);
                drop(held);
                Ok(accepted(id, signature))
            }
            .await;
            self.finish_proposal(a.channel_id, id, result).await
        }
        .await;
        decision.finish_work(result)
    }
    /// Conclusive refusal ends the client's proposal, including its staged body.
    /// Call only after verifying its original actor, channel and signature.
    async fn finish_proposal<T>(
        &self,
        channel: ChannelId,
        id: Digest,
        result: Result<T, WorkRefused>,
    ) -> Result<T, WorkRefused> {
        if let Err(refusal) = &result
            && matches!(
                WorkRefusalCode::try_from(refusal.code),
                Ok(WorkRefusalCode::Invalid | WorkRefusalCode::Expired | WorkRefusalCode::Declined)
            )
        {
            self.end_pending(channel, id, None)
                .await
                .map_err(|_| refused(GrantRefusalCode::StorageUnavailable))?;
        }
        result
    }

    async fn monitor_execution(
        &self,
        id: Digest,
        cancellation: hellas_channel::work::admission::Cancellation,
    ) {
        loop {
            let changed = self.node.store.changed().notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let expires = match self.node.store.lock().await {
                Ok(store) => store.refresh_execution(id, self.node.observed_time(&store)),
                Err(_) => {
                    cancellation.cancel();
                    return;
                }
            };
            let Some(expires) = expires else {
                return;
            };
            let expiry = self.node.context.sleep_until(SystemTime::from(expires));
            tokio::select! { _ = changed => {}, () = expiry => {} }
        }
    }
    fn progress(&self, id: Digest, event: OutputEventEnvelope) -> Result<(), BackendFault> {
        let _changed = self.node.store.announce();
        let mut held = self
            .inner
            .lock()
            .map_err(|_| BackendFault::caused_by(NodeStoreError::WriterPoisoned))?;
        let live = held
            .live
            .get_mut(&id)
            .ok_or_else(|| BackendFault::caused_by(ExecutionError::MissingInput))?;
        if !matches!(live.phase, LivePhase::Running) {
            return Err(BackendFault::caused_by(ExecutionError::NotDispatched));
        }
        let now = self.node.now();
        if now > live.authorization.terminal_deadline_ms {
            live.cache.cancel();
            return Err(BackendFault::caused_by(ExecutionError::Deadline));
        }
        if !live.cache.retained_at(now) {
            return Err(hellas_channel::work::admission::AdmissionError::Cancelled.into());
        }
        let mut body = live.cache.lock().map_err(BackendFault::caused_by)?;
        if !body.retained {
            return Err(hellas_channel::work::admission::AdmissionError::Cancelled.into());
        }
        let charge = event_ram(&event);
        let next = body.bytes.saturating_add(charge);
        if next as u64 > live.facts.max_spool_bytes
            || charge as u64 > live.facts.max_encoded_result_frame as u64
        {
            return Err(BackendFault::caused_by(ExecutionError::OutputBound));
        }
        live.prefix.push(&event).map_err(BackendFault::caused_by)?;
        body.bytes = next;
        body.events.push(event);
        Ok(())
    }
    async fn finish(
        &self,
        id: Digest,
        input: &PreparedInvocation,
        output: Result<Vec<OutputEventEnvelope>, BackendFault>,
    ) -> Result<(), NodeStoreError> {
        let mut store = self.node.writer().await?;
        let now = self.node.observed_time(&store);
        let (a, observation, verified) = {
            let mut held = self
                .inner
                .lock()
                .map_err(|_| NodeStoreError::WriterPoisoned)?;
            let live = held.live.get_mut(&id).ok_or(GrantError::Unauthorized)?;
            let a = live.authorization;
            let phase = store
                .state()
                .channel(a.channel_id)
                .and_then(|c| c.job_book().job_by_id(id))
                .map(|j| j.phase());
            let verified = if phase
                .is_some_and(|p| matches!(p, JobPhase::Running | JobPhase::Streaming))
            {
                match self.verify_completion(&store, live, id, input, output) {
                    Ok(completion) => Some(completion),
                    Err(error) => {
                        tracing::warn!(?id, %error, "grant execution did not produce a verified result");
                        None
                    }
                }
            } else {
                None
            };
            let reserved = store
                .state()
                .admission(a.channel_id, id)
                .map(|admission| admission.reserved())
                .unwrap_or_default();
            let observation = match verified.as_ref() {
                Some((_, _, output)) => {
                    accounting::usage(&live.policy, live.facts, output, reserved)
                }
                None => accounting::unverified(live.facts, reserved),
            };
            // Seal progress before persistence, without holding the RAM lock over I/O.
            live.phase = LivePhase::Completing;
            (a, observation, verified)
        };
        let outcome = store
            .complete_work(
                a.channel_id,
                id,
                verified.as_ref().map(|(_, signed, _)| signed.clone()),
                observation,
                now,
            )
            .await?;
        let mut held = self
            .inner
            .lock()
            .map_err(|_| NodeStoreError::WriterPoisoned)?;
        let live = held.live.get_mut(&id).ok_or(GrantError::Unauthorized)?;
        match (outcome, verified) {
            (
                crate::work_store::grant::CompleteOutcome::RecordedResult,
                Some((events, signed, _)),
            ) => {
                let mut body = live.cache.lock()?;
                if body.retained {
                    body.bytes = transcript_ram(&events);
                    body.events = events;
                }
                live.phase = LivePhase::Finished(Box::new(signed));
            }
            (crate::work_store::grant::CompleteOutcome::Released, _) => {
                live.cache.cancel();
                live.phase = LivePhase::Refused(GrantRefusalCode::Released);
            }
            _ => {
                live.cache.cancel();
                live.phase = LivePhase::Refused(GrantRefusalCode::Indeterminate);
            }
        }
        Ok(())
    }
    fn verify_completion(
        &self,
        store: &NodeStore,
        live: &Live,
        id: Digest,
        input: &PreparedInvocation,
        output: Result<Vec<OutputEventEnvelope>, BackendFault>,
    ) -> Result<
        (
            Vec<OutputEventEnvelope>,
            SignedResult,
            hellas_rpc::protocol::invocation::output::InvocationOutput,
        ),
        CompletionError,
    > {
        let events = output?;
        if !live.prefix.matches(&events)? {
            return Err(CompletionError::Prefix);
        }
        let maximum = live.facts.max_spool_bytes;
        if transcript_ram(&events) as u64 > maximum
            || encode_transcript(&events)?.len() as u64 > maximum
        {
            return Err(CompletionError::Spool);
        }
        let a = &live.authorization;
        let admission = store
            .state()
            .admission(a.channel_id, id)
            .ok_or(GrantError::Unauthorized)?;
        let context = WorkContext {
            network: store.state().network(),
            channel: a.channel_id.0,
            client: ChannelClient::recorded(admission.accepted().caller())?.signer(),
            provider: grant_producer(
                store
                    .state()
                    .provider()
                    .map_err(|_| CompletionError::ProviderUnavailable)?,
            )?,
        };
        let (result, verified) = hellas_channel::job::admitted_terminal_result(
            &context,
            id,
            &live.policy.invocation_policy,
            input,
            &events,
            live.facts,
        )?;
        let signature = self
            .signer
            .sign_digest(result.digest(context.network, context.channel))?;
        Ok((events, SignedResult { result, signature }, verified.output))
    }
    fn stream(&self, access: Access, request: StreamResultRequest) -> PaidResultStream {
        let service = self.clone();
        self.stream_binding(async move { service.bind_delivery(&access, &request).await })
    }
    fn stream_binding(
        &self,
        binding: impl Future<Output = Result<Arc<Delivery>, WorkRefused>> + Send + 'static,
    ) -> PaidResultStream {
        let service = self.clone();
        PaidResultStream::new(async_stream::stream! {
            let delivery = match binding.await {
                Ok(value) => value,
                Err(refusal) => { yield Ok(WorkStreamEvent { outcome: Some(work_stream_event::Outcome::Refused(refusal)) }); return; }
            };
            let mut position = 0;
            loop {
                let changed = service.node.store.changed().notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let wake_at = match service.stream_update(&delivery, position).await {
                    Ok((Some(event), _)) => {
                        let done = matches!(event.outcome, Some(work_stream_event::Outcome::Terminal(_)));
                        if !done { position += 1; }
                        yield Ok(event);
                        if done { return; }
                        // Polling again must check the current allowance before copying
                        // another buffered event, including an already finished result.
                        continue;
                    }
                    Ok((None, wake_at)) => wake_at,
                    Err(refusal) => { yield Ok(WorkStreamEvent { outcome: Some(work_stream_event::Outcome::Refused(refusal)) }); return; }
                };
                let expiry = service.node.context.sleep_until(SystemTime::from(wake_at));
                tokio::select! {
                    _ = changed => {},
                    _ = delivery.cancellation().cancelled() => {},
                    () = expiry => {},
                }
            }
        })
    }
    async fn stream_update(
        &self,
        delivery: &Delivery,
        position: usize,
    ) -> Result<(Option<WorkStreamEvent>, UnixMillis), WorkRefused> {
        let store = self.node.writer().await?;
        let mut held = self
            .inner
            .lock()
            .map_err(|_| refused(GrantRefusalCode::StorageUnavailable))?;
        held.status.check()?;
        let now = self.node.observed_time(&store);
        let wake_at = delivery.refresh(&store, now)?;
        let id = delivery.id;
        let live = held.live.get_mut(&id).ok_or_else(|| {
            store
                .state()
                .channel(delivery.authorization.channel_id)
                .and_then(|c| c.job_book().terminal_by_id(id))
                .map_or_else(
                    || refused(GrantRefusalCode::OutputUnavailable),
                    |t| terminal_refusal(id, &t.outcome),
                )
        })?;
        if let LivePhase::Refused(code) = live.phase {
            return Err(store
                .state()
                .channel(live.authorization.channel_id)
                .and_then(|c| c.job_book().terminal_by_id(id))
                .map_or_else(|| refused(code), |t| terminal_refusal(id, &t.outcome)));
        }
        let body = live.cache.lock()?;
        if !body.retained {
            return Err(store
                .state()
                .channel(live.authorization.channel_id)
                .and_then(|c| c.job_book().terminal_by_id(id))
                .map_or_else(
                    || refused(GrantRefusalCode::OutputUnavailable),
                    |t| terminal_refusal(id, &t.outcome),
                ));
        }
        let end = body
            .events
            .len()
            .saturating_sub(usize::from(live.phase.result().is_some()));
        let pending = body
            .events
            .get(position..end)
            .ok_or_else(|| refused(GrantRefusalCode::Malformed))?;
        if let Some(event) = pending.first() {
            let prefix = encode_transcript(std::slice::from_ref(event))
                .map_err(|_| refused(GrantRefusalCode::Malformed))?;
            return Ok((
                Some(WorkStreamEvent {
                    outcome: Some(work_stream_event::Outcome::Prefix(prefix)),
                }),
                wake_at,
            ));
        }
        if let Some(signed) = live.phase.result() {
            live.terminal_read = true;
            let last = body
                .events
                .last()
                .ok_or_else(|| refused(GrantRefusalCode::Malformed))?;
            return Ok((
                Some(WorkStreamEvent {
                    outcome: Some(work_stream_event::Outcome::Terminal(WorkStreamTerminal {
                        result: signed.result.encode(),
                        provider_signature: signed.signature.bytes().to_vec(),
                        terminal_transcript: encode_transcript(std::slice::from_ref(last))
                            .map_err(|_| refused(GrantRefusalCode::Malformed))?,
                    })),
                }),
                wake_at,
            ));
        }
        Ok((None, wake_at))
    }
    // A poisoned writer cannot be used again, but its task handles still own
    // physical invocations and must be joined during shutdown.
    fn lock_for_shutdown(&self) -> std::sync::MutexGuard<'_, Runtime> {
        match self.inner.lock() {
            Ok(held) => held,
            Err(poisoned) => {
                let mut held = poisoned.into_inner();
                held.fail(NodeStoreError::WriterPoisoned);
                held
            }
        }
    }
    /// Stop admission and finish accepted work before releasing its writer.
    pub async fn drain(&self) -> Result<(), NodeStoreError> {
        let _draining = self.draining.lock().await;
        {
            let _changed = self.node.store.announce();
            // Wait for an acceptance already holding the writer before closing admission.
            let store = self.node.store.lock().await;
            let mut held = self.lock_for_shutdown();
            held.reap();
            if store.is_err() || held.administration_failure.get().is_some() {
                held.fail(NodeStoreError::WriterPoisoned);
            } else if matches!(held.status, ServiceStatus::Serving) {
                held.status = ServiceStatus::Draining;
            }
            held.contents.clear();
        }
        // Keep handles in the service while joining so cancelling drain never
        // detaches an execution from a later shutdown attempt.
        futures::future::poll_fn(|cx| {
            let mut held = self.lock_for_shutdown();
            let mut failure = None;
            held.tasks.retain(|_, task| match Pin::new(task).poll(cx) {
                Poll::Ready(Ok(())) => false,
                Poll::Ready(Err(error)) => {
                    failure = Some(error);
                    false
                }
                Poll::Pending => true,
            });
            if let Some(error) = failure {
                held.fail(error.into());
            }
            if !held.tasks.is_empty() {
                return Poll::Pending;
            }
            let result = held.status.check();
            if result.is_ok() {
                held.status = ServiceStatus::Stopped;
            }
            Poll::Ready(result)
        })
        .await
    }

    /// Drain physical work, then release a standalone service's writer.
    /// A host-attached service leaves its writer with the host.
    pub async fn shutdown(&self) -> Result<(), NodeStoreError> {
        let result = self.drain().await;
        if self.owns_node {
            self.node.close().await;
        }
        result
    }
}
fn terminal_refusal(id: Digest, terminal: &GrantTerminal) -> WorkRefused {
    let (state, code) = match terminal.outcome {
        GrantOutcome::Finished => (
            GrantTerminalState::Finished,
            GrantRefusalCode::OutputUnavailable,
        ),
        GrantOutcome::Failed => (GrantTerminalState::Failed, GrantRefusalCode::Indeterminate),
        GrantOutcome::Released => (GrantTerminalState::Released, GrantRefusalCode::Released),
        GrantOutcome::Indeterminate => (
            GrantTerminalState::Indeterminate,
            GrantRefusalCode::Indeterminate,
        ),
    };
    WorkRefused {
        grant: Some(GrantRefusal {
            code: code as i32,
            current_revision: 0,
            proposal_nonce_high_water: 0,
            terminal: Some(Box::new(GrantTerminalMetadata {
                work_id: id.as_bytes().to_vec(),
                state: state as i32,
                result: terminal
                    .result
                    .as_ref()
                    .map_or_else(Vec::new, |r| r.result.encode()),
                provider_signature: terminal
                    .result
                    .as_ref()
                    .map_or_else(Vec::new, |r| r.signature.bytes().to_vec()),
            })),
            limit: None,
        }),
        ..refused(code)
    }
}
fn authorize_route(channel: ChannelId, route: Option<&WorkRoute>) -> Result<(), WorkRefused> {
    if !route.is_some_and(|r| r.selects_grant(channel.0)) {
        return Err(refused(GrantRefusalCode::Unauthorized));
    }
    Ok(())
}
fn signature(bytes: &[u8]) -> Result<Signature, WorkRefused> {
    Ok(Signature::Secp256k1(
        bytes
            .try_into()
            .map_err(|_| refused(GrantRefusalCode::Malformed))?,
    ))
}
fn digest(bytes: &[u8]) -> Result<Digest, WorkRefused> {
    Ok(Digest::from_bytes(
        bytes
            .try_into()
            .map_err(|_| refused(GrantRefusalCode::Malformed))?,
    ))
}
fn accepted(id: Digest, signature: Signature) -> WorkAccepted {
    WorkAccepted {
        work_id: id.as_bytes().to_vec(),
        provider_signature: signature.bytes().to_vec(),
    }
}
pub(crate) mod accounting;
mod admin;
pub use admin::WorkAdministration;

impl hellas_rpc::services::work::WorkHandler for GrantWork {
    async fn agree_close(
        &self,
        request: hellas_rpc::pb::work::AgreeCloseRequest,
        context: hellas_wire::TransportContext,
    ) -> Result<
        impl Into<hellas_rpc::call::WithTrailer<hellas_rpc::pb::work::AgreeCloseResponse>> + Send,
        hellas_wire::WireStatus,
    > {
        let _ = (request, context);
        Err::<hellas_rpc::pb::work::AgreeCloseResponse, _>(hellas_wire::WireStatus::new(
            hellas_wire::WireCode::FailedPrecondition,
            "a paid channel is required",
        ))
    }

    async fn get_standing(
        &self,
        request: GetStandingRequest,
        _context: TransportContext,
    ) -> Result<impl Into<hellas_rpc::call::WithTrailer<GetStandingResponse>> + Send, WireStatus>
    {
        Ok(self.standing(&request).await)
    }
    async fn accept_work(
        &self,
        request: AcceptWorkRequest,
        _context: TransportContext,
    ) -> Result<impl Into<hellas_rpc::call::WithTrailer<AcceptWorkResponse>> + Send, WireStatus>
    {
        Ok(self.accept(&request).await)
    }

    async fn stream_result(
        &self,
        request: StreamResultRequest,
        _context: TransportContext,
    ) -> Result<PaidResultStream, WireStatus> {
        let delivery = match self.service.bind_delivery(&self.access, &request).await {
            Ok(delivery) => delivery,
            Err(refusal) => {
                return Ok(PaidResultStream::new(futures::stream::once(async move {
                    Ok(WorkStreamEvent {
                        outcome: Some(work_stream_event::Outcome::Refused(refusal)),
                    })
                })));
            }
        };
        Ok(self
            .service
            .stream_binding(futures::future::ready(Ok(delivery.clone())))
            .with_write_authority(self.service.delivery_authority(delivery))
            .with_refusal(|event| {
                let Some(work_stream_event::Outcome::Refused(refusal)) = &event.outcome else {
                    return false;
                };
                refusal
                    .grant
                    .as_ref()
                    .and_then(|grant| GrantRefusalCode::try_from(grant.code).ok())
                    .is_some_and(|code| *refusal == refused(code))
            }))
    }
    async fn cancel_work(
        &self,
        request: hellas_rpc::pb::work::CancelWorkRequest,
        _context: TransportContext,
    ) -> Result<
        impl Into<hellas_rpc::call::WithTrailer<hellas_rpc::pb::work::CancelWorkResponse>> + Send,
        WireStatus,
    > {
        Ok(self.cancel(&request).await)
    }
    async fn admit_certificate(
        &self,
        _request: AdmitCertificateRequest,
        _context: TransportContext,
    ) -> Result<impl Into<hellas_rpc::call::WithTrailer<AdmitCertificateResponse>> + Send, WireStatus>
    {
        Ok(AdmitCertificateResponse::refused(refused(
            GrantRefusalCode::Unauthorized,
        )))
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[tokio::test]
async fn rejected_writes_keep_grant_service_usable_and_uncertainty_preserves_first_failure() {
    use crate::test_support as common;
    use hellas_channel::work_store::StorageError;

    let root = tempfile::tempdir().unwrap();
    let (store, _) = common::setup_with_credential(root.path()).await;
    let service = GrantService::new(
        store,
        Arc::new(common::principal(2).1),
        common::common_node::NoBackend,
        vec![],
        hellas_channel::test_support::context(),
        common::content_store(root.path()).await,
    )
    .unwrap();
    let rejected = service
        .administer::<()>(async |_, _| Err(StorageError::Capacity.into()))
        .await;
    assert!(matches!(
        rejected,
        Err(NodeStoreError::Storage(StorageError::Capacity))
    ));
    service.administer(async |_, _| Ok(())).await.unwrap();
    let first = service
        .administer::<()>(async |_, _| {
            Err(StorageError::Io(std::io::Error::other("lost acknowledgement")).into())
        })
        .await
        .unwrap_err();
    let NodeStoreError::Completion(first) = first else {
        panic!("lost initial write failure");
    };
    assert!(matches!(
        *first,
        NodeStoreError::Storage(StorageError::Io(_))
    ));
    for result in [
        service.administer(async |_, _| Ok(())).await,
        service.drain().await,
    ] {
        assert!(
            matches!(result, Err(NodeStoreError::Completion(error)) if Arc::ptr_eq(&first, &error))
        );
    }
}
