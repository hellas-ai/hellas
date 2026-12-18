//! One live configuration, with preparation before the journal's commit point.
use crate::daemon_config::{Document, Listener};
use crate::{BackendEntry, ExecutorGateway};
use arc_swap::ArcSwap;
use axum::{Router, extract::Request, response::Response};
use commonware_runtime::Supervisor as _;
use futures::FutureExt;
use hellas_admission::Revision;
use hellas_auth::authority::{AuthenticatedCaller, AuthenticatedSession, GrantId};
use hellas_authority::{model::grant::configuration::ConfigurationDocument, node::NodeCoordinator};
use hellas_gateway::{
    WorkExecutionBackend,
    jobs::{Event, Jobs, RequestLimit},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};
use tower::ServiceExt;

mod iroh_listener;
mod prepared;
mod runtime;
#[cfg(any(test, feature = "integration-tests"))]
pub mod testing;
pub use runtime::Options;
pub type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Error>;
type ListenerExit = (String, std::sync::Weak<BoundListener>, Result<()>);

/// The configuration this node saved cannot be read, because an older
/// release wrote fields this one refuses. Hellas does not migrate it or
/// discard it on its own: the operator clears it.
#[derive(Debug)]
pub struct StoredConfigurationUnreadable(serde_json::Error);

impl std::fmt::Display for StoredConfigurationUnreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the node's stored configuration cannot be read ({}); an older release saved it and Hellas does not migrate it",
            self.0
        )
    }
}

impl std::error::Error for StoredConfigurationUnreadable {}

pub struct Core {
    runtime: runtime::Runtime,
    pub(crate) snapshot: ArcSwap<Snapshot>,
    pub jobs: Arc<Jobs>,
    limit: Arc<RequestLimit>,
    routing: Arc<hellas_gateway::RoutingState>,
    configuring: Arc<tokio::sync::Mutex<()>>,
    listeners: Mutex<tokio::task::JoinSet<ListenerExit>>,
    listeners_changed: tokio::sync::Notify,
    #[cfg(test)]
    pub(crate) after_commit:
        Mutex<Option<(Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Semaphore>)>>,
}

pub(crate) struct Snapshot {
    revision: Revision,
    pub(crate) document: Document,
    pub(crate) work: Arc<ExecutorGateway>,
    routers: BTreeMap<String, Router>,
    listeners: BTreeMap<String, Arc<BoundListener>>,
}

struct BoundListener {
    bound: Bound,
    stop: tokio::sync::watch::Sender<bool>,
    started: std::sync::atomic::AtomicBool,
    failure: std::sync::OnceLock<String>,
}
enum Bound {
    Unavailable,
    Http {
        bind: std::net::SocketAddr,
        address: std::net::SocketAddr,
        socket: Mutex<Option<tokio::net::TcpListener>>,
    },
    Iroh(Arc<iroh_listener::Bound>),
}
impl Drop for BoundListener {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct View {
    pub revision: Revision,
    pub document: Document,
    pub backends: Vec<hellas_gateway::BackendInfo>,
    pub jobs: Vec<hellas_gateway::jobs::Info>,
    pub http_addresses: BTreeMap<String, std::net::SocketAddr>,
    pub iroh_addresses: BTreeMap<String, iroh::EndpointAddr>,
    pub listener_errors: BTreeMap<String, String>,
}

impl Core {
    /// Observe listener termination without lending it the caller's lifetime.
    pub async fn wait(&self) -> Result<()> {
        let (_, mut events) = self.jobs.watch(|_| ());
        loop {
            if self.jobs.is_closed() {
                return Err("daemon admission stopped".into());
            }
            tokio::select! {
                result = std::future::poll_fn(|cx| {
                    match self.listeners.lock().unwrap_or_else(|e| e.into_inner()).poll_join_next(cx) {
                        std::task::Poll::Ready(Some(result)) => std::task::Poll::Ready(result),
                        _ => std::task::Poll::Pending,
                    }
                }) => {
                    let (id, listener, result) = result?;
                    if listener.upgrade().is_some_and(|listener| !*listener.stop.borrow()) {
                        result?;
                        return Err(format!("listener {id} stopped").into());
                    }
                    if let Err(error) = result { tracing::warn!(%error, "retired listener stopped with an error"); }
                }
                _ = self.listeners_changed.notified() => {},
                _ = events.recv() => {},
            }
        }
    }

    /// Both CLI forms enter here. A saved document is read from the authority journal.
    pub async fn open(options: Options, document: Document) -> Result<Arc<Self>> {
        let revision = options
            .node
            .configuration()
            .await?
            .map_or(Revision(0), |c| c.revision);
        Self::open_prepared(options, document, BTreeMap::new(), revision).await
    }

    /// Use deterministic executors while exercising the real daemon and transports.
    #[cfg(any(test, feature = "integration-tests"))]
    pub async fn open_with_backends(
        options: Options,
        document: Document,
        backends: BTreeMap<String, BackendEntry>,
    ) -> Result<Arc<Self>> {
        let revision = options
            .node
            .configuration()
            .await?
            .map_or(Revision(0), |c| c.revision);
        Self::open_prepared(options, document, backends, revision).await
    }

    async fn open_prepared(
        options: Options,
        document: Document,
        entries: BTreeMap<String, BackendEntry>,
        revision: Revision,
    ) -> Result<Arc<Self>> {
        let core = Self::new(options, revision).await?;
        let candidate = core.prepare(document, entries, revision).await?;
        core.publish(candidate.activate(&core).await);
        Ok(core)
    }

    async fn new(mut options: Options, revision: Revision) -> Result<Arc<Self>> {
        if options.node.provider().await?.is_some_and(|enrollment| {
            enrollment.genesis.statement.root_kind == hellas_rpc::RootKind::Software
        }) {
            options.prover = None;
        }
        let limit = Arc::new(RequestLimit::default());
        let jobs = Arc::new(Jobs::new(limit.clone(), options.context.child("gateway")));
        let work = ExecutorGateway::prepare(
            BTreeMap::new(),
            options.signer.clone(),
            jobs.clone(),
            None,
            &BTreeSet::new(),
        );
        let core = Arc::new(Self {
            runtime: runtime::Runtime::new(options),
            snapshot: ArcSwap::from_pointee(Snapshot {
                revision,
                document: Document::default(),
                work,
                routers: BTreeMap::new(),
                listeners: BTreeMap::new(),
            }),
            jobs,
            limit,
            routing: Default::default(),
            configuring: Arc::new(tokio::sync::Mutex::new(())),
            listeners: Mutex::new(tokio::task::JoinSet::new()),
            listeners_changed: Default::default(),
            #[cfg(test)]
            after_commit: Mutex::new(None),
        });
        crate::chain_home::recover_provider_chains(
            &core.runtime.options.context,
            &core.runtime.options.home,
            &core.runtime.options.settlement,
            &core.runtime.options.content,
        )
        .await?;
        core.runtime.restore_payer_channels().await?;
        Ok(core)
    }

    /// Apply an explicit process startup port as a journaled edit before listening.
    pub async fn restore(options: Options, port: Option<u16>) -> Result<Arc<Self>> {
        Self::restore_document(options, port, None, None).await
    }

    /// Reconcile owner-approved startup configuration before exposing listeners.
    pub async fn reconcile(
        options: Options,
        document: Document,
        caller: AuthenticatedCaller,
        authorization: GrantId,
        paid_policy: Option<hellas_channel::model::paid_policy::PaidPolicy>,
    ) -> Result<Arc<Self>> {
        options
            .node
            .authorize_configure(&caller, authorization)
            .await?;
        if caller.subject() != options.node.owner().await? {
            return Err("startup configuration requires the authority owner".into());
        }
        Self::restore_document(
            options,
            None,
            Some(document),
            Some((caller, authorization, paid_policy)),
        )
        .await
    }

    async fn restore_document(
        options: Options,
        port: Option<u16>,
        desired: Option<Document>,
        approval: Option<(
            AuthenticatedCaller,
            GrantId,
            Option<hellas_channel::model::paid_policy::PaidPolicy>,
        )>,
    ) -> Result<Arc<Self>> {
        let (saved, revision) = match options.node.configuration().await? {
            Some(stored) => {
                let mut document: Document = serde_json::from_str(&stored.document)
                    .map_err(StoredConfigurationUnreadable)?;
                document.restore_secrets(&stored.secrets);
                (document, stored.revision)
            }
            None => (Document::default(), Revision(0)),
        };
        let explicit = desired.is_some();
        let mut document = desired.unwrap_or_else(|| saved.clone());
        document.retain_secrets(&saved);
        if let Some(port) = port {
            let listener = document
                .listeners
                .values_mut()
                .find(|listener| matches!(listener, Listener::Iroh { .. }));
            match listener {
                Some(Listener::Iroh { port: saved, .. }) => {
                    *saved = port;
                }
                _ => {
                    document.listeners.insert(
                        "work".into(),
                        Listener::Iroh {
                            port,
                            chain: None,
                            backends: vec![],
                        },
                    );
                }
            }
        }
        let changed = document != saved;
        let core = Self::new(options, revision).await?;
        let next = if changed {
            revision.next().ok_or("configuration revision overflow")?
        } else {
            revision
        };
        let candidate = core.prepare(document, BTreeMap::new(), next).await?;
        let configuration = if explicit {
            candidate.configuration(&core)?
        } else {
            core.node().resource_configuration().await?
        };
        #[cfg(feature = "compute")]
        if let Some(native) = &candidate.document.execution.native
            && !native.compile
        {
            let evaluators: Vec<_> = candidate
                .work
                .info
                .iter()
                .filter(|b| {
                    !b.down
                        && matches!(
                            candidate.document.backends[&b.id].kind,
                            crate::daemon_config::BackendKind::Local { .. }
                        )
                })
                .filter_map(|b| b.evaluator.as_deref())
                .collect();
            let stored;
            let paid = match &approval {
                Some((_, _, policy)) => policy.as_ref(),
                None => {
                    stored = core.node().paid_policy().await?;
                    stored.as_ref().filter(|p| p.enabled).map(|p| &p.policy)
                }
            };
            if let Some(policy) = paid {
                native.check_admissions(&policy.invocation_policy.admissions, &evaluators)?;
            }
            for resource in configuration.resources() {
                native.check_admissions(&resource.invocation_policy.admissions, &evaluators)?;
            }
        }
        if changed {
            let (redacted, secrets) = candidate.document.redacted();
            let document = ConfigurationDocument {
                revision,
                document: serde_json::to_string(&redacted)?,
                secrets,
            };
            if let Some((caller, authorization, policy)) = approval {
                core.node()
                    .configure_startup_with_paid(
                        document,
                        &configuration,
                        &caller,
                        authorization,
                        policy,
                    )
                    .await?;
            } else {
                core.node()
                    .configure_startup(document, &configuration)
                    .await?;
            }
        } else if let Some((caller, authorization, policy)) = approval {
            core.node()
                .reconcile_paid_policy(&caller, authorization, policy)
                .await?;
        }
        core.publish(candidate.activate(&core).await);
        Ok(core)
    }

    pub fn node(&self) -> &NodeCoordinator {
        &self.runtime.options.node
    }

    /// The same backends and job table used by listeners, for an embedded native UI.
    pub fn execution(&self) -> Arc<ExecutorGateway> {
        self.snapshot.load().work.clone()
    }

    pub fn http_addresses(&self) -> BTreeMap<String, std::net::SocketAddr> {
        self.snapshot
            .load()
            .listeners
            .iter()
            .filter_map(|(id, listener)| match &listener.bound {
                Bound::Http { address, .. } => Some((id.clone(), *address)),
                Bound::Iroh(_) | Bound::Unavailable => None,
            })
            .collect()
    }

    pub(crate) fn iroh_endpoints(&self) -> Vec<iroh::Endpoint> {
        self.snapshot
            .load()
            .listeners
            .values()
            .filter_map(|listener| match &listener.bound {
                Bound::Iroh(bound) => Some(bound.endpoint.clone()),
                _ => None,
            })
            .collect()
    }

    /// Bound provider and consumer endpoints for transport telemetry.
    pub fn transport_endpoints(&self) -> Vec<iroh::Endpoint> {
        let mut endpoints = self.iroh_endpoints();
        endpoints.extend(self.runtime.consumer_endpoints());
        endpoints
    }

    pub fn iroh_addresses(&self) -> BTreeMap<String, ::iroh::EndpointAddr> {
        self.snapshot
            .load()
            .listeners
            .iter()
            .filter_map(|(id, listener)| match &listener.bound {
                Bound::Iroh(bound) => Some((id.clone(), bound.endpoint.addr())),
                Bound::Http { .. } | Bound::Unavailable => None,
            })
            .collect()
    }

    pub fn control(self: &Arc<Self>) -> Result<crate::node_control::NodeControl> {
        Ok(crate::node_control::NodeControl::new(self.node().clone())
            .with_content_store(self.runtime.options.content.clone())
            .with_core(self.clone())?)
    }

    /// Asks the paid-work clock that drives `channel` to start its close.
    /// Returns whether one does.
    pub async fn close_channel(&self, channel: hellas_auth::Digest) -> bool {
        let chains: Vec<_> = self.runtime.paid.lock().await.values().cloned().collect();
        for paid in chains {
            if paid.request_close(channel).await {
                return true;
            }
        }
        false
    }

    pub(crate) fn administration(
        &self,
    ) -> Option<hellas_authority::grant_service::WorkAdministration> {
        self.snapshot
            .load()
            .listeners
            .values()
            .find_map(|listener| match &listener.bound {
                Bound::Iroh(bound) => Some(bound.administration.clone()),
                Bound::Http { .. } | Bound::Unavailable => None,
            })
    }

    pub fn watch(&self) -> (View, tokio::sync::broadcast::Receiver<Event>) {
        self.jobs.watch(|jobs| {
            let snapshot = self.snapshot.load();
            View {
                revision: snapshot.revision,
                document: snapshot.document.redacted().0,
                backends: snapshot.work.backends(),
                jobs,
                http_addresses: self.http_addresses(),
                iroh_addresses: self.iroh_addresses(),
                listener_errors: snapshot
                    .listeners
                    .iter()
                    .filter_map(|(id, listener)| {
                        listener
                            .failure
                            .get()
                            .map(|error| (id.clone(), error.clone()))
                    })
                    .collect(),
            }
        })
    }

    pub async fn configure(
        self: &Arc<Self>,
        session: Arc<AuthenticatedSession>,
        binding: hellas_auth::Digest,
        authorization: GrantId,
        expected: Revision,
        mut document: Document,
    ) -> Result<Revision> {
        let serial = self.configuring.clone().lock_owned().await;
        let caller = self.node().session_caller(&session, binding).await?;
        self.node()
            .authorize_configure(caller, authorization)
            .await?;
        if self.jobs.is_closed() {
            return Err("daemon is draining".into());
        }
        let current = self.snapshot.load_full();
        if current.revision != expected {
            return Err("configuration revision changed".into());
        }
        if document.execution != current.document.execution {
            return Err("execution bounds require a daemon restart".into());
        }
        document.retain_secrets(&current.document);
        document.refuse_new_references(&current.document)?;
        let revision = expected.next().ok_or("configuration revision overflow")?;
        let secrets = document.redacted().1;
        let candidate = self
            .prepare(document, BTreeMap::new(), revision)
            .await
            .map_err(|error| configuration_error(error, &secrets))?;
        let configuration = candidate
            .configuration(self)
            .map_err(|error| configuration_error(error, &secrets))?;
        let (redacted, secrets) = candidate.document.redacted();
        let stored = ConfigurationDocument {
            revision: expected,
            document: serde_json::to_string(&redacted)?,
            secrets,
        };
        let core = self.clone();
        // Dropping the caller detaches this commit-and-publication task.
        tokio::spawn(async move {
            let _serial = serial;
            let publication = core.node().configuration_publication().await;
            let caller = core.node().session_caller(&session, binding).await?;
            core.node()
                .configure(caller, authorization, stored, &configuration)
                .await?;
            #[cfg(test)]
            {
                let barrier = core.after_commit.lock().unwrap().take();
                if let Some((committed, resume)) = barrier {
                    committed.add_permits(1);
                    resume.acquire().await.unwrap().forget();
                }
            }
            let revision = candidate.revision;
            let candidate = candidate.activate(&core).await;
            let failures: Vec<_> = candidate
                .work
                .backends()
                .into_iter()
                .filter(|backend| {
                    !current.work.backend(&backend.id).is_some_and(|old| {
                        std::ptr::eq(old, candidate.work.backend(&backend.id).unwrap())
                    })
                })
                .filter_map(|backend| {
                    backend
                        .error
                        .map(|error| format!("backend {}: {error}", backend.id))
                })
                .chain(candidate.listeners.iter().filter_map(|(id, listener)| {
                    if current
                        .listeners
                        .get(id)
                        .is_some_and(|old| Arc::ptr_eq(old, listener))
                    {
                        return None;
                    }
                    listener
                        .failure
                        .get()
                        .map(|error| format!("listener {id}: {error}"))
                }))
                .collect();
            let previous = core.publish(candidate.clone());
            drop(publication);
            if let Err(error) = previous.work.retire(&candidate.work).await {
                tracing::warn!(%error, "retired backend retains recovery obligations");
            }
            if !failures.is_empty() {
                return Err(format!(
                    "configuration revision {} committed with activation failures: {}",
                    revision.0,
                    failures.join("; ")
                )
                .into());
            }
            Ok::<_, Error>(revision)
        })
        .await?
    }

    async fn prepare(
        self: &Arc<Self>,
        document: Document,
        entries: BTreeMap<String, BackendEntry>,
        revision: Revision,
    ) -> Result<prepared::Prepared> {
        let mut entries: BTreeMap<_, _> = entries
            .into_iter()
            .map(|(id, entry)| (id, runtime::PreparedBackend::ready(entry)))
            .collect();
        document.validate()?;
        let old = self.snapshot.load_full();
        let mut reuse = BTreeSet::new();
        for (id, backend) in &document.backends {
            if entries.contains_key(id) {
                continue;
            }
            let unchanged = old.document.backends.get(id) == Some(backend);
            if unchanged
                && old.work.backend(id).is_some_and(|backend| {
                    !matches!(backend.state, crate::BackendState::Unavailable(_))
                })
            {
                reuse.insert(id.clone());
            } else {
                entries.insert(
                    id.clone(),
                    self.runtime
                        .open_backend(backend, &document.execution)
                        .await
                        .unwrap_or_else(|error| {
                            runtime::PreparedBackend::unavailable(
                                backend,
                                configuration_error(error, &document.redacted().1).to_string(),
                            )
                        }),
                );
            }
        }
        let old_info = old.work.backends();
        let mut info: Vec<_> = old_info
            .iter()
            .filter(|backend| reuse.contains(&backend.id))
            .cloned()
            .collect();
        info.extend(entries.iter().map(|(id, backend)| backend.info(id)));
        for backend in &mut info {
            if matches!(
                document.backends[&backend.id].kind,
                crate::daemon_config::BackendKind::Local { .. }
            ) && old.document.backends.get(&backend.id) == document.backends.get(&backend.id)
                && let Some(previous) = old_info.iter().find(|old| old.id == backend.id)
            {
                backend.instance = previous.instance;
            }
        }
        let (models, mut index) = self.runtime.models(&document, &info).await;
        #[cfg(feature = "compute")]
        if let Some(native) = &document.execution.native
            && !native.compile
        {
            for (spec, id) in document.model_routes() {
                if matches!(
                    document.backends[id].kind,
                    crate::daemon_config::BackendKind::Local { .. }
                ) {
                    let evaluator = hellas_gateway::BackendInfo::evaluator_for(&info, id)
                        .ok_or("missing local evaluator for precompiled model")?;
                    let package = models
                        .get(spec)
                        .ok_or("missing precompiled model")?
                        .as_ref()
                        .map_err(|error| error.clone())?
                        .get(evaluator)
                        .ok_or("missing precompiled model evaluator")?;
                    native.check_admissions(&package.compute_admissions()?, &[evaluator])?;
                }
            }
        }
        let work = prepared::PreparedWork::new(info.clone());
        document.validate_resolved(&info).map_err(Error::from)?;
        let (router, mut failures) = hellas_gateway::router::with_models(
            document.routes.clone(),
            work.clone(),
            self.jobs.clone(),
            self.routing.clone(),
            &models,
        )
        .await?;
        for (id, files) in &index {
            if let Err(error) = files {
                failures.insert(id.clone(), error.clone());
            }
        }
        for (id, error) in failures {
            let error = configuration_error(error.into(), &document.redacted().1).to_string();
            let configured = &document.backends[&id];
            entries.insert(
                id.clone(),
                runtime::PreparedBackend::unavailable(configured, error.clone()),
            );
            reuse.remove(&id);
            index.remove(&id);
        }
        let mut listeners = BTreeMap::new();
        let mut routers = BTreeMap::new();
        for (id, listener) in &document.listeners {
            let reusable = old
                .listeners
                .get(id)
                .filter(|old| old.failure.get().is_none())
                .filter(|old| match (&old.bound, listener) {
                    (Bound::Http { bind: old, .. }, Listener::Http { bind, .. }) => old == bind,
                    (Bound::Iroh(old), Listener::Iroh { port, chain, .. }) => {
                        old.port == *port && old.profile == *chain
                    }
                    _ => false,
                });
            let bound = match reusable {
                Some(bound) => bound.clone(),
                None => {
                    let result: Result<Bound> = async {
                        Ok(match listener {
                            Listener::Http { bind, .. } => {
                                let socket = tokio::net::TcpListener::bind(bind).await?;
                                Bound::Http {
                                    bind: *bind,
                                    address: socket.local_addr()?,
                                    socket: Mutex::new(Some(socket)),
                                }
                            }
                            Listener::Iroh { port, chain, .. } => Bound::Iroh(Arc::new(
                                iroh_listener::Bound::prepare(self, *port, chain).await?,
                            )),
                        })
                    }
                    .await;
                    let failure = std::sync::OnceLock::new();
                    let bound = result.unwrap_or_else(|error| {
                        let error = configuration_error(error, &document.redacted().1).to_string();
                        let _ = failure.set(error);
                        Bound::Unavailable
                    });
                    Arc::new(BoundListener {
                        bound,
                        stop: tokio::sync::watch::channel(false).0,
                        started: Default::default(),
                        failure,
                    })
                }
            };
            listeners.insert(id.clone(), bound);
            let Listener::Http {
                zdr, require_auth, ..
            } = listener
            else {
                continue;
            };
            routers.insert(
                id.clone(),
                hellas_gateway::listener_router(
                    router.clone(),
                    self.node().clone(),
                    hellas_gateway::ArchiveOptions {
                        directory: self.runtime.options.home.join("gateway-archive"),
                        zdr: *zdr,
                    },
                    self.jobs.clone(),
                    *require_auth,
                )
                .await?,
            );
        }
        Ok(prepared::Prepared {
            revision,
            document,
            models,
            index: index
                .into_iter()
                .filter_map(|(id, files)| files.ok().map(|files| (id, files)))
                .collect(),
            entries,
            reuse,
            work,
            routers,
            listeners,
        })
    }

    fn publish(self: &Arc<Self>, next: Arc<Snapshot>) -> Arc<Snapshot> {
        let mut previous = None;
        self.jobs.change(|| {
            self.limit
                .configure(next.document.limits.requests_per_minute);
            previous = Some(self.snapshot.swap(next.clone()));
            Some(Event::Revision {
                revision: next.revision,
            })
        });
        let previous = previous.expect("publication runs synchronously");
        if let Some(endpoint) = self.iroh_endpoints().into_iter().next() {
            self.runtime.options.content.clone().with_peers(
                hellas_wire::iroh::Pool::for_service::<hellas_rpc::services::content::Content>(
                    endpoint,
                    Default::default(),
                ),
            );
        } else {
            self.runtime.options.content.clear_peers();
        }

        for (id, listener) in &previous.listeners {
            if next
                .listeners
                .get(id)
                .is_none_or(|next| !Arc::ptr_eq(listener, next))
            {
                listener.stop.send_replace(true);
            }
        }
        let mut owned = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        for (id, listener) in &next.listeners {
            if listener.failure.get().is_some() {
                continue;
            }
            if listener
                .started
                .swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                continue;
            }
            let core = Arc::downgrade(self);
            let serve: futures::future::BoxFuture<'static, Result<()>> = match &listener.bound {
                Bound::Unavailable => continue,
                Bound::Http { socket, .. } => {
                    let socket = socket
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take()
                        .expect("unstarted HTTP listener owns its socket");
                    let id = id.clone();
                    let router = Router::new().fallback(move |request: Request| {
                        let core = core.clone();
                        let id = id.clone();
                        async move {
                            let Some(core) = core.upgrade() else {
                                return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
                            };
                            core.http(&id, request).await
                        }
                    });
                    hellas_gateway::serve_listener(
                        socket,
                        router,
                        listener.stop.subscribe(),
                        Arc::new(self.runtime.options.context.child("listener")),
                        self.runtime.options.request_timeouts,
                    )
                    .map(|result| result.map_err(Error::from))
                    .boxed()
                }
                Bound::Iroh(bound) => {
                    bound.start();
                    let bound = bound.clone();
                    let stop = listener.stop.subscribe();
                    async move { bound.serve(core, stop).await }.boxed()
                }
            };
            let id = id.clone();
            let stopped = listener.stop.subscribe();
            let listener = Arc::downgrade(listener);
            owned.spawn(async move {
                // Keep the stop receiver alive through physical listener teardown.
                let _stopped = stopped;
                (id, listener, serve.await)
            });
        }
        self.listeners_changed.notify_one();
        previous
    }

    async fn http(&self, listener: &str, request: Request) -> Response {
        let snapshot = self.snapshot.load_full();
        let Some(router) = snapshot.routers.get(listener) else {
            return axum::http::StatusCode::NOT_FOUND.into_response();
        };
        router
            .clone()
            .oneshot(request)
            .await
            .unwrap_or_else(|never| match never {})
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.jobs.close();
        let _serial = self.configuring.lock().await;
        let snapshot = self.snapshot.load_full();
        for listener in snapshot.listeners.values() {
            listener.stop.send_replace(true);
        }
        let mut failure = None;
        while let Some(result) = std::future::poll_fn(|cx| {
            self.listeners
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .poll_join_next(cx)
        })
        .await
        {
            if let Err(error) = result
                .map_err(Error::from)
                .and_then(|(_, _, result)| result)
            {
                failure.get_or_insert(error);
            }
        }
        if let Err(error) = snapshot.work.drain().await {
            failure.get_or_insert(Error::from(error));
        }
        if let Err(error) = self.runtime.shutdown().await {
            failure.get_or_insert(error);
        }
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(())
    }
}
use axum::response::IntoResponse;

fn configuration_error(
    error: Error,
    secrets: &hellas_authority::model::grant::configuration::ConfigurationSecrets,
) -> Error {
    let mut message = error.to_string();
    for secret in secrets.0.values().flat_map(|values| values.values()) {
        if !secret.is_empty() {
            message = message.replace(secret, "[redacted]");
            if let Some(token) = secret
                .strip_prefix("Bearer ")
                .filter(|token| !token.is_empty())
            {
                message = message.replace(token, "[redacted]");
            }
        }
    }
    message.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wait_observes_a_listener_added_after_the_last_job_event() {
        use hellas_channel::test_support::actors::{PROVIDER, ROOT};
        let host = crate::test_support::Host::builder().build().await;
        let root = tempfile::tempdir().unwrap();
        let home = hellas_private::StoreLocation::for_test(root.path());
        let core = Core::open(
            Options {
                discovery: false,
                endpoint: None,
                remote_control: Default::default(),
                request_timeouts: Default::default(),
                context: hellas_channel::test_support::context(),
                prover: None,
                chain: crate::test_support::chain_dir(
                    root.path(),
                    hellas_channel::test_support::network(),
                ),
                home,
                signer: Arc::new(PROVIDER.node_key()),
                transport: iroh::SecretKey::from_bytes(&[5; 32]),
                settlement: crate::test_support::signer(1),
                owner: Some(Arc::new(ROOT.passkey())),
                node: host.world.service.node().clone(),
                content: host.content.clone(),
            },
            Document::default(),
        )
        .await
        .unwrap();
        let mut waiting = Box::pin(core.wait());
        assert!(futures::poll!(&mut waiting).is_pending());
        core.jobs.change(|| {
            Some(Event::Revision {
                revision: Revision(1),
            })
        });
        assert!(futures::poll!(&mut waiting).is_pending());
        let listener = Arc::new(BoundListener {
            bound: Bound::Http {
                bind: "127.0.0.1:0".parse().unwrap(),
                address: "127.0.0.1:0".parse().unwrap(),
                socket: Mutex::new(None),
            },
            stop: tokio::sync::watch::channel(false).0,
            started: true.into(),
            failure: Default::default(),
        });
        let weak = Arc::downgrade(&listener);
        let (finished, finish) = tokio::sync::oneshot::channel();
        core.listeners.lock().unwrap().spawn(async move {
            let _ = finished.send(());
            ("late".into(), weak, Err("injected listener exit".into()))
        });
        core.listeners_changed.notify_one();
        finish.await.unwrap();
        assert!(
            matches!(futures::poll!(&mut waiting), std::task::Poll::Ready(Err(error)) if error.to_string() == "injected listener exit")
        );
        drop(waiting);
        core.shutdown().await.unwrap();
        host.world.service.shutdown().await.unwrap();
        host.content.close().await;
    }
}
