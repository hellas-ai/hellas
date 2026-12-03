//! Connection-owned HostControl. Hosts admit an authenticated carrier before
//! exposing RPC dispatch; every effect still checks current node authority.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use commonware_runtime::Clock as _;
use hellas_auth::{Digest, authority::*};
use hellas_authority::{
    node::{NodeCoordinator, SessionKey},
    work_store::grant::NodeStoreError,
};
use hellas_rpc::{
    authentication::session_binding,
    pb::host::*,
    protocol::value::{BoundedCborError, canonical_dag_cbor, decode_bounded, encode_bounded},
    services::host_control::{
        HostControl, HostControlClientImpl, HostControlHandler, HostControlServer,
    },
};
use hellas_wire::{
    Dispatcher, ServiceMarker, StreamTransport, WireCode, WireStatus, iroh::IrohTransport,
};
use iroh::endpoint::Connection;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, Weak},
    time::{Duration, SystemTime},
};
use tokio::sync::Semaphore;

use crate::application_handshake as handshake;
pub mod admin;
mod admission;
pub mod bootstrap;
mod content;
mod daemon;
pub use admission::RemoteControlAdmission;
pub mod profile;
const MAX_CONNECTIONS: usize = 16;
const MAX_COMMAND_BYTES: usize = 64 * 1024;
const HANDSHAKE_EXPIRED: &str = "The node control handshake timed out.";
const CHALLENGE_EXPIRED: &str = "The authentication challenge expired.";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// A node service, including nodes without a Work provider. Remote authentication
/// and authenticated sessions have separate capacity; neither grants permission.
#[derive(Clone)]
pub struct NodeControl {
    node: NodeCoordinator,
    work: Option<hellas_authority::grant_service::WorkAdministration>,
    core: Option<Weak<crate::daemon::Core>>,
    content: Option<hellas_store::content::DiskStore>,
    local_slots: Arc<Semaphore>,
    remote_capacity: Arc<RemoteCapacity>,
    remote_admission: RemoteControlAdmission,
}

struct RemoteCapacity {
    sessions: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    peers: Mutex<BTreeMap<iroh::EndpointId, Weak<Semaphore>>>,
}

impl NodeControl {
    pub fn new(node: NodeCoordinator) -> Self {
        Self {
            node,
            work: None,
            core: None,
            content: None,
            local_slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            remote_capacity: Arc::new(RemoteCapacity {
                sessions: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
                handshakes: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
                peers: Mutex::default(),
            }),
            remote_admission: RemoteControlAdmission::default(),
        }
    }

    /// The control service and daemon share the same authority writer.
    pub fn with_core(mut self, core: Arc<crate::daemon::Core>) -> Result<Self, WireStatus> {
        if !self.node.shares_writer(core.node()) {
            return Err(unsupported());
        }
        self.core = Some(Arc::downgrade(&core));
        Ok(self)
    }

    pub fn with_content_store(mut self, content: hellas_store::content::DiskStore) -> Self {
        self.content = Some(content);
        self
    }

    fn session(&self, session: AuthenticatedSession, binding: Digest) -> ControlSession {
        ControlSession {
            node: self.node.clone(),
            work: self.work.clone(),
            core: self.core.clone(),
            content: self.content.clone(),
            session: Arc::new(session),
            binding,
            failed: tokio::sync::watch::channel(None).0,
        }
    }

    /// Compose Work control and authentication from one writer, never two node handles.
    pub fn with_work(work: hellas_authority::grant_service::WorkAdministration) -> Self {
        let mut control = Self::new(work.node());
        control.work = Some(work);
        control
    }

    /// Enable only the explicitly admitted remote endpoints. The hosting endpoint
    /// must install this admission value as its handshake hook as well.
    pub fn with_remote_admission(mut self, admission: RemoteControlAdmission) -> Self {
        self.remote_admission = admission;
        self
    }

    /// Bind a private OS listener using independently provisioned TLS identity.
    /// The listener owns every connection task; await its shutdown before
    /// draining the node writer. Local capacity is independent of remote peers.
    pub fn bind_local(
        &self,
        path: impl AsRef<std::path::Path>,
        config: Arc<hellas_wire::tls::ServerConfig>,
    ) -> std::io::Result<hellas_wire::local::LocalControlServer> {
        let service = self.clone();
        hellas_wire::local::LocalControlServer::bind(path, move |stream| {
            let service = service.clone();
            let config = config.clone();
            async move {
                // Authentication refusals carry no user or credential details
                // into host logs. serve_tls owns the stream through shutdown.
                let _ = service.serve_tls(stream, config).await;
            }
        })
    }

    /// Own one negotiated HostControl connection through close. Cancellation,
    /// failed authentication and expiry close it and discard all session state.
    pub async fn serve_iroh(&self, connection: Connection) -> Result<(), WireStatus> {
        let _close = CloseConnection(Some(connection.clone()));
        if !self.remote_admission.allows(connection.remote_id()) {
            tracing::warn!("remote control transport admission refused");
            return Err(denied());
        }
        // Unauthenticated peers cannot occupy the authenticated session pool.
        // Each transport key gets at most two simultaneous credential attempts.
        let handshake_slot = self.remote_capacity.handshakes.try_acquire().map_err(|_| {
            tracing::warn!("remote control authentication capacity refused");
            WireStatus::new(WireCode::ResourceExhausted, "node control is at capacity")
        })?;
        let peer_slot = {
            let mut peers = self
                .remote_capacity
                .peers
                .lock()
                .map_err(|_| unavailable())?;
            peers.retain(|_, slots| slots.strong_count() > 0);
            let slots = peers
                .get(&connection.remote_id())
                .and_then(Weak::upgrade)
                .unwrap_or_else(|| {
                    let slots = Arc::new(Semaphore::new(2));
                    peers.insert(connection.remote_id(), Arc::downgrade(&slots));
                    slots
                });
            slots.try_acquire_owned().map_err(|_| {
                tracing::warn!("remote control per-peer authentication capacity refused");
                WireStatus::new(WireCode::ResourceExhausted, "node control is at capacity")
            })?
        };
        let transport = checked_transport(connection)?;
        let binding = binding(&transport)?;
        // The transport deadline bounds the exchange up to the challenge. The
        // response may wait on the owner approving a passkey, so the
        // challenge's own lifetime bounds it.
        let issuing = async {
            let (mut send, mut recv) = transport
                .connection()
                .accept_bi()
                .await
                .map_err(|_| denied())?;
            let issued = handshake::issue(&self.node, binding, &mut recv, &mut send).await?;
            Ok::<_, WireStatus>((send, recv, issued))
        };
        let (mut send, mut recv, issued) = handshake::bounded(
            issuing,
            self.node.context().sleep(HANDSHAKE_TIMEOUT),
            HANDSHAKE_EXPIRED,
        )
        .await
        .map_err(|s| handshake::iroh_failure(transport.connection(), s, HANDSHAKE_EXPIRED))
        .inspect_err(|status| tracing::warn!(%status, "remote control handshake failed"))?;
        let expires = issued.deadline();
        let authenticating = async {
            let session = handshake::complete(
                &self.node,
                issued,
                binding,
                &mut recv,
                handshake::Framing::Substream,
            )
            .await?;
            let slot = self.remote_capacity.sessions.try_acquire().map_err(|_| {
                tracing::warn!("remote control authenticated session capacity refused");
                WireStatus::new(WireCode::ResourceExhausted, "node control is at capacity")
            })?;
            handshake::acknowledge(&mut send, handshake::Framing::Substream).await?;
            Ok::<_, WireStatus>((session, slot))
        };
        let (session, _slot) = handshake::bounded(
            authenticating,
            self.node.context().sleep_until(expires),
            CHALLENGE_EXPIRED,
        )
        .await
        .map_err(|s| handshake::iroh_failure(transport.connection(), s, CHALLENGE_EXPIRED))
        .inspect_err(|status| tracing::warn!(%status, "remote control handshake failed"))?;
        drop(peer_slot);
        drop(handshake_slot);
        tracing::info!("remote control application session admitted");
        serve(transport, self.session(session, binding)).await
    }

    /// Host an admitted native byte stream with caller-configured TLS trust.
    /// TLS and application authentication finish before the mux starts receiving.
    pub async fn serve_tls<S>(
        &self,
        stream: S,
        config: Arc<hellas_wire::tls::ServerConfig>,
    ) -> Result<(), WireStatus>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let _slot = self.local_slots.try_acquire().map_err(|_| {
            WireStatus::new(WireCode::ResourceExhausted, "node control is at capacity")
        })?;
        // As for iroh: the transport deadline ends at the challenge, the
        // challenge's lifetime bounds the response.
        let issuing = async {
            let (stream, context) =
                hellas_wire::tls::accept(stream, config, HostControl::ALPN.as_bytes())
                    .await
                    .map_err(|_| denied())?;
            let binding =
                session_binding(&context, HostControl::ALPN.as_bytes()).map_err(|_| denied())?;
            let (mut recv, mut send) = tokio::io::split(stream);
            let issued = handshake::issue(&self.node, binding, &mut recv, &mut send).await?;
            Ok::<_, WireStatus>((recv, send, context, binding, issued))
        };
        let (mut recv, mut send, context, binding, issued) = handshake::bounded(
            issuing,
            self.node.context().sleep(HANDSHAKE_TIMEOUT),
            HANDSHAKE_EXPIRED,
        )
        .await?;
        let expires = issued.deadline();
        let authenticating = async {
            let session = handshake::complete(
                &self.node,
                issued,
                binding,
                &mut recv,
                handshake::Framing::ByteStream,
            )
            .await?;
            handshake::acknowledge(&mut send, handshake::Framing::ByteStream).await?;
            Ok::<_, WireStatus>(session)
        };
        let session = handshake::bounded(
            authenticating,
            self.node.context().sleep_until(expires),
            CHALLENGE_EXPIRED,
        )
        .await?;
        let transport = hellas_wire::local::transport(
            recv.unsplit(send),
            hellas_wire::mux::Role::Server,
            context,
        )
        .map_err(|_| unavailable())?;
        serve(transport, self.session(session, binding)).await
    }
}

/// Connect to a native socket/pipe with explicit server trust and an application
/// credential. Same-UID admission is never substituted for either proof.
/// The handshake deadline on `context` bounds each exchange with the host,
/// not the proof: a passkey proof waits on a person, and the caller bounds
/// that wait.
pub async fn connect_local(
    context: &commonware_runtime::tokio::Context,
    path: impl AsRef<std::path::Path>,
    config: Arc<hellas_wire::tls::ClientConfig>,
    server: hellas_wire::tls::ServerName<'static>,
    authority: AuthorityId,
    credential: &CredentialSecret,
    key: SessionKey<'_>,
) -> Result<
    (
        HostControlClientImpl<hellas_wire::mux::MuxTransport>,
        SessionChallenge,
    ),
    WireStatus,
> {
    let started = context.current();
    let connecting = async {
        let stream = hellas_wire::local::connect_stream(path)
            .await
            .map_err(|_| unavailable())?;
        challenge_tls(stream, config, server).await
    };
    let mut challenged = handshake::bounded(
        connecting,
        context.sleep(HANDSHAKE_TIMEOUT),
        HANDSHAKE_EXPIRED,
    )
    .await?;
    let proof = challenged
        .exchange
        .prove(authority, credential.id(), key)
        .await?;
    challenged.exchange.live(started, context.current())?;
    handshake::bounded(
        challenged.exchange.respond(credential, &proof),
        context.sleep(HANDSHAKE_TIMEOUT),
        HANDSHAKE_EXPIRED,
    )
    .await?;
    challenged.into_client()
}

/// Authenticate a connection dialed to the caller's independently trusted server
/// identity. Neither authority nor transport binding is learned from the challenge.
/// Reconnect after expiry or any handshake failure; this function never retries.
/// Keep the returned transport with its client; no credential is retained in it.
/// As for [`connect_local`], the handshake deadline on `context` bounds each
/// exchange with the host and the caller bounds the proof.
pub async fn connect_iroh(
    context: &commonware_runtime::tokio::Context,
    connection: Connection,
    authority: AuthorityId,
    credential: &CredentialSecret,
    key: SessionKey<'_>,
) -> Result<(HostControlClientImpl<IrohTransport>, SessionChallenge), WireStatus> {
    let mut close = CloseConnection(Some(connection.clone()));
    let transport = checked_transport(connection)?;
    let binding = binding(&transport)?;
    let started = context.current();
    let challenging = async {
        let (send, recv) = transport
            .connection()
            .open_bi()
            .await
            .map_err(|_| denied())?;
        handshake::challenge(binding, recv, send, handshake::Framing::Substream).await
    };
    let mut challenged = handshake::bounded(
        challenging,
        context.sleep(HANDSHAKE_TIMEOUT),
        HANDSHAKE_EXPIRED,
    )
    .await
    .map_err(|s| handshake::iroh_failure(transport.connection(), s, HANDSHAKE_EXPIRED))?;
    let proof = challenged.prove(authority, credential.id(), key).await?;
    challenged.live(started, context.current())?;
    handshake::bounded(
        challenged.respond(credential, &proof),
        context.sleep(HANDSHAKE_TIMEOUT),
        HANDSHAKE_EXPIRED,
    )
    .await
    .map_err(|s| handshake::iroh_failure(transport.connection(), s, HANDSHAKE_EXPIRED))?;
    let (_, _, challenge) = challenged.into_parts();
    close.0 = None;
    Ok((HostControlClientImpl::new(transport), challenge))
}

/// Connect local TLS before sending any application credential. The supplied trust
/// store, server name and authority must be independently configured by the caller.
/// Unbounded: the caller bounds the exchanges with the host.
pub async fn connect_tls<S>(
    stream: S,
    config: Arc<hellas_wire::tls::ClientConfig>,
    server: hellas_wire::tls::ServerName<'static>,
    authority: AuthorityId,
    credential: &CredentialSecret,
    key: SessionKey<'_>,
) -> Result<
    (
        HostControlClientImpl<hellas_wire::mux::MuxTransport>,
        SessionChallenge,
    ),
    WireStatus,
>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut challenged = challenge_tls(stream, config, server).await?;
    let proof = challenged
        .exchange
        .prove(authority, credential.id(), key)
        .await?;
    challenged.exchange.respond(credential, &proof).await?;
    challenged.into_client()
}

/// A local TLS connection holding the host's challenge.
struct TlsChallenge<R, W> {
    exchange: handshake::Challenged<R, W>,
    context: hellas_wire::TransportContext,
}

async fn challenge_tls<S>(
    stream: S,
    config: Arc<hellas_wire::tls::ClientConfig>,
    server: hellas_wire::tls::ServerName<'static>,
) -> Result<
    TlsChallenge<
        impl tokio::io::AsyncRead + Unpin + Send + 'static,
        impl tokio::io::AsyncWrite + Unpin + Send + 'static,
    >,
    WireStatus,
>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (stream, context) =
        hellas_wire::tls::connect(stream, config, server, HostControl::ALPN.as_bytes())
            .await
            .map_err(|_| denied())?;
    let binding = session_binding(&context, HostControl::ALPN.as_bytes()).map_err(|_| denied())?;
    let (recv, send) = tokio::io::split(stream);
    let exchange =
        handshake::challenge(binding, recv, send, handshake::Framing::ByteStream).await?;
    Ok(TlsChallenge { exchange, context })
}

impl<R, W> TlsChallenge<R, W>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    fn into_client(
        self,
    ) -> Result<
        (
            HostControlClientImpl<hellas_wire::mux::MuxTransport>,
            SessionChallenge,
        ),
        WireStatus,
    > {
        let (recv, send, challenge) = self.exchange.into_parts();
        let transport = hellas_wire::local::transport(
            tokio::io::join(recv, send),
            hellas_wire::mux::Role::Client,
            self.context,
        )
        .map_err(|_| unavailable())?;
        Ok((HostControlClientImpl::new(transport), challenge))
    }
}

/// Serves an authenticated session until it fails, idles or reaches its expiry
/// on the node's clock.
async fn serve<T>(transport: T, server: ControlSession) -> Result<(), WireStatus>
where
    T: StreamTransport + Send + Sync + 'static,
    T::Stream: Send,
    <T::Stream as hellas_wire::Stream>::SendHalf: 'static,
    <T::Stream as hellas_wire::Stream>::RecvHalf: 'static,
{
    let (_quiesce, quiescing) = tokio::sync::watch::channel(false);
    let mut failed = server.failed.subscribe();
    let context = server.node.context();
    let expired = context.sleep_until(SystemTime::from(server.session.expires()));
    tokio::select! {
        biased;
        failure = failed.wait_for(Option::is_some) => {
            Err(failure.ok().and_then(|status| status.clone()).unwrap_or_else(denied))
        }
        () = expired => Err(WireStatus::deadline_exceeded("The node control session expired.")),
        result = crate::provider::serve_loop(
            &context,
            Arc::new(transport),
            server,
            quiescing,
            IDLE_TIMEOUT,
        ) => result,
    }
}

fn checked_transport(connection: Connection) -> Result<IrohTransport, WireStatus> {
    if connection.alpn() != HostControl::ALPN.as_bytes() {
        return Err(denied());
    }
    Ok(IrohTransport::new(connection))
}
fn binding(transport: &IrohTransport) -> Result<Digest, WireStatus> {
    session_binding(&transport.context(), HostControl::ALPN.as_bytes()).map_err(|_| denied())
}

struct CloseConnection(Option<Connection>);
impl Drop for CloseConnection {
    fn drop(&mut self) {
        if let Some(connection) = &self.0 {
            connection.close(0u32.into(), b"node control closed");
        }
    }
}

#[derive(Clone)]
struct ControlSession {
    node: NodeCoordinator,
    work: Option<hellas_authority::grant_service::WorkAdministration>,
    core: Option<Weak<crate::daemon::Core>>,
    content: Option<hellas_store::content::DiskStore>,
    session: Arc<AuthenticatedSession>,
    binding: Digest,
    failed: tokio::sync::watch::Sender<Option<WireStatus>>,
}
impl ControlSession {
    async fn caller(&self) -> Result<&AuthenticatedCaller, WireStatus> {
        self.node
            .session_caller(&self.session, self.binding)
            .await
            .map_err(node_error)
    }
}

#[allow(refining_impl_trait)]
impl HostControlHandler for ControlSession {
    async fn configure(&self, request: ConfigureRequest) -> Result<ConfigureResponse, WireStatus> {
        self.configure_daemon(request).await
    }
    async fn watch(
        &self,
        request: WatchRequest,
    ) -> Result<hellas_rpc::call::ResponseStream<WatchResponse>, WireStatus> {
        self.watch_daemon(request).await
    }
    async fn cancel_job(&self, request: CancelJobRequest) -> Result<CancelJobResponse, WireStatus> {
        self.cancel_daemon_job(request).await
    }

    async fn inspect_authority(
        &self,
        request: InspectAuthorityRequest,
    ) -> Result<InspectAuthorityResponse, WireStatus> {
        let caller = self.caller().await?;
        let query = decode_bounded(&request.query, MAX_COMMAND_BYTES).map_err(|_| invalid())?;
        let reply = self
            .node
            .inspect(caller, grant_id(&request.authorization)?, query)
            .await
            .map_err(node_error)?;
        Ok(InspectAuthorityResponse {
            reply: encode_bounded(
                &reply,
                hellas_authority::model::grant::admin::MAX_ADMIN_BYTES,
            )
            .map_err(|_| {
                WireStatus::new(WireCode::ResourceExhausted, "authority reply exceeds limit")
            })?,
        })
    }

    async fn get_host_status(
        &self,
        request: GetHostStatusRequest,
    ) -> Result<HostStatus, WireStatus> {
        let caller = self.caller().await?;
        self.node
            .host_action(
                caller,
                grant_id(&request.authorization)?,
                hellas_authority::node::HOST_STATUS,
                |status| self.status_reply(status),
            )
            .await
            .map_err(node_error)?
    }

    async fn grant_control(
        &self,
        request: GrantControlRequest,
    ) -> Result<GrantControlResponse, WireStatus> {
        let caller = self.caller().await?;
        let command: GrantCommand =
            decode_bounded(&request.command, MAX_COMMAND_BYTES).map_err(|_| invalid())?;
        let record = self.node.grant(caller, command).await.map_err(node_error)?;
        Ok(GrantControlResponse {
            reply: canonical_dag_cbor(&record).map_err(|_| unavailable())?,
        })
    }

    async fn work_control(
        &self,
        request: WorkControlRequest,
    ) -> Result<WorkControlResponse, WireStatus> {
        let caller = self.caller().await?;
        if request.command.len() > MAX_COMMAND_BYTES {
            return Err(invalid());
        }
        let core = self.core.as_ref().and_then(Weak::upgrade);
        let work = match &core {
            Some(core) => core.administration(),
            None => self.work.clone(),
        }
        .ok_or_else(unsupported)?;
        let command = decode_bounded(&request.command, MAX_COMMAND_BYTES).map_err(|_| invalid())?;
        let result = work
            .execute(caller, grant_id(&request.authorization)?, command)
            .await
            .map_err(node_error)?;
        // The authority checked the right; the daemon's channel clock closes.
        if let hellas_authority::model::grant::admin::WorkControlReply::CloseRequested { channel } =
            &result
            && !core.ok_or_else(unsupported)?.close_channel(*channel).await
        {
            return Err(WireStatus::new(
                WireCode::NotFound,
                "no running paid-work clock drives this channel",
            ));
        }
        let reply = encode_bounded(
            &result,
            hellas_authority::model::grant::admin::MAX_ADMIN_BYTES,
        )
        .map_err(|error| match error {
            BoundedCborError::OutputLimit => {
                WireStatus::new(WireCode::ResourceExhausted, "Work reply exceeds limit")
            }
            _ => unavailable(),
        })?;
        Ok(WorkControlResponse { reply })
    }

    async fn issue_credential(
        &self,
        request: IssueCredentialRequest,
    ) -> Result<IssueCredentialResponse, WireStatus> {
        let caller = self.caller().await?;
        let credential =
            decode_bounded(&request.credential, MAX_COMMAND_BYTES).map_err(|_| invalid())?;
        let record = self
            .node
            .issue_credential(caller, grant_id(&request.authorization)?, credential)
            .await
            .map_err(node_error)?;
        Ok(IssueCredentialResponse {
            record: canonical_dag_cbor(&record).map_err(|_| unavailable())?,
        })
    }

    async fn revoke_credential(
        &self,
        request: RevokeCredentialRequest,
    ) -> Result<RevokeCredentialResponse, WireStatus> {
        let caller = self.caller().await?;
        let id = CredentialId::try_from(request.credential_id.as_slice()).map_err(|_| invalid())?;
        let record = self
            .node
            .revoke_credential(
                caller,
                grant_id(&request.authorization)?,
                id,
                Revision(request.expected_revision),
            )
            .await
            .map_err(node_error)?;
        Ok(RevokeCredentialResponse {
            record: canonical_dag_cbor(&record).map_err(|_| unavailable())?,
        })
    }

    async fn bind_provider(
        &self,
        request: BindProviderRequest,
    ) -> Result<BindProviderResponse, WireStatus> {
        use hellas_authority::model::grant::records::{GrantError, MAX_ENROLLMENT_BYTES};
        let caller = self.caller().await?;
        if request.enrollment.len() > MAX_ENROLLMENT_BYTES {
            return Err(invalid());
        }
        let provider =
            hellas_rpc::ProviderEnrollmentBundle::from_canonical_bytes(&request.enrollment)
                .map_err(|_| invalid())?;
        let genesis = self
            .node
            .bind_provider(caller, grant_id(&request.authorization)?, provider)
            .await
            .map_err(|error| match error {
                NodeStoreError::Grant(
                    GrantError::Malformed
                    | GrantError::UnsupportedKey
                    | GrantError::UnsupportedRoot
                    | GrantError::Signature,
                ) => invalid(),
                NodeStoreError::ProviderBound => {
                    WireStatus::new(WireCode::FailedPrecondition, "provider already bound")
                }
                error => node_error(error),
            })?;
        Ok(BindProviderResponse {
            provider_genesis: genesis.as_bytes().to_vec(),
        })
    }
}

impl ControlSession {
    fn status_reply(
        &self,
        status: hellas_authority::node::NodeStatus,
    ) -> Result<HostStatus, WireStatus> {
        let reply = HostStatus {
            version: env!("CARGO_PKG_VERSION").into(),
            authority: status.authority.0.as_bytes().to_vec(),
            authority_revision: status.authority_revision.0,
            generation: status.generation,
            identity: status.provider.as_ref().map(identity_status).transpose()?,
            machine: status.machine.map(capacity).transpose()?,
        };
        Ok(reply)
    }
}

fn identity_status(
    enrollment: &hellas_rpc::ProviderEnrollmentBundle,
) -> Result<IdentityStatus, WireStatus> {
    let node = hellas_authority::model::grant::records::grant_transport(enrollment)
        .ok()
        .and_then(|key| iroh::EndpointId::from_bytes(&key).ok())
        .ok_or_else(unavailable)?;
    Ok(IdentityStatus {
        producer_id: hex::encode(
            hellas_auth::ProducerId::from_public_key(
                &enrollment.genesis.statement.producer_public_key,
            )
            .as_bytes(),
        ),
        caller_public_key: hex::encode(enrollment.genesis.statement.producer_public_key.bytes()),
        node_id: node.to_string(),
        attestation: match enrollment.genesis.statement.root_kind {
            hellas_rpc::RootKind::Software => AttestationState::Software,
            hellas_rpc::RootKind::SecureEnclave => AttestationState::AppleAppAttest,
        } as i32,
        detail: String::new(),
    })
}

fn grant_id(bytes: &[u8]) -> Result<GrantId, WireStatus> {
    GrantId::try_from(bytes).map_err(|_| invalid())
}
fn node_error(error: NodeStoreError) -> WireStatus {
    match error {
        // Auth and Work check target authority before comparing revisions.
        // Keep other target-dependent failures indistinguishable.
        NodeStoreError::Authority(AuthorityError::Revision) => WireStatus::new(
            WireCode::FailedPrecondition,
            "stale revision; inspect current metadata before retrying",
        ),
        NodeStoreError::Authority(AuthorityError::Invalid) => invalid(),
        NodeStoreError::Grant(hellas_authority::model::grant::records::GrantError::Revision(_)) => {
            WireStatus::new(
                WireCode::FailedPrecondition,
                "stale Work revision; inspect current metadata before retrying",
            )
        }
        NodeStoreError::Grant(hellas_authority::model::grant::records::GrantError::Limits) => {
            invalid()
        }
        NodeStoreError::Authority(_) => denied(),
        NodeStoreError::MissingMachine => unsupported(),
        _ => unavailable(),
    }
}
fn denied() -> WireStatus {
    WireStatus::new(
        WireCode::PermissionDenied,
        "node control authentication or authorization failed",
    )
}
fn invalid() -> WireStatus {
    WireStatus::new(WireCode::InvalidArgument, "invalid node control request")
}
fn capacity(value: hellas_authority::node::MachineCapacity) -> Result<MachineCapacity, WireStatus> {
    Ok(MachineCapacity {
        revision: value.revision.0,
        max_in_flight: u32::from(value.max_in_flight.get()),
        limits: canonical_dag_cbor(&value.limits).map_err(|_| unavailable())?,
    })
}

fn unavailable() -> WireStatus {
    WireStatus::new(WireCode::Unavailable, "node control is unavailable")
}
fn unsupported() -> WireStatus {
    WireStatus::new(
        WireCode::Unimplemented,
        "operation is not mounted on this node",
    )
}

#[cfg(test)]
mod tests;
