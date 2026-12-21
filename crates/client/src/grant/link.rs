//! Connection-bound authentication shared by both Work fundings.
use super::{ClientProfile, handshake};
use crate::{ClientError, ClientResult};
use commonware_runtime::Clock as _;
use hellas_wire::{
    ServiceMarker, StreamTransport as _, TransportContext, WireCode, WireStatus,
    iroh::IrohTransport,
};
use iroh::{Endpoint, EndpointAddr, EndpointId, TransportAddr};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

pub struct WorkLink {
    pub endpoint: Endpoint,
    provider: EndpointAddr,
    pub trust: crate::ProviderTrustAnchor,
    pub producer: std::sync::Mutex<Option<hellas_auth::PublicKey>>,
    // Open is authenticated once per exact connection and ALPN. Serialize dials
    // so concurrent callers cannot reuse a connection before its proof passes.
    setup_connection: tokio::sync::Mutex<Option<Session>>,
    work_connection: tokio::sync::Mutex<Option<Session>>,
    application: Option<(Arc<ClientProfile>, Arc<hellas_auth::ProducerSigningKey>)>,
    /// Times the Work authentication handshake and dates grant sessions.
    context: Arc<commonware_runtime::tokio::Context>,
}

/// A connection and the time its grant session expires, if it has one.
type Session = (iroh::endpoint::Connection, Option<SystemTime>);

struct PendingConnection(Option<iroh::endpoint::Connection>);
impl Drop for PendingConnection {
    fn drop(&mut self) {
        if let Some(connection) = &self.0 {
            connection.close(0u32.into(), b"Work authentication incomplete");
        }
    }
}

impl WorkLink {
    pub fn new(
        provider: EndpointId,
        addresses: Vec<SocketAddr>,
        endpoint: Endpoint,
        trust: crate::ProviderTrustAnchor,
        context: Arc<commonware_runtime::tokio::Context>,
    ) -> Self {
        Self {
            trust,
            producer: std::sync::Mutex::new(None),
            setup_connection: tokio::sync::Mutex::new(None),
            work_connection: tokio::sync::Mutex::new(None),
            application: None,
            context,
            endpoint,
            provider: EndpointAddr::from_parts(
                provider,
                addresses.into_iter().map(TransportAddr::Ip),
            ),
        }
    }

    pub fn with_application(
        mut self,
        application: Arc<ClientProfile>,
        signer: Arc<hellas_auth::ProducerSigningKey>,
    ) -> Self {
        self.application = Some((application, signer));
        self
    }

    pub fn require_producer(&self, key: hellas_auth::PublicKey) -> ClientResult<()> {
        let mut expected = self
            .producer
            .lock()
            .map_err(|_| ClientError::protocol("provider identity lock poisoned"))?;
        if expected.as_ref().is_some_and(|old| *old != key) {
            return Err(ClientError::protocol(
                "authenticated provider key differs from the pinned producer",
            ));
        }
        *expected = Some(key);
        Ok(())
    }

    pub async fn setup(&self) -> ClientResult<IrohTransport> {
        self.connect(
            hellas_rpc::services::work_setup::WorkSetup::ALPN.as_bytes(),
            None,
        )
        .await
        .map(|(transport, _)| transport)
    }

    /// A Work connection of a payment link, whose sessions do not expire.
    pub async fn work(&self) -> ClientResult<IrohTransport> {
        self.connect(hellas_rpc::services::work::Work::ALPN.as_bytes(), None)
            .await
            .map(|(transport, _)| transport)
    }

    /// A Work connection whose grant session lasts at least `need` from now,
    /// if a fresh one can; otherwise a fresh connection. Returns when its
    /// session expires.
    pub async fn work_for(
        &self,
        need: Duration,
    ) -> ClientResult<(IrohTransport, Option<SystemTime>)> {
        self.connect(
            hellas_rpc::services::work::Work::ALPN.as_bytes(),
            Some(need),
        )
        .await
    }

    async fn connect(
        &self,
        alpn: &[u8],
        need: Option<Duration>,
    ) -> ClientResult<(IrohTransport, Option<SystemTime>)> {
        let cache = if alpn == hellas_rpc::services::work::Work::ALPN.as_bytes() {
            &self.work_connection
        } else {
            &self.setup_connection
        };
        let mut cached = cache.lock().await;
        let now = self.context.current();
        let usable_until = need.map(|need| now + need);
        if let Some((connection, expires)) = cached.as_ref().filter(|(c, expires)| {
            c.close_reason().is_none()
                && expires.zip(usable_until).is_none_or(|(e, until)| e > until)
        }) {
            return Ok((IrohTransport::new(connection.clone()), *expires));
        }
        // A failed authentication never enters the cache. Reconnects repeat Open
        // and still have to match the producer pinned by the session.
        *cached = None;
        let connection = self
            .endpoint
            .connect(self.provider.clone(), alpn)
            .await
            .map_err(|source| {
                ClientError::source(
                    format!("cannot connect to provider {}", self.provider.id),
                    source,
                )
            })?;
        let mut pending = PendingConnection(Some(connection.clone()));
        let transport = IrohTransport::new(connection);
        let authenticated: ClientResult<Option<SystemTime>> = async {
            let trust = &self.trust;
            let producer = if alpn == hellas_rpc::services::work::Work::ALPN.as_bytes() {
                crate::confidential_open::<hellas_rpc::services::work::Open>(&transport, trust)
                    .await?
            } else {
                crate::confidential_open::<hellas_rpc::services::work_setup::Open>(
                    &transport, trust,
                )
                .await?
            };
            self.require_producer(producer)?;
            if alpn != hellas_rpc::services::work::Work::ALPN.as_bytes() {
                return Ok(None);
            }
            let lifetime = connect_work(
                &transport,
                self.application
                    .as_ref()
                    .map(|(profile, signer)| (profile.as_ref(), signer.as_ref())),
                &self.context,
            )
            .await
            .map_err(|error| ClientError::wire("Work handshake failed", error))?;
            // Measured from before the dial, so the session never outlasts it.
            Ok(lifetime.map(|lifetime| now + lifetime))
        }
        .await;
        let expires = authenticated?;
        *cached = Some((transport.connection().clone(), expires));
        pending.0 = None;
        Ok((transport, expires))
    }
}

/// How long the Work funding handshake may take.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const HANDSHAKE_EXPIRED: &str = "The Work handshake timed out.";
/// The first byte of a Work connection names its funding.
pub const PAYMENT: u8 = hellas_rpc::pb::work::FundingKind::Payment as u8;
pub const GRANT: u8 = hellas_rpc::pb::work::FundingKind::Grant as u8;

/// Name this connection's funding. A grant authenticates the application
/// credential bound to `identity`; a payment is acknowledged by the provider.
/// Returns the grant session's lifetime.
pub async fn connect_work(
    transport: &IrohTransport,
    application: Option<(&ClientProfile, &hellas_auth::ProducerSigningKey)>,
    context: &commonware_runtime::tokio::Context,
) -> Result<Option<Duration>, WireStatus> {
    let handshake = async {
        let (mut send, mut recv) = transport
            .connection()
            .open_bi()
            .await
            .map_err(|_| denied())?;
        if let Some((application, identity)) = application {
            send.write_all(&[GRANT]).await.map_err(|_| denied())?;
            send.write_all(&application.authorization.0)
                .await
                .map_err(|_| denied())?;
            handshake::connect(
                application.authority,
                binding(&transport.context(), application.authorization)?,
                &application.credential,
                hellas_authority::node::SessionKey::Node(identity),
                &mut recv,
                &mut send,
                handshake::Framing::Substream,
            )
            .await
            .map(|(lifetime, _)| Some(lifetime))
        } else {
            send.write_all(&[PAYMENT]).await.map_err(|_| denied())?;
            send.shutdown().await.map_err(|_| denied())?;
            if recv.read_u8().await.map_err(|_| denied())? != PAYMENT {
                return Err(denied());
            }
            eof(&mut recv).await.map(|()| None)
        }
    };
    handshake::bounded(
        handshake,
        context.sleep(HANDSHAKE_TIMEOUT),
        HANDSHAKE_EXPIRED,
    )
    .await
    .map_err(|s| handshake::iroh_failure(transport.connection(), s, HANDSHAKE_EXPIRED))
}

/// The application authentication binds the Work transport and the grant.
pub fn binding(
    context: &TransportContext,
    authorization: hellas_auth::authority::GrantId,
) -> Result<hellas_auth::Digest, WireStatus> {
    let transport = hellas_rpc::authentication::session_binding(
        context,
        hellas_rpc::services::work::Work::ALPN.as_bytes(),
    )
    .map_err(|_| denied())?;
    Ok(hellas_auth::hash_tuple(
        "hellas.work.application.v1",
        &[transport.as_bytes(), &authorization.0],
    ))
}
pub async fn eof(recv: &mut (impl tokio::io::AsyncRead + Unpin)) -> Result<(), WireStatus> {
    if recv.read(&mut [0]).await.map_err(|_| denied())? != 0 {
        return Err(denied());
    }
    Ok(())
}
pub fn denied() -> WireStatus {
    WireStatus::new(
        WireCode::PermissionDenied,
        "Work connection authentication failed",
    )
}
