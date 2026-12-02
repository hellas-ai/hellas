//! Connection-bound authentication shared by both Work fundings.
use crate::node_control::profile::ClientProfile;
use commonware_runtime::Clock as _;
use hellas_client::{ClientError, ClientResult};
use hellas_wire::{ServiceMarker, iroh::IrohTransport};
use iroh::{Endpoint, EndpointAddr, EndpointId, TransportAddr};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

pub(crate) struct WorkLink {
    pub(crate) endpoint: Endpoint,
    provider: EndpointAddr,
    pub(crate) trust: hellas_client::ProviderTrustAnchor,
    pub(crate) producer: std::sync::Mutex<Option<hellas_auth::PublicKey>>,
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
    pub(crate) fn new(
        provider: EndpointId,
        addresses: Vec<SocketAddr>,
        endpoint: Endpoint,
        trust: hellas_client::ProviderTrustAnchor,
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

    pub(crate) fn with_application(
        mut self,
        application: Arc<ClientProfile>,
        signer: Arc<hellas_auth::ProducerSigningKey>,
    ) -> Self {
        self.application = Some((application, signer));
        self
    }

    pub(crate) fn require_producer(&self, key: hellas_auth::PublicKey) -> ClientResult<()> {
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

    pub(crate) async fn setup(&self) -> ClientResult<IrohTransport> {
        self.connect(
            hellas_rpc::services::work_setup::WorkSetup::ALPN.as_bytes(),
            None,
        )
        .await
        .map(|(transport, _)| transport)
    }

    /// A Work connection of a payment link, whose sessions do not expire.
    pub(crate) async fn work(&self) -> ClientResult<IrohTransport> {
        self.connect(hellas_rpc::services::work::Work::ALPN.as_bytes(), None)
            .await
            .map(|(transport, _)| transport)
    }

    /// A Work connection whose grant session lasts at least `need` from now,
    /// if a fresh one can; otherwise a fresh connection. Returns when its
    /// session expires.
    pub(crate) async fn work_for(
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
                hellas_client::confidential_open::<hellas_rpc::services::work::Open>(
                    &transport, trust,
                )
                .await?
            } else {
                hellas_client::confidential_open::<hellas_rpc::services::work_setup::Open>(
                    &transport, trust,
                )
                .await?
            };
            self.require_producer(producer)?;
            if alpn != hellas_rpc::services::work::Work::ALPN.as_bytes() {
                return Ok(None);
            }
            let lifetime = crate::work_router::connect_work(
                &transport,
                self.application
                    .as_ref()
                    .map(|(profile, signer)| (profile.as_ref(), signer.as_ref())),
                &self.context,
            )
            .await
            .map_err(|error| ClientError::wire("Work authentication failed", error))?;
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
