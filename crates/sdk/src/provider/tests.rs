use crate::NodeIdentity;
use crate::daemon::testing::Daemon;
use hellas_private::StoreLocation;
use iroh::{Endpoint, endpoint::presets};
mod handshakes;
pub(crate) mod host;
pub(crate) mod node;
use super::*;
use bytes::Bytes;
use futures::StreamExt as _;
use hellas_rpc::pb::work::{StreamResultRequest, WorkStreamEvent};
use hellas_rpc::services::work::StreamResult;
use hellas_wire::Metadata;
use hellas_wire::mux::{MessagePipe, MuxConfig, MuxTransport, Role};
use tokio::sync::mpsc;

struct UnusedRoot;

impl RootProver for UnusedRoot {
    fn prove_statement<'a>(&'a self, _: &'a [u8]) -> hellas_attestation::RootProofFuture<'a> {
        Box::pin(async move { panic!("ALPN negotiation must not invoke attestation") })
    }

    fn prove_open_binding<'a>(
        &'a self,
        _: hellas_auth::Digest,
    ) -> hellas_attestation::RootProofFuture<'a> {
        Box::pin(async move { panic!("ALPN negotiation must not invoke attestation") })
    }
}

#[tokio::test]
async fn paid_provider_advertises_work_services_and_serves_no_chain_sync() {
    async {
        let fixture = crate::test_support::PaidFixture::new();
        let identity = NodeIdentity::from_secret_bytes([4; 32], [2; 32]).unwrap();
        let root = Arc::new(UnusedRoot);
        let provider = daemon(
            fixture.root.path(),
            0,
            identity.transport_key(),
            Some(root.clone()),
            Some(fixture.config.chain),
        )
        .await;
        assert_eq!(
            Arc::strong_count(&root),
            1,
            "software root must not stay online"
        );
        let client = Endpoint::builder(presets::Minimal)
            .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let addr = iroh::EndpointAddr::new(provider.node_id()).with_addrs(
            provider
                .bound_sockets()
                .into_iter()
                .filter(|addr| addr.is_ipv4())
                .map(|mut addr| {
                    addr.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
                    iroh::TransportAddr::Ip(addr)
                }),
        );
        assert!(
            client
                .connect(addr.clone(), b"unregistered-service")
                .await
                .is_err()
        );
        // A paid provider is no chain peer: it reads its channels by proof.
        assert!(
            client
                .connect(
                    addr.clone(),
                    hellas_rpc::services::chain_sync::ChainSync::ALPN.as_bytes()
                )
                .await
                .is_err()
        );
        for alpn in [
            hellas_rpc::services::node::Node::ALPN,
            hellas_rpc::services::work::Work::ALPN,
            hellas_rpc::services::work_setup::WorkSetup::ALPN,
        ] {
            let connection = client.connect(addr.clone(), alpn.as_bytes()).await.unwrap();
            connection.close(0u32.into(), b"tested");
        }
        client.close().await;
        provider.shutdown().await.unwrap();
    }
    .await;
}

struct Pipe(mpsc::UnboundedSender<Bytes>, mpsc::UnboundedReceiver<Bytes>);

impl MessagePipe for Pipe {
    type SendError = std::io::Error;
    type RecvError = std::io::Error;

    async fn send_message(&mut self, bytes: Bytes) -> Result<(), Self::SendError> {
        self.0
            .send(bytes)
            .map_err(|_| std::io::ErrorKind::BrokenPipe.into())
    }

    async fn recv_message(&mut self) -> Result<Option<Bytes>, Self::RecvError> {
        Ok(self.1.recv().await)
    }
}

/// Streams one event, and a second once released.
struct GatedStream(Arc<tokio::sync::Notify>);

impl Dispatcher<MuxTransport> for GatedStream {
    type Error = hellas_wire::TransportError;

    async fn dispatch(
        &self,
        inbound: hellas_wire::Inbound<hellas_wire::mux::MuxStream>,
    ) -> Result<(), Self::Error> {
        let release = self.0.clone();
        hellas_rpc::call::dispatch_server_streaming::<MuxTransport, StreamResult, _, _, _>(
            inbound,
            |_: StreamResultRequest| async move {
                Ok(hellas_rpc::call::ResponseStream::new(
                    async_stream::stream! {
                        yield Ok(WorkStreamEvent::default());
                        release.notified().await;
                        yield Ok(WorkStreamEvent::default());
                    },
                ))
            },
        )
        .await
    }
}

fn mux_pair() -> (MuxTransport, MuxTransport) {
    let (to_server, server_inbox) = mpsc::unbounded_channel();
    let (to_client, client_inbox) = mpsc::unbounded_channel();
    let client = MuxTransport::spawn::<8, _>(
        Role::Client,
        MuxConfig::default(),
        Pipe(to_server, client_inbox),
        TransportContext::default(),
    );
    let server = MuxTransport::spawn::<8, _>(
        Role::Server,
        MuxConfig::default(),
        Pipe(to_client, server_inbox),
        TransportContext::default(),
    );
    (client, server)
}

#[tokio::test]
async fn quiescing_finishes_an_active_response_before_closing_the_session() {
    let (client, server) = mux_pair();
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let release = Arc::new(tokio::sync::Notify::new());
    let stream = GatedStream(release.clone());
    let serving = tokio::spawn(async move {
        serve_loop(
            &hellas_channel::test_support::context(),
            Arc::new(server),
            stream,
            stopping,
            RPC_CONNECTION_IDLE_TIMEOUT,
            crate::provider::RESULT_SLOTS,
        )
        .await
    });
    let mut response = hellas_rpc::call::server_streaming::<_, StreamResult>(
        &client,
        StreamResultRequest::default(),
        Metadata::new(),
    )
    .await
    .unwrap();
    assert!(response.next().await.unwrap().is_ok());
    stop.send_replace(true);
    tokio::task::yield_now().await;
    assert!(!serving.is_finished(), "active delivery survives quiesce");
    release.notify_one();
    assert!(response.next().await.unwrap().is_ok());
    assert!(response.next().await.is_none());
    response.finish().unwrap();
    serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_connection_without_a_first_stream_is_reaped() {
    let (_client, server) = mux_pair();
    // An already-spent idle budget: no stream arrives before it.
    let error = serve_loop(
        &hellas_channel::test_support::context(),
        Arc::new(server),
        GatedStream(Default::default()),
        tokio::sync::watch::channel(false).1,
        Duration::ZERO,
        0,
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), WireCode::DeadlineExceeded);
}

async fn daemon(
    root: &std::path::Path,
    port: u16,
    transport: iroh::SecretKey,
    prover: Option<Arc<dyn RootProver>>,
    chain: Option<hellas_chain::chain_dir::ChainDir>,
) -> Daemon {
    use crate::daemon_config::{Document, Listener};
    use hellas_authority::work_store::grant::{NodeStore, NodeStoreError};
    let home = StoreLocation::for_test(root);
    let (enrollment, signer) = crate::test_identity::enrollment(transport.public());
    let now = hellas_channel::test_support::now();
    let opened = NodeStore::open(
        hellas_authority::test_support::lease(root),
        hellas_authority::model::grant::grant_network(),
        Some(enrollment.clone()),
        now,
    )
    .await;
    let store = match opened {
        Ok(store) => store,
        Err(NodeStoreError::Uninitialized) => crate::test_node::bootstrap_node(
            root,
            hellas_authority::model::grant::grant_network(),
            Some(enrollment.clone()),
            now,
        )
        .await
        .unwrap(),
        Err(error) => panic!("{error}"),
    };
    let node = hellas_authority::node::NodeCoordinator::new(
        store,
        hellas_channel::test_support::context(),
    );
    let signer = Arc::new(signer);
    Daemon::open(
        crate::daemon::Options {
            discovery: false,
            endpoint: None,
            remote_control: Default::default(),
            request_timeouts: Default::default(),
            context: hellas_channel::test_support::context(),
            prover,
            chain: chain.unwrap_or_else(|| {
                crate::test_support::chain_dir(root, hellas_channel::test_support::network())
            }),
            database: hellas_storage::home::HomeDatabase::at(&home),
            transport,
            settlement: hellas_kernel::Secp256k1Signer::from_secret_scalar(
                signer.to_secret_bytes(),
            )
            .unwrap(),
            signer,
            owner: None,
            node,
            content: hellas_authority::test_support::content_store(&root.join("content")).await,
        },
        Document {
            listeners: [(
                "work".into(),
                Listener::Iroh {
                    chain: None,
                    port,
                    backends: vec![],
                },
            )]
            .into(),
            ..Default::default()
        },
        Default::default(),
    )
    .await
}
