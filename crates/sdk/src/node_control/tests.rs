use super::*;
mod admission;
mod authentication;
mod authenticator;
mod daemon;
mod local;
mod remote;
mod sessions;
use crate::test_support::{bound_addr, loopback};
use hellas_authority::{
    node::{HOST_STATUS, host_resource},
    work_store::grant::NodeStore,
};
use hellas_channel::test_support::context;
use hellas_rpc::authentication::{decode_challenge, encode_response};
use hellas_rpc::protocol::value::decode_dag_cbor;
use iroh::{
    Endpoint, SecretKey,
    endpoint::{RecvStream, SendStream, presets},
};
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use {
    hellas_authority::test_support::ids::ROOT_GRANT, hellas_channel::test_support::Actor,
    hellas_channel::test_support::actors::OPERATOR, hellas_channel::test_support::actors::ROOT,
};

fn authority() -> AuthorityId {
    hellas_authority::test_support::authority()
}
fn scope(actor: Actor) -> GrantSpec {
    let authority = authority();
    hellas_authority::test_support::common_node::admin_spec(
        authority,
        actor.principal(),
        &[
            (HOST_STATUS, host_resource(authority)),
            (
                hellas_authority::node::HOST_CONFIGURE,
                host_resource(authority),
            ),
            (
                hellas_authority::node::HOST_PROVIDER_BIND,
                host_resource(authority),
            ),
            (
                hellas_authority::node::GATEWAY_INVOKE,
                host_resource(authority),
            ),
        ],
        (UnixMillis(1000), UnixMillis(u64::MAX)),
        (1_000_000, 8),
        &[],
    )
}
struct Fixture {
    directory: tempfile::TempDir,
    content: hellas_store::content::DiskStore,
    node: NodeCoordinator,
    service: NodeControl,
    secret: CredentialSecret,
}
async fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let world = hellas_authority::test_support::Node::bootstrap(directory.path())
        .with_provider(crate::test_support::provider_enrollment())
        .build()
        .await;
    let secret = world.secret(ROOT);
    let secret = CredentialSecret::from_parts(secret.id(), *secret.expose_secret());
    let content = world.content;
    let node = NodeCoordinator::new(world.store, hellas_channel::test_support::context());
    Fixture {
        service: NodeControl::new(node.clone())
            .with_content_store(content.clone())
            .with_remote_admission(
                RemoteControlAdmission::new(vec![SecretKey::from_bytes(&[62; 32]).public()])
                    .unwrap(),
            ),
        directory,
        content,
        node,
        secret,
    }
}
async fn pair() -> (Endpoint, Endpoint, Connection, Connection) {
    let alpns = vec![HostControl::ALPN.as_bytes().to_vec()];
    let server = loopback(SecretKey::from_bytes(&[61; 32]), alpns).await;
    let client = loopback(SecretKey::from_bytes(&[62; 32]), vec![]).await;
    let (outgoing, incoming) = dial(&client, &server).await;
    (client, server, outgoing, incoming)
}
/// Both ends of one new control connection.
async fn dial(client: &Endpoint, server: &Endpoint) -> (Connection, Connection) {
    let (outgoing, incoming) = tokio::join!(
        client.connect(bound_addr(server), HostControl::ALPN.as_bytes()),
        async { server.accept().await.unwrap().accept().unwrap().await }
    );
    (outgoing.unwrap(), incoming.unwrap())
}
fn serve(
    service: &NodeControl,
    connection: Connection,
) -> tokio::task::JoinHandle<Result<(), WireStatus>> {
    let service = service.clone();
    tokio::spawn(async move { service.serve_iroh(connection).await })
}

fn read_request(grant: GrantId) -> GetHostStatusRequest {
    GetHostStatusRequest {
        authorization: grant.0.to_vec(),
    }
}
async fn rejected(task: tokio::task::JoinHandle<Result<(), WireStatus>>) {
    let error = task.await.unwrap().unwrap_err();
    assert_eq!(error.code, WireCode::PermissionDenied);
}

fn tls_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let server = hellas_client::grant::profile::server_tls(
        cert.cert.der().clone(),
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
    )
    .unwrap();
    let (client, name) =
        hellas_client::grant::profile::local_trust(cert.cert.der().clone(), "localhost".into())
            .unwrap();
    assert_eq!(
        name,
        rustls::pki_types::ServerName::try_from("localhost").unwrap()
    );
    (server, client)
}
fn tls_configs_with_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let crypto = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(crypto.clone())
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(crypto)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    server.alpn_protocols = vec![HostControl::ALPN.as_bytes().to_vec()];
    client.alpn_protocols = server.alpn_protocols.clone();
    (Arc::new(server), Arc::new(client))
}
