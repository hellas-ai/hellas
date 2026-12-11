//! One-shot owner bootstrap on the normal, independently pinned node transport.
//! The pairing secret is delivered through the authenticated machine console.
use super::*;
use hellas_authority::work_store::grant::{NodeStore, PreparedBootstrap};
use hellas_private::StoreLocation;
use hellas_rpc::ProviderEnrollmentBundle;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

const VERSION: u8 = 4;
const HANDSHAKE_EXPIRED: &str = "The owner pairing handshake timed out.";
const MAX_BOOTSTRAP_BYTES: usize = 64 * 1024;
const MAX_PAIRING_ATTEMPTS: usize = 8;
const MAX_HANDSHAKES: usize = 16;
pub const PAIRING_LIFETIME: Duration = Duration::from_secs(15 * 60);
/// The one line a node prints and its owner pastes into `hellas pair`.
const INVITE_PREFIX: &str = "hellas-invite:";

fn pairing_expired() -> WireStatus {
    WireStatus::deadline_exceeded("The owner pairing invitation expired.")
}

/// Public pin and one-use pairing material. Obtain this whole document through
/// the provider's authenticated console, never through an untrusted lookup.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invitation {
    pub node: iroh::EndpointId,
    pub addresses: Vec<SocketAddr>,
    pub pairing: [u8; 32],
    pub expires: UnixMillis,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    pairing: [u8; 32],
    root: GrantId,
    approval: PreparedBootstrap,
}

impl Invitation {
    /// `hellas-invite:` followed by the base64url JSON invitation.
    pub fn encode(&self) -> serde_json::Result<String> {
        use base64::Engine as _;
        let json = serde_json::to_vec(self)?;
        Ok(format!(
            "{INVITE_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
        ))
    }

    pub fn decode(text: &str) -> std::io::Result<Self> {
        use base64::Engine as _;
        let invalid =
            || std::io::Error::new(std::io::ErrorKind::InvalidData, "not a hellas invite");
        let encoded = text
            .trim()
            .strip_prefix(INVITE_PREFIX)
            .ok_or_else(invalid)?;
        let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| invalid())?;
        serde_json::from_slice(&json).map_err(|_| invalid())
    }

    pub fn create(endpoint: &iroh::Endpoint, now: UnixMillis) -> Result<Self, WireStatus> {
        use rand::Rng;
        let mut pairing = [0; 32];
        rand::rng().fill_bytes(&mut pairing);
        Ok(Self {
            node: endpoint.id(),
            addresses: endpoint.addr().ip_addrs().copied().collect(),
            pairing,
            expires: UnixMillis(
                now.0
                    .checked_add(PAIRING_LIFETIME.as_millis() as u64)
                    .ok_or_else(invalid)?,
            ),
        })
    }
}

/// The caller transfers the already-bound normal node endpoint into the daemon
/// after success, preserving its pin and direct addresses without rebinding.
/// The store itself decides whether initialization is allowed; no receipt file
/// can reset an existing authority. Accepted writes finish despite disconnection.
/// The owner may pair long after the invitation was printed, so the store
/// initializes at the time of the owner's request, read from `context`.
/// Pairing ends at the invitation's expiry on `context`'s clock.
pub async fn accept(
    endpoint: &iroh::Endpoint,
    invitation: &Invitation,
    directory: &StoreLocation,
    network: hellas_kernel::NetworkId,
    provider: Option<ProviderEnrollmentBundle>,
    context: &commonware_runtime::tokio::Context,
) -> Result<NodeStore, WireStatus> {
    let now = UnixMillis::from(context.current());
    if now >= invitation.expires {
        return Err(pairing_expired());
    }
    if invitation.expires.0 - now.0 > PAIRING_LIFETIME.as_millis() as u64
        || endpoint.id() != invitation.node
    {
        return Err(denied());
    }
    endpoint.set_alpns(vec![HostControl::ALPN.as_bytes().to_vec()]);
    let expired = context.sleep_until(SystemTime::from(invitation.expires));
    tokio::pin!(expired);
    let mut attempts = 0;
    let slots = hellas_wire::admission::ConnectionSlots::new(MAX_HANDSHAKES, 2, 8);
    let mut pending = tokio::task::JoinSet::new();
    while attempts < MAX_PAIRING_ATTEMPTS {
        let result = tokio::select! {
            () = &mut expired => return Err(pairing_expired()),
            incoming = endpoint.accept() => {
                let incoming = incoming.ok_or_else(unavailable)?;
                if pending.len() >= MAX_HANDSHAKES {
                    tracing::warn!("owner bootstrap pending capacity refused");
                    incoming.refuse();
                    continue;
                }
                let Some(permits) = slots.try_acquire(crate::transport_admission::source_ip(incoming.remote_addr())) else {
                    tracing::warn!("owner bootstrap connection capacity refused");
                    incoming.refuse();
                    continue;
                };
                // Pairing expiry returns and drops every pending handshake.
                let handshake_expired = context.sleep(HANDSHAKE_TIMEOUT);
                pending.spawn(async move {
                    let _permits = permits;
                    let receiving = async {
                        let connection = incoming.accept().map_err(|_| denied())?
                            .await.map_err(|_| denied())?;
                        let close = CloseConnection(Some(connection.clone()));
                        if connection.alpn() != HostControl::ALPN.as_bytes() {
                            return Err(denied());
                        }
                        let (mut send, mut recv) = connection.accept_bi().await.map_err(|_| denied())?;
                        if recv.read_u8().await.map_err(|_| denied())? != VERSION {
                            return Err(denied());
                        }
                        let length = recv.read_u32().await.map_err(|_| denied())? as usize;
                        if length == 0 || length > MAX_BOOTSTRAP_BYTES { return Err(invalid()); }
                        let mut bytes = Zeroizing::new(vec![0; length]);
                        recv.read_exact(&mut bytes).await.map_err(|_| denied())?;
                        let request: Request = decode_bounded(&bytes, MAX_BOOTSTRAP_BYTES)
                            .map_err(|_| invalid())?;
                        send.flush().await.map_err(|_| denied())?;
                        Ok::<_, WireStatus>((close, send, request))
                    };
                    handshake::bounded(receiving, handshake_expired, HANDSHAKE_EXPIRED).await
                });
                continue;
            },
            result = pending.join_next(), if !pending.is_empty() => result,
        };
        let (_close, mut send, request) = match result {
            Some(Ok(Ok(request))) => request,
            Some(Ok(Err(status))) => {
                tracing::warn!(%status, "owner bootstrap handshake failed");
                continue;
            }
            _ => continue,
        };
        // Compare in the coordinator, so concurrent readers cannot evaluate
        // guesses beyond the remaining budget. Malformed traffic never counts.
        if !bool::from(request.pairing.ct_eq(&invitation.pairing)) {
            attempts += 1;
            tracing::warn!("owner bootstrap pairing proof refused");
            continue;
        }
        if request.approval.target != Some(*invitation.node.as_bytes()) {
            tracing::warn!("owner bootstrap target refused");
            continue;
        }
        let now = UnixMillis::from(context.current());
        if now >= invitation.expires {
            return Err(pairing_expired());
        }
        // Admission ends the client's handshake deadline. Accepted writes must
        // still finish if the client disconnects before either reply arrives.
        tokio::select! {
            _ = send.write_all(&[VERSION]) => {}
            () = context.sleep(HANDSHAKE_TIMEOUT) => {}
        }
        let store = NodeStore::bootstrap_prepared(
            directory,
            network,
            request.root,
            request.approval,
            provider.clone(),
            now,
        )
        .await
        .map_err(node_error)?;
        // The store is now the crash-safe completion marker. No other request
        // can commit; cancel remaining unauthenticated connections before handoff.
        pending.shutdown().await;
        let _ = send.write_all(&[VERSION]).await;
        let _ = send.finish();
        tokio::select! {
            _ = send.stopped() => {}
            () = context.sleep(HANDSHAKE_TIMEOUT) => {}
        }
        tracing::info!("owner bootstrap committed");
        return Ok(store);
    }
    tracing::warn!("owner bootstrap pairing attempts exhausted");
    Err(denied())
}

/// Only verifiers cross the wire. Save the corresponding credential before this
/// call; after a lost reply authenticate normally and inspect its exact ID.
/// Connecting and admission are bounded; durable completion inherits the caller's deadline.
/// An invitation already expired on `context`'s clock is refused before dialing.
pub async fn connect(
    context: &commonware_runtime::tokio::Context,
    endpoint: &iroh::Endpoint,
    invitation: &Invitation,
    root: GrantId,
    approval: PreparedBootstrap,
) -> Result<(), WireStatus> {
    let now = UnixMillis::from(context.current());
    let admitted = async {
        if now >= invitation.expires {
            return Err(pairing_expired());
        }
        if invitation.addresses.len() > 16 {
            return Err(denied());
        }
        let address = invitation.addresses.iter().fold(
            iroh::EndpointAddr::new(invitation.node),
            |address, socket| address.with_ip_addr(*socket),
        );
        let connection = endpoint
            .connect(address, HostControl::ALPN.as_bytes())
            .await
            .map_err(|_| denied())?;
        let close = CloseConnection(Some(connection.clone()));
        let (mut send, mut recv) = connection.open_bi().await.map_err(|_| denied())?;
        let request = Request {
            pairing: invitation.pairing,
            root,
            approval,
        };
        let bytes = Zeroizing::new(canonical_dag_cbor(&request).map_err(|_| invalid())?);
        if bytes.len() > MAX_BOOTSTRAP_BYTES {
            return Err(invalid());
        }
        send.write_u8(VERSION).await.map_err(|_| unavailable())?;
        send.write_u32(bytes.len() as u32)
            .await
            .map_err(|_| unavailable())?;
        send.write_all(&bytes).await.map_err(|_| unavailable())?;
        send.finish().map_err(|_| unavailable())?;
        if recv.read_u8().await.map_err(|_| unavailable())? != VERSION {
            return Err(denied());
        }
        Ok((close, recv))
    };
    let (_close, mut recv) = handshake::bounded(
        admitted,
        context.sleep(HANDSHAKE_TIMEOUT),
        HANDSHAKE_EXPIRED,
    )
    .await?;
    // Admission is not success: only the second reply confirms publication.
    if recv.read_u8().await.map_err(|_| unavailable())? != VERSION {
        return Err(denied());
    }
    Ok(())
}

/// Bind the normal node transport once, before pairing or service startup.
pub async fn bind_transport(
    key: iroh::SecretKey,
    port: Option<u16>,
    admission: RemoteControlAdmission,
) -> Result<iroh::Endpoint, crate::provider::ProviderError> {
    let mut builder = iroh::Endpoint::builder(iroh::endpoint::presets::N0)
        .secret_key(key)
        .hooks(admission)
        .alpns(transport_alpns());
    if let Some(port) = port {
        builder = crate::provider::bind_port(builder, port)?;
    }
    Ok(builder.bind().await?)
}

fn transport_alpns() -> Vec<Vec<u8>> {
    vec![
        hellas_rpc::services::node::Node::ALPN.as_bytes().to_vec(),
        hellas_rpc::services::content::Content::ALPN
            .as_bytes()
            .to_vec(),
        hellas_rpc::services::work::Work::ALPN.as_bytes().to_vec(),
        hellas_rpc::services::work_setup::WorkSetup::ALPN
            .as_bytes()
            .to_vec(),
        HostControl::ALPN.as_bytes().to_vec(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_channel::test_support::now;
    use hellas_private::StoreLocation;
    use {hellas_authority::test_support::common_node, hellas_channel::test_support::actors::ROOT};

    #[test]
    fn an_invite_is_one_line_that_round_trips_and_nothing_else_decodes() {
        let invitation = Invitation {
            node: iroh::SecretKey::from([7; 32]).public(),
            addresses: vec!["192.0.2.1:4433".parse().unwrap()],
            pairing: [9; 32],
            expires: UnixMillis(1),
        };
        let line = invitation.encode().unwrap();
        assert!(line.starts_with(INVITE_PREFIX) && !line.contains(char::is_whitespace));
        let decoded = Invitation::decode(&format!("{line}\n")).unwrap();
        assert_eq!(decoded.node, invitation.node);
        assert_eq!(decoded.addresses, invitation.addresses);
        assert_eq!(decoded.pairing, invitation.pairing);
        assert_eq!(decoded.expires, invitation.expires);
        assert!(Invitation::decode(&line[INVITE_PREFIX.len()..]).is_err());
        assert!(Invitation::decode("hellas-invite:!!").is_err());
    }

    #[test]
    fn provider_runtime_dials_tls_relay_with_default_stack() {
        use commonware_runtime::Runner as _;
        use tokio::io::AsyncBufReadExt as _;

        commonware_runtime::tokio::Runner::default().start(|_| async {
            let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
            let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay: iroh::RelayUrl = format!("https://{}/", listener.local_addr().unwrap())
                .parse()
                .unwrap();
            let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
                .relay_mode(iroh::RelayMode::Custom(relay.clone().into()))
                .net_report_config(iroh::NetReportConfig::minimal())
                .ca_tls_config(iroh::tls::CaTlsConfig::custom_roots([cert
                    .cert
                    .der()
                    .clone()]))
                .bind()
                .await
                .unwrap();
            let remote = iroh::EndpointAddr::new(iroh::SecretKey::from_bytes(&[42; 32]).public())
                .with_relay_url(relay);
            let dialing = tokio::spawn({
                let endpoint = endpoint.clone();
                async move { endpoint.connect(remote, b"stack-regression").await }
            });
            let (socket, _) = listener.accept().await.unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
                .accept(socket)
                .await
                .unwrap();
            let mut request = String::new();
            tokio::io::BufReader::new(tls)
                .read_line(&mut request)
                .await
                .unwrap();
            assert_eq!(request, "GET /relay HTTP/1.1\r\n");
            dialing.abort();
            let _ = dialing.await;
            endpoint.close().await;
        });
    }

    async fn endpoints() -> (iroh::Endpoint, iroh::Endpoint) {
        let server = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap()
            .alpns(vec![HostControl::ALPN.as_bytes().to_vec()])
            .bind()
            .await
            .unwrap();
        let client = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        (server, client)
    }
    fn invitation(server: &iroh::Endpoint) -> Invitation {
        let mut invitation = Invitation::create(server, now()).unwrap();
        // These endpoints bind loopback explicitly. Avoid waiting for asynchronous
        // address advertisement; this fixture knows its exact direct sockets.
        invitation.addresses = server.bound_sockets();
        invitation
    }
    fn prepared(node: iroh::EndpointId) -> (GrantId, PreparedBootstrap, CredentialSecret) {
        let root = hellas_authority::test_support::ids::ROOT_GRANT;
        let scope = common_node::admin_spec(
            hellas_authority::test_support::authority(),
            ROOT.principal(),
            &[],
            (UnixMillis(0), UnixMillis(u64::MAX)),
            (u64::MAX, 8),
            &[],
        );
        let approval = common_node::approval_for(
            Ownership::Bootstrap {
                root,
                target: Some(*node.as_bytes()),
            },
            scope.clone(),
            scope.clone(),
        );
        let (approval, secret) = approval.prepare(Some(*node.as_bytes())).unwrap();
        (root, approval, secret)
    }
    #[tokio::test]
    async fn bootstrap_accepts_an_external_async_authenticator_assertion() {
        use hellas_authority::authenticator::{Authenticator, PublicKey};
        struct Prompt(hellas_kernel::SoftPasskey);
        #[async_trait::async_trait]
        impl Authenticator for Prompt {
            fn public_key(&self) -> Result<PublicKey, AuthorityError> {
                self.0.public_key()
            }
            async fn assert(&self, digest: Digest) -> Result<PasskeyAssertion, AuthorityError> {
                tokio::task::yield_now().await;
                self.0.assert(digest).await
            }
        }
        let context = hellas_channel::test_support::context();
        let directory = tempfile::tempdir().unwrap();
        let store_location = StoreLocation::for_test(directory.path());
        let (server, client) = endpoints().await;
        let invitation = invitation(&server);
        let (root, mut approval, _) = prepared(server.id());
        let CredentialHolder::Node(holder) = approval.credential.holder() else {
            panic!("device credential");
        };
        let digest = ownership_digest(
            Ownership::Bootstrap {
                root,
                target: Some(*server.id().as_bytes()),
            },
            &approval.administrator,
            approval.credential.scope(),
            holder,
        );
        approval.assertion = Prompt(ROOT.passkey()).assert(digest).await.unwrap();
        let (accepted, connected) = tokio::join!(
            accept(
                &server,
                &invitation,
                &store_location,
                hellas_channel::test_support::network(),
                None,
                &context,
            ),
            connect(&context, &client, &invitation, root, approval),
        );
        accepted.unwrap();
        connected.unwrap();
        server.close().await;
        client.close().await;
    }

    #[tokio::test]
    async fn owner_approval_cannot_be_retargeted_to_another_machine() {
        let directory = tempfile::tempdir().unwrap();
        let store_location = StoreLocation::for_test(directory.path());
        let (server, other) = endpoints().await;
        let (root, mut approval, _) = prepared(other.id());
        // Changing the public target cannot adapt the owner's signature.
        approval.target = Some(*server.id().as_bytes());
        assert!(
            NodeStore::bootstrap_prepared(
                &store_location,
                hellas_channel::test_support::network(),
                root,
                approval,
                None,
                now()
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
        server.close().await;
        other.close().await;
    }

    #[tokio::test]
    async fn stalled_bootstrap_does_not_block_a_valid_owner() {
        let context = hellas_channel::test_support::context();
        let directory = tempfile::tempdir().unwrap();
        let store_location = StoreLocation::for_test(directory.path());
        let (server, client) = endpoints().await;
        let staller = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .bind()
            .await
            .unwrap();
        let invitation = invitation(&server);
        let (root, approval, _) = prepared(server.id());
        let (result, ()) = tokio::join!(
            accept(
                &server,
                &invitation,
                &store_location,
                hellas_channel::test_support::network(),
                None,
                &context,
            ),
            async {
                let stalled = staller
                    .connect(server.addr(), HostControl::ALPN.as_bytes())
                    .await
                    .unwrap();
                // Assert transport admission before the stalled reader's five-
                // second deadline. Durable store I/O happens only afterwards.
                let address = invitation
                    .addresses
                    .iter()
                    .fold(iroh::EndpointAddr::new(server.id()), |address, socket| {
                        address.with_ip_addr(*socket)
                    });
                let connection = tokio::select! {
                    connection = client.connect(address, HostControl::ALPN.as_bytes()) => {
                        connection.unwrap()
                    }
                    () = context.sleep(Duration::from_secs(3)) => {
                        panic!("a stalled reader holds transport admission")
                    }
                };
                assert!(stalled.close_reason().is_none());
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                let bytes = canonical_dag_cbor(&Request {
                    pairing: invitation.pairing,
                    root,
                    approval,
                })
                .unwrap();
                send.write_u8(VERSION).await.unwrap();
                send.write_u32(bytes.len() as u32).await.unwrap();
                send.write_all(&bytes).await.unwrap();
                send.finish().unwrap();
                assert_eq!(recv.read_u8().await.unwrap(), VERSION);
                assert_eq!(recv.read_u8().await.unwrap(), VERSION);
                drop(stalled);
            }
        );
        result.unwrap();
        server.close().await;
        client.close().await;
        staller.close().await;
    }

    #[tokio::test]
    async fn expired_invitation_cannot_initialize_or_send_approval() {
        let context = hellas_channel::test_support::context();
        let directory = tempfile::tempdir().unwrap();
        let store_location = StoreLocation::for_test(directory.path());
        let (server, client) = endpoints().await;
        let mut invitation = invitation(&server);
        invitation.expires = UnixMillis(0);
        let (root, approval, _) = prepared(server.id());
        assert!(
            accept(
                &server,
                &invitation,
                &store_location,
                hellas_channel::test_support::network(),
                None,
                &context,
            )
            .await
            .is_err()
        );
        assert!(
            connect(&context, &client, &invitation, root, approval)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
        client.close().await;
        server.close().await;
    }
    #[tokio::test]
    async fn pairing_commits_the_saved_credential_and_cannot_be_replayed() {
        let context = hellas_channel::test_support::context();
        let directory = tempfile::tempdir().unwrap();
        let store_location = StoreLocation::for_test(directory.path());
        let (server, client) = endpoints().await;
        let invitation = invitation(&server);
        let (root, approval, secret) = prepared(server.id());
        let (server_result, client_result) = tokio::join!(
            accept(
                &server,
                &invitation,
                &store_location,
                hellas_channel::test_support::network(),
                None,
                &context,
            ),
            connect(&context, &client, &invitation, root, approval.clone()),
        );
        server_result.unwrap();
        client_result.unwrap();
        let node = NodeCoordinator::new(
            NodeStore::open(
                &store_location,
                hellas_channel::test_support::network(),
                None,
                now(),
            )
            .await
            .unwrap(),
            hellas_channel::test_support::context(),
        );
        node.authenticate_session(&secret, SessionKey::Passkey(&ROOT.passkey()))
            .await
            .unwrap();
        drop(node);
        assert!(
            NodeStore::bootstrap_prepared(
                &store_location,
                hellas_channel::test_support::network(),
                root,
                approval,
                None,
                now()
            )
            .await
            .is_err()
        );
        client.close().await;
        server.close().await;
    }
    #[tokio::test]
    async fn wrong_pairing_exhausts_the_invitation_without_creating_authority() {
        let context = hellas_channel::test_support::context();
        let directory = tempfile::tempdir().unwrap();
        let store_location = StoreLocation::for_test(directory.path());
        let (server, client) = endpoints().await;
        let invitation = invitation(&server);
        let mut wrong: Invitation =
            serde_json::from_slice(&serde_json::to_vec(&invitation).unwrap()).unwrap();
        wrong.pairing[0] ^= 1;
        let (root, approval, _) = prepared(server.id());
        let (result, ()) = tokio::join!(
            accept(
                &server,
                &invitation,
                &store_location,
                hellas_channel::test_support::network(),
                None,
                &context,
            ),
            async {
                for _ in 0..MAX_PAIRING_ATTEMPTS {
                    assert!(
                        connect(&context, &client, &wrong, root, approval.clone())
                            .await
                            .is_err()
                    );
                }
            },
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
        client.close().await;
        server.close().await;
    }
    #[tokio::test]
    async fn replacement_invitation_refuses_old_secret_and_prebootstrap_authentication() {
        let context = hellas_channel::test_support::context();
        let directory = tempfile::tempdir().unwrap();
        let store_location = StoreLocation::for_test(directory.path());
        let (server, client) = endpoints().await;
        // Start with the ordinary node's wider protocol set. Pairing must
        // narrow it before handling any incoming request.
        server.set_alpns(vec![
            HostControl::ALPN.as_bytes().to_vec(),
            hellas_rpc::services::work::Work::ALPN.as_bytes().to_vec(),
        ]);
        let old = invitation(&server);
        let current = invitation(&server);
        assert_ne!(old.pairing, current.pairing);
        let (root, approval, secret) = prepared(server.id());
        let (result, ()) = tokio::join!(
            accept(
                &server,
                &current,
                &store_location,
                hellas_channel::test_support::network(),
                None,
                &context,
            ),
            async {
                assert!(
                    client
                        .connect(
                            server.addr(),
                            hellas_rpc::services::work::Work::ALPN.as_bytes()
                        )
                        .await
                        .is_err()
                );
                let mut offline = approval.clone();
                offline.target = None;
                assert!(
                    connect(&context, &client, &current, root, offline)
                        .await
                        .is_err()
                );
                // Refuse an oversized declared length before allocating its body.
                for _ in 0..=MAX_PAIRING_ATTEMPTS {
                    let oversized = client
                        .connect(server.addr(), HostControl::ALPN.as_bytes())
                        .await
                        .unwrap();
                    let (mut send, mut recv) = oversized.open_bi().await.unwrap();
                    send.write_u8(VERSION).await.unwrap();
                    send.write_u32(u32::MAX).await.unwrap();
                    send.flush().await.unwrap();
                    assert!(recv.read_u8().await.is_err());
                    oversized.close(0u32.into(), b"done");
                }
                let connection = client
                    .connect(server.addr(), HostControl::ALPN.as_bytes())
                    .await
                    .unwrap();
                assert!(
                    super::super::connect_iroh(
                        &context,
                        connection,
                        approval.credential.scope().authority,
                        &secret,
                        SessionKey::Passkey(&ROOT.passkey())
                    )
                    .await
                    .is_err()
                );
                assert!(
                    connect(&context, &client, &old, root, approval.clone())
                        .await
                        .is_err()
                );
                connect(&context, &client, &current, root, approval)
                    .await
                    .unwrap();
            },
        );
        result.unwrap();
        client.close().await;
        server.close().await;
    }
}
