use super::*;
use hellas_auth::Digest;
use hellas_channel::test_support::context;
use hellas_rpc::{HttpTls, HttpTrustRoots};
use hellas_rpc::{InputCommitment, JsonBytes};
use rcgen::generate_simple_self_signed;
use sha2::{Digest as _, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use x509_cert::der::{Decode as _, Encode as _};

async fn server(
    status: u16,
    bytes: Vec<u8>,
    location: Option<String>,
) -> (
    HttpFetchRequest,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    server_with_pause(status, bytes, location, None).await
}

async fn server_with_pause(
    status: u16,
    bytes: Vec<u8>,
    location: Option<String>,
    pause: Option<Arc<tokio::sync::Notify>>,
) -> (
    HttpFetchRequest,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    server_fixture(status, bytes, location, pause, None, false).await
}

async fn server_fixture(
    status: u16,
    bytes: Vec<u8>,
    location: Option<String>,
    pause: Option<Arc<tokio::sync::Notify>>,
    capture: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    chunked: bool,
) -> (
    HttpFetchRequest,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let key = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = key.cert.der().clone();
    let parsed = x509_cert::Certificate::from_der(cert.as_ref()).unwrap();
    let pin = Sha256::digest(
        parsed
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap(),
    )
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect();
    let private = rustls::pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], private.into())
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://localhost:{}/resource",
        listener.local_addr().unwrap().port()
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = connections.clone();
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let seen = seen.clone();
            let bytes = bytes.clone();
            let location = location.clone();
            let pause = pause.clone();
            let capture = capture.clone();
            tokio::spawn(async move {
                let Ok(mut socket) = acceptor.accept(socket).await else {
                    return;
                };
                loop {
                    let mut request = Vec::new();
                    let mut byte = [0u8; 1];
                    while !request.ends_with(b"\r\n\r\n") && request.len() < 32768 {
                        if socket.read_exact(&mut byte).await.is_err() {
                            return;
                        }
                        request.push(byte[0]);
                    }
                    if let Some(capture) = &capture {
                        let _ = capture.send(request);
                    }
                    seen.fetch_add(1, Ordering::SeqCst);
                    let location = location
                        .as_ref()
                        .map(|v| format!("Location: {v}\r\n"))
                        .unwrap_or_default();
                    let retry_after = if status == 429 {
                        "Retry-After: 7\r\n"
                    } else {
                        ""
                    };
                    if chunked {
                        let _ = socket.write_all(format!("HTTP/1.1 {status} Test\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",bytes.len()).as_bytes()).await;
                        let _ = socket.write_all(&bytes).await;
                        let _ = socket.write_all(b"\r\n0\r\n\r\n").await;
                        let _ = socket.shutdown().await;
                        return;
                    }
                    let header = format!(
                        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: keep-alive\r\n{location}{retry_after}\r\n",
                        bytes.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    if let Some(pause) = pause.as_ref() {
                        let _ = socket.write_all(&bytes[..1]).await;
                        let _ = socket.flush().await;
                        pause.notified().await;
                        let _ = socket.write_all(&bytes[1..]).await;
                        let _ = socket.shutdown().await;
                        return;
                    }
                    if socket.write_all(&bytes).await.is_err() || socket.flush().await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (
        HttpFetchRequest {
            url,
            method: "GET".into(),
            headers: vec![],
            body_base64: String::new(),
            tls: Some(HttpTls {
                roots: HttpTrustRoots::Certificates {
                    der_base64: vec![STANDARD.encode(&cert)],
                },
                spki_sha256: vec![pin],
            }),
            max_response_bytes: 4096,
        },
        calls,
        connections,
        task,
    )
}

#[tokio::test]
async fn rate_limit_is_returned_with_its_body_and_delay_without_retrying() {
    let body = br#"{"error":{"type":"rate_limit"}}"#.to_vec();
    let (request, calls, _, task) = server(429, body.clone(), None).await;
    let mut response = provider().run(prepared(&request)).await.unwrap();
    let head = response.head.http.unwrap();
    assert_eq!(head.status, 429);
    assert!(head.headers.contains(&("retry-after".into(), "7".into())));
    let mut received = Vec::new();
    while let Some(chunk) = response.stream.next().await {
        received.extend(chunk.unwrap());
    }
    assert_eq!(received, body);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test]
async fn coding_response_can_exceed_the_old_half_megabyte_ceiling() {
    let body = vec![b'x'; 1024 * 1024];
    let (mut request, calls, _, task) = server(200, body.clone(), None).await;
    request.max_response_bytes = hellas_rpc::http_fetch::MAX_HTTP_RESPONSE_BYTES;
    let mut response = provider().run(prepared(&request)).await.unwrap();
    let mut received = Vec::new();
    while let Some(chunk) = response.stream.next().await {
        let chunk = chunk.unwrap();
        assert!(chunk.len() <= CHUNK_BYTES);
        received.extend(chunk);
    }
    assert_eq!(received, body);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test]
async fn small_stream_delivery_does_not_wait_for_record_capacity_or_eof() {
    let resume = Arc::new(tokio::sync::Notify::new());
    let (request, _, _, server) =
        server_with_pause(200, b"ab".to_vec(), None, Some(resume.clone())).await;
    let provider = provider();
    let mut response = provider.run(prepared(&request)).await.unwrap();
    let first = response.stream.next().await.unwrap().unwrap();
    assert_eq!(first, b"a");
    resume.notify_one();
    assert_eq!(response.stream.next().await.unwrap().unwrap(), b"b");
    assert!(response.stream.next().await.is_none());
    server.abort();
}

fn provider() -> HttpFetchProvider {
    HttpFetchProvider::new(
        HttpEgressPolicy {
            plain_http_hosts: vec![],
            allowed_hosts: vec!["localhost".into()],
            allow_private_addresses: true,
        },
        vec![],
        context(),
    )
    .unwrap()
}
#[tokio::test]
async fn plaintext_requires_both_host_and_address_permission_and_never_injects_credentials() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let request = HttpFetchRequest {
        url: format!("http://{address}/resource"),
        method: "GET".into(),
        headers: vec![],
        body_base64: String::new(),
        tls: None,
        max_response_bytes: 4096,
    };
    let credential = HttpCredential {
        allowed_origins: vec![format!("https://{address}")],
        allowed_paths: vec!["/resource".into()],
        allowed_methods: vec!["GET".into()],
        trust_roots: HttpTrustRoots::WebPki,
        header_name: "authorization".into(),
        header_value: "secret".into(),
    };
    for (plain_http_hosts, allowed_hosts, allow_private_addresses) in [
        (vec![], vec!["127.0.0.1".into()], true),
        (vec!["localhost".into()], vec!["127.0.0.1".into()], true),
        (vec!["127.0.0.1".into()], vec!["127.0.0.1".into()], false),
        (vec!["127.0.0.1".into()], vec!["localhost".into()], true),
    ] {
        let provider = HttpFetchProvider::new(
            HttpEgressPolicy {
                plain_http_hosts,
                allowed_hosts,
                allow_private_addresses,
            },
            vec![],
            context(),
        )
        .unwrap();
        assert!(provider.run(prepared(&request)).await.is_err());
    }
    let policy = HttpEgressPolicy {
        plain_http_hosts: vec!["127.0.0.1".into()],
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_private_addresses: true,
    };
    let provider =
        HttpFetchProvider::new(policy.clone(), vec![credential.clone()], context()).unwrap();
    let mut cleartext_credential = credential;
    cleartext_credential.allowed_origins = vec![format!("http://{address}")];
    assert!(HttpFetchProvider::new(policy, vec![cleartext_credential], context()).is_err());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.unwrap());
        }
        assert!(
            !String::from_utf8(request)
                .unwrap()
                .contains("authorization")
        );
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    assert_eq!(
        collect(provider.run(prepared(&request)).await.unwrap()).await,
        b"ok"
    );
    server.await.unwrap();
}

fn prepared(request: &HttpFetchRequest) -> PreparedFetchRequest {
    let call = FetchCall::new(
        "http",
        "request",
        JsonBytes::new(serde_json::to_vec(request).unwrap()),
        InputCommitment::from_digest(Digest::from_bytes([1; 32])),
    );
    HttpFetchAdaptorFactory::new()
        .unwrap()
        .create(&call)
        .unwrap()
        .provider_request
}

#[tokio::test]
async fn custom_roots_and_spki_deliver_exact_binary_bytes() {
    let bytes = vec![0, 255, 1, 13, 10, 128];
    let (request, calls, _, task) = server(200, bytes.clone(), None).await;
    let mut response = provider().run(prepared(&request)).await.unwrap();
    assert_eq!(response.head.http.as_ref().unwrap().status, 200);
    let mut body = Vec::new();
    while let Some(chunk) = response.stream.next().await {
        body.extend(chunk.unwrap());
    }
    assert_eq!(body, bytes);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test]
async fn wrong_pin_wrong_roots_and_wrong_hostname_send_no_http_request() {
    let (valid, calls, _, task) = server(200, b"ok".to_vec(), None).await;
    let mut wrong_pin = valid.clone();
    wrong_pin.tls.as_mut().unwrap().spki_sha256 = vec!["00".repeat(32)];
    let mut wrong_root = valid.clone();
    wrong_root.tls.as_mut().unwrap().roots = HttpTrustRoots::WebPki;
    let mut wrong_name = valid.clone();
    wrong_name.url = wrong_name.url.replace("localhost", "127.0.0.1");
    let configured = HttpFetchProvider::new(
        HttpEgressPolicy {
            plain_http_hosts: vec![],
            allowed_hosts: vec!["localhost".into(), "127.0.0.1".into()],
            allow_private_addresses: true,
        },
        vec![],
        context(),
    )
    .unwrap();
    let response = configured.run(prepared(&valid)).await.unwrap();
    assert_eq!(collect(response).await, b"ok");
    for request in [wrong_pin, wrong_root, wrong_name] {
        assert!(configured.run(prepared(&request)).await.is_err());
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "a warm connection must not bypass TLS validation"
    );
    task.abort();
}

async fn collect(mut response: FetchProviderResponse) -> Vec<u8> {
    let mut body = Vec::new();
    while let Some(chunk) = response.stream.next().await {
        body.extend(chunk.unwrap());
    }
    body
}

#[tokio::test]
async fn repeated_requests_reuse_https_but_still_validate_each_request() {
    let (request, calls, connections, task) = server(200, b"ok".to_vec(), None).await;
    let provider = provider();
    for _ in 0..3 {
        assert_eq!(
            collect(provider.run(prepared(&request)).await.unwrap()).await,
            b"ok"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    let mut forbidden = request.clone();
    forbidden.url = forbidden.url.replace("localhost", "127.0.0.1");
    assert!(provider.run(prepared(&forbidden)).await.is_err());
    forbidden.url = request.url.clone();
    forbidden.max_response_bytes = 1;
    let error = provider.run(prepared(&forbidden)).await.err().unwrap();
    assert_eq!(
        error.kind(),
        hellas_executor::FetchProviderErrorKind::CallerLimit
    );
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test]
async fn a_known_oversized_response_is_refused_before_its_head() {
    use hellas_executor::FetchProviderErrorKind;
    let (mut request, _, _, task) = server(200, b"ok".to_vec(), None).await;
    request.max_response_bytes = 1;
    let error = provider().run(prepared(&request)).await.err().unwrap();
    assert_eq!(error.kind(), FetchProviderErrorKind::CallerLimit);
    task.abort();
}

#[tokio::test]
async fn client_pools_separate_dns_answers_and_tls_settings_and_evict() {
    let (mut request, calls, connections, task) = server(200, b"ok".to_vec(), None).await;
    let valid_tls = request.tls.clone();
    let url = request.parsed_url().unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], url.port().unwrap()));
    let other = SocketAddr::from(([127, 0, 0, 2], url.port().unwrap()));
    let clients = clients::Clients::default();
    for addresses in [vec![address, other], vec![other, address, address]] {
        let client = clients.get(&request, &url, addresses).unwrap();
        assert_eq!(
            client
                .get(url.clone())
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
            "ok"
        );
    }
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "DNS order must not discard a usable pool"
    );
    let denied = clients.get(&request, &url, vec![other]).unwrap();
    assert!(
        denied.get(url.clone()).send().await.is_err(),
        "a new DNS answer must not reuse the old address"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    request.tls.as_mut().unwrap().spki_sha256 = vec!["00".repeat(32)];
    let client = clients.get(&request, &url, vec![address, other]).unwrap();
    assert!(client.get(url.clone()).send().await.is_err());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "wrong pins must not reuse a verified socket"
    );
    drop(client);
    request.tls.as_mut().unwrap().spki_sha256.clear();
    // More distinct policies than the cache admits must evict its old pools.
    for index in 0..40 {
        request.tls.as_mut().unwrap().spki_sha256 = vec![format!("{index:064x}")];
        clients.get(&request, &url, vec![address]).unwrap();
    }
    let before = connections.load(Ordering::SeqCst);
    request.tls = valid_tls;
    let client = clients.get(&request, &url, vec![address, other]).unwrap();
    assert_eq!(
        client.get(url).send().await.unwrap().bytes().await.unwrap(),
        "ok"
    );
    assert_eq!(connections.load(Ordering::SeqCst), before + 1);
    task.abort();
}

#[tokio::test]
async fn redirects_are_returned_without_following_them() {
    let (target, target_calls, _, target_task) = server(200, b"private".to_vec(), None).await;
    let (origin, origin_calls, _, origin_task) = server(302, vec![], Some(target.url)).await;
    let response = provider().run(prepared(&origin)).await.unwrap();
    assert_eq!(response.head.http.unwrap().status, 302);
    assert_eq!(origin_calls.load(Ordering::SeqCst), 1);
    assert_eq!(target_calls.load(Ordering::SeqCst), 0);
    origin_task.abort();
    target_task.abort();
}

#[tokio::test]
async fn signed_heads_keep_representation_length_only_for_head_and_not_modified() {
    fn content_length(headers: &[(String, String)]) -> Option<&str> {
        headers
            .iter()
            .find(|(name, _)| name == "content-length")
            .map(|(_, value)| value.as_str())
    }
    let (not_modified, _, _, not_modified_task) = server(304, vec![], None).await;
    let (get, _, _, get_task) = server(200, b"representation".to_vec(), None).await;
    for (request, expected) in [(not_modified, Some("0")), (get, None)] {
        let head = provider()
            .run(prepared(&request))
            .await
            .unwrap()
            .head
            .http
            .unwrap();
        assert_eq!(content_length(&head.headers), expected);
    }
    // A HEAD response reaches the signed events with its length intact.
    let (mut head_request, _, _, head_task) = server(200, b"representation".to_vec(), None).await;
    head_request.method = "HEAD".into();
    let call = FetchCall::new(
        "http",
        "request",
        JsonBytes::new(serde_json::to_vec(&head_request).unwrap()),
        InputCommitment::from_digest(Digest::from_bytes([1; 32])),
    );
    let session = HttpFetchAdaptorFactory::new()
        .unwrap()
        .create(&call)
        .unwrap();
    let mut projector = session.projector;
    let response = provider().run(session.provider_request).await.unwrap();
    let projected = projector.begin(response.head).unwrap();
    let ProjectedFetch::Event(bytes) = &projected[0] else {
        panic!("expected a signed head event");
    };
    let OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Head { headers, .. })) =
        hellas_rpc::fetch::decode_fetch_event_payload(bytes).unwrap()
    else {
        panic!("expected an HTTP head event");
    };
    assert_eq!(content_length(&headers), Some("14"));
    head_task.abort();
    not_modified_task.abort();
    get_task.abort();
}

#[tokio::test]
async fn signed_response_size_and_default_private_address_denial_are_enforced() {
    let (mut request, calls, _, task) = server(200, vec![42; 100], None).await;
    let public = HttpFetchProvider::new(HttpEgressPolicy::default(), vec![], context()).unwrap();
    assert!(public.run(prepared(&request)).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    request.max_response_bytes = 16;
    let error = provider().run(prepared(&request)).await.err().unwrap();
    assert_eq!(
        error.kind(),
        hellas_executor::FetchProviderErrorKind::CallerLimit
    );
    task.abort();
}

#[test]
fn credentials_only_cover_declared_requests_and_reject_changed_roots() {
    let credential = HttpCredential {
        trust_roots: HttpTrustRoots::WebPki,
        allowed_origins: vec!["https://api.example.com".into()],
        allowed_paths: vec!["/path".into()],
        allowed_methods: vec!["POST".into()],
        header_name: "authorization".into(),
        header_value: "Bearer PRIVATE".into(),
    };
    let provider =
        HttpFetchProvider::new(HttpEgressPolicy::default(), vec![credential], context()).unwrap();
    let mut request = HttpFetchRequest {
        url: "https://api.example.com/path".into(),
        method: "POST".into(),
        headers: vec![],
        body_base64: String::new(),
        tls: Some(HttpTls {
            roots: HttpTrustRoots::WebPki,
            spki_sha256: vec![],
        }),
        max_response_bytes: 1024,
    };
    assert!(
        provider
            .credential(&request, &request.parsed_url().unwrap(),)
            .unwrap()
            .is_some()
    );
    request.method = "DELETE".into();
    assert!(
        provider
            .credential(&request, &request.parsed_url().unwrap(),)
            .unwrap()
            .is_none()
    );
    request.method = "POST".into();
    request.url = "https://api.example.com/other".into();
    assert!(
        provider
            .credential(&request, &request.parsed_url().unwrap(),)
            .unwrap()
            .is_none()
    );
    request.url = "https://attacker.example/".into();
    assert!(
        provider
            .credential(&request, &request.parsed_url().unwrap(),)
            .unwrap()
            .is_none()
    );
    request.url = "https://api.example.com/path".into();
    request.tls.as_mut().unwrap().roots = HttpTrustRoots::Certificates { der_base64: vec![] };
    assert!(
        provider
            .credential(&request, &request.parsed_url().unwrap(),)
            .is_err()
    );
}

#[test]
fn special_addresses_never_qualify_as_public_egress() {
    for ip in [
        "127.0.0.1",
        "10.1.2.3",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "192.0.2.1",
        "198.18.0.1",
        "224.0.0.1",
        "::1",
        "::ffff:8.8.8.8",
        "64:ff9b::808:808",
        "2001:db8::1",
        "2002:7f00:1::",
    ] {
        assert!(!public_address(ip.parse().unwrap()), "{ip}");
    }
    assert!(public_address("8.8.8.8".parse().unwrap()));
    assert!(public_address("2606:4700:4700::1111".parse().unwrap()));
}

/// Offline demonstration: the TLS upstream sees the provider's credential;
/// the secret is absent from the signed buyer request.
#[tokio::test]
async fn provider_injects_secret_without_disclosing_it_to_the_buyer() {
    use hellas_auth::ProducerSigningKey;
    use hellas_rpc::fetch::{build_input_events_with_retention, verify_input_events};
    use hellas_rpc::protocol::invocation::{InvocationRequest, fetch, output};
    use hellas_rpc::{Assurance, Retention};
    const SECRET: &str = "Bearer provider-only-demo-key";
    let (capture, mut captured) = tokio::sync::mpsc::unbounded_channel();
    let (request, calls, _, server) = server_fixture(
        200,
        b"upstream response".to_vec(),
        None,
        None,
        Some(capture),
        false,
    )
    .await;
    let url = request.parsed_url().unwrap();
    let provider = HttpFetchProvider::new(
        HttpEgressPolicy {
            plain_http_hosts: vec![],
            allowed_hosts: vec!["localhost".into()],
            allow_private_addresses: true,
        },
        vec![HttpCredential {
            trust_roots: request.tls.as_ref().unwrap().roots.clone(),
            allowed_origins: vec![url.origin().ascii_serialization()],
            allowed_paths: vec!["/resource".into()],
            allowed_methods: vec!["GET".into()],
            header_name: "authorization".into(),
            header_value: HttpSecret::Value(SECRET.into()),
        }],
        context(),
    )
    .unwrap();
    let mut substituted = request.clone();
    substituted.tls.as_mut().unwrap().roots = HttpTrustRoots::WebPki;
    assert!(provider.run(prepared(&substituted)).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let buyer = ProducerSigningKey::from_secret_bytes([71; 32]).unwrap();
    let seller = ProducerSigningKey::from_secret_bytes([72; 32]).unwrap();
    let input_events = build_input_events_with_retention(
        "http",
        "request",
        &serde_json::to_vec(&request).unwrap(),
        hellas_rpc::FetchContract::http().unwrap().manifest_id(),
        Assurance::ProducerSigned,
        &buyer,
        Retention::Ephemeral,
    )
    .unwrap();
    let input = verify_input_events(&input_events).unwrap();
    let call = FetchCall::new(
        &input.service,
        &input.method,
        input.body.clone(),
        input.input_commitment,
    );
    let session = HttpFetchAdaptorFactory::new()
        .unwrap()
        .create(&call)
        .unwrap();
    let mut projector = session.projector;
    let response = provider.run(session.provider_request).await.unwrap();
    let mut projected = projector.begin(response.head).unwrap();
    let mut stream = response.stream;
    while let Some(chunk) = stream.next().await {
        projected.extend(projector.project(&chunk.unwrap()).unwrap());
    }
    projected.extend(projector.finish().unwrap());
    let terminal = match projected.pop().unwrap() {
        ProjectedFetch::Terminal(bytes) => bytes,
        _ => panic!("terminal"),
    };
    let events = projected
        .into_iter()
        .map(|event| {
            let ProjectedFetch::Event(bytes) = event else {
                panic!("event")
            };
            bytes
        })
        .collect::<Vec<_>>();
    let invocation = InvocationRequest {
        execution_environment: input.execution_environment,
        input: hellas_rpc::ContentId::hash(b"provider secret fixture"),
        runner_public_key: seller.public_key(),
        nonce: [7; 32],
        assurance: input.assurance,
        retain: false,
    };
    let output_events = fetch::output(&events, &terminal)
        .unwrap()
        .sign(&invocation, &seller, 1024)
        .unwrap();
    let verified = fetch::decode_output(
        &output::verify(&invocation, &seller.public_key(), &output_events, 1 << 20).unwrap(),
        &seller.public_key(),
    )
    .unwrap();
    let delivered =
        hellas_rpc::http_fetch::HttpFetchResponse::from_output(&request, &verified).unwrap();
    assert_eq!(delivered.body, b"upstream response");
    let upstream = String::from_utf8(captured.recv().await.unwrap()).unwrap();
    assert!(upstream.contains(&format!("authorization: {SECRET}\r\n")));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(input_events.iter().all(|event| {
        !event
            .payload()
            .windows(SECRET.len())
            .any(|w| w == SECRET.as_bytes())
    }));
    assert!(output_events.iter().all(|event| {
        !event
            .payload()
            .windows(SECRET.len())
            .any(|w| w == SECRET.as_bytes())
    }));
    // Reusing the TLS pool cannot bypass caller-header refusal.
    let mut forbidden = request.clone();
    forbidden.headers = vec![("authorization".into(), "buyer override".into())];
    assert!(provider.run(prepared(&forbidden)).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    server.abort();
}

async fn scope_selection_request(path: &str, expected: Option<&str>) {
    let (capture, mut captured) = tokio::sync::mpsc::unbounded_channel();
    let (mut request, _, _, server) =
        server_fixture(200, b"ok".to_vec(), None, None, Some(capture), false).await;
    let url = request.parsed_url().unwrap();
    let credential = |path: &str, secret: &str| HttpCredential {
        allowed_origins: vec![url.origin().ascii_serialization()],
        allowed_paths: vec![path.into()],
        allowed_methods: vec!["GET".into()],
        trust_roots: request.tls.as_ref().unwrap().roots.clone(),
        header_name: "authorization".into(),
        header_value: secret.into(),
    };
    let provider = HttpFetchProvider::new(
        HttpEgressPolicy {
            plain_http_hosts: vec![],
            allowed_hosts: vec!["localhost".into()],
            allow_private_addresses: true,
        },
        vec![
            credential("/resource", "Bearer FIRST"),
            credential("/other", "Bearer SECOND"),
        ],
        context(),
    )
    .unwrap();
    request.url = format!("{}{path}", url.origin().ascii_serialization());
    assert_eq!(
        collect(provider.run(prepared(&request)).await.unwrap()).await,
        b"ok"
    );
    let headers = String::from_utf8(captured.recv().await.unwrap()).unwrap();
    match expected {
        Some(secret) => assert!(headers.contains(&format!("authorization: {secret}\r\n"))),
        None => assert!(!headers.contains("authorization:")),
    }
    server.abort();
}

#[tokio::test]
async fn scope_selection_uses_the_credential_covering_the_request() {
    scope_selection_request("/other", Some("Bearer SECOND")).await;
}

#[tokio::test]
async fn scope_selection_leaves_uncovered_requests_anonymous() {
    scope_selection_request("/public", None).await;
}

#[test]
fn scope_overlap_is_rejected_even_with_different_headers_or_roots() {
    let credential = HttpCredential {
        allowed_origins: vec!["https://example.com".into()],
        allowed_paths: vec!["/resource".into()],
        allowed_methods: vec!["GET".into()],
        trust_roots: HttpTrustRoots::WebPki,
        header_name: "authorization".into(),
        header_value: "Bearer FIRST".into(),
    };
    let mut other = credential.clone();
    other.header_name = "x-api-key".into();
    let certificate = generate_simple_self_signed(vec!["example.com".into()]).unwrap();
    other.trust_roots = HttpTrustRoots::Certificates {
        der_base64: vec![STANDARD.encode(certificate.cert.der())],
    };
    assert!(
        HttpFetchProvider::new(
            HttpEgressPolicy::default(),
            vec![credential, other],
            context()
        )
        .is_err()
    );
}

#[tokio::test]
async fn an_unknown_oversized_response_ends_with_typed_caller_limit() {
    let (mut request, _, _, task) =
        server_fixture(200, b"ok".to_vec(), None, None, None, true).await;
    request.max_response_bytes = 1;
    let mut response = provider().run(prepared(&request)).await.unwrap();
    assert_eq!(response.head.http.unwrap().status, 200);
    let error = response.stream.next().await.unwrap().unwrap_err();
    assert_eq!(
        error.kind(),
        hellas_executor::FetchProviderErrorKind::CallerLimit
    );
    task.abort();
}

#[test]
fn segment_templates_scope_credentials_without_prefix_or_encoding_escapes() {
    let credential = HttpCredential {
        trust_roots: HttpTrustRoots::WebPki,
        allowed_origins: vec!["https://upstream.example".into()],
        allowed_paths: vec!["/v1/items/{segment}".into()],
        allowed_methods: vec!["POST".into()],
        header_name: "x-upstream-key".into(),
        header_value: "local-mock-seller-secret".into(),
    };
    let provider = HttpFetchProvider::new(
        HttpEgressPolicy::default(),
        vec![credential.clone()],
        context(),
    )
    .unwrap();
    for (path, covered) in [
        ("/v1/items/default", true),
        ("/v1/items/two%20words", true),
        ("/v1/items/a/stream", false),
        ("/v1/items/%2F", false),
        ("/v1/items/%252F", false),
        ("/v1/items/%64efault", false),
        ("/v1/catalog", false),
    ] {
        let request = HttpFetchRequest {
            url: format!("https://upstream.example{path}"),
            method: "POST".into(),
            headers: vec![],
            body_base64: String::new(),
            tls: Some(HttpTls {
                roots: HttpTrustRoots::WebPki,
                spki_sha256: vec![],
            }),
            max_response_bytes: 1024,
        };
        assert_eq!(
            provider
                .credential(&request, &request.parsed_url().unwrap())
                .unwrap()
                .is_some(),
            covered,
            "{path}"
        );
    }
    let mut exact = credential.clone();
    exact.allowed_paths = vec!["/v1/items/default".into()];
    assert!(
        HttpFetchProvider::new(
            HttpEgressPolicy::default(),
            vec![credential, exact],
            context()
        )
        .is_err()
    );
}

/// A TLS authorization server answering each request with the next status
/// and body, where `{base}` is its own origin, and reporting each request
/// line with its body.
async fn token_endpoint(
    replies: Vec<(u16, String)>,
) -> (
    HttpTrustRoots,
    String,
    tokio::sync::mpsc::UnboundedReceiver<String>,
    tokio::task::JoinHandle<()>,
) {
    let key = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = key.cert.der().clone();
    let private = rustls::pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], private.into())
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let (requests, received) = tokio::sync::mpsc::unbounded_channel();
    let origin = base.clone();
    let task = tokio::spawn(async move {
        for (status, body) in replies {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = acceptor.accept(socket).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |length| length.parse().unwrap());
            let mut form = vec![0; length];
            socket.read_exact(&mut form).await.unwrap();
            let line = head.lines().next().unwrap().trim_end_matches(" http/1.1");
            requests
                .send(format!("{line} {}", String::from_utf8(form).unwrap()))
                .unwrap();
            let body = body.replace("{base}", &origin);
            let response = format!(
                "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.shutdown().await.unwrap();
        }
    });
    let roots = HttpTrustRoots::Certificates {
        der_base64: vec![STANDARD.encode(&cert)],
    };
    (roots, base, received, task)
}

/// A headless login store holding an expired access token.
fn login_store(directory: &tempfile::TempDir, base: &str) -> hellas_private::SecretStore {
    hellas_private::restrict_directory(directory.path()).unwrap();
    let store = hellas_private::SecretStore::headless_files(directory.path().into(), LOGIN_SERVICE)
        .unwrap();
    Login {
        token_url: format!("{base}/oauth/token"),
        client_id: "client".into(),
        access_token: "stale".into(),
        refresh_token: "refresh-1".into(),
        expires_at: 0,
    }
    .save(&store, "work")
    .unwrap();
    store
}

fn oauth_source(store: &hellas_private::SecretStore, roots: HttpTrustRoots) -> HttpSecret {
    HttpSecret::OAuth {
        refresher: Arc::new(oauth::Refresher::new(store.clone(), "work".into(), roots).unwrap()),
        prefix: "Bearer ".into(),
    }
}

#[tokio::test]
async fn oauth_refreshes_ahead_of_expiry_and_persists_rotation() {
    let directory = tempfile::tempdir().unwrap();
    // The first token expires inside the refresh margin; the second carries
    // its expiry only as a JWT claim and keeps the refresh token.
    let jwt = format!(
        "e30.{}.sig",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"exp":4102444800}"#)
    );
    let replies = vec![
        (
            200,
            r#"{"access_token":"access-1","token_type":"Bearer","expires_in":1,"refresh_token":"refresh-2"}"#.into(),
        ),
        (200, format!(r#"{{"access_token":"{jwt}","token_type":"bearer"}}"#)),
    ];
    let (roots, base, mut forms, token_server) = token_endpoint(replies).await;
    let store = login_store(&directory, &base);
    let (capture, mut captured) = tokio::sync::mpsc::unbounded_channel();
    let (request, _, _, upstream) =
        server_fixture(200, b"ok".to_vec(), None, None, Some(capture), false).await;
    let origin = request.parsed_url().unwrap().origin().ascii_serialization();
    let provider = HttpFetchProvider::new(
        HttpEgressPolicy {
            plain_http_hosts: vec![],
            allowed_hosts: vec!["localhost".into()],
            allow_private_addresses: true,
        },
        vec![HttpCredential {
            allowed_origins: vec![origin],
            allowed_paths: vec!["/resource".into()],
            allowed_methods: vec!["GET".into()],
            trust_roots: request.tls.as_ref().unwrap().roots.clone(),
            header_name: "authorization".into(),
            header_value: oauth_source(&store, roots),
        }],
        context(),
    )
    .unwrap();
    let mut sent = Vec::new();
    for _ in 0..3 {
        collect(provider.run(prepared(&request)).await.unwrap()).await;
        let headers = String::from_utf8(captured.recv().await.unwrap()).unwrap();
        let header = headers
            .lines()
            .find_map(|line| line.strip_prefix("authorization: "))
            .unwrap();
        sent.push(header.to_owned());
    }
    // The expired token is never sent; the token expiring inside the margin is
    // replaced and the third request reuses the unexpired one.
    assert_eq!(
        sent,
        [
            "Bearer access-1".to_owned(),
            format!("Bearer {jwt}"),
            format!("Bearer {jwt}")
        ]
    );
    for refresh in ["refresh-1", "refresh-2"] {
        assert_eq!(
            forms.recv().await.unwrap(),
            format!(
                "post /oauth/token grant_type=refresh_token&refresh_token={refresh}&client_id=client"
            )
        );
    }
    token_server.await.unwrap();
    let stored = Login::load(&store, "work").unwrap();
    assert_eq!(
        (
            stored.access_token.as_str(),
            stored.refresh_token.as_str(),
            stored.client_id.as_str(),
            stored.expires_at
        ),
        (jwt.as_str(), "refresh-2", "client", 4102444800)
    );
    // A restarted provider reuses the stored JWT without refreshing.
    let restarted = oauth_source(&store, HttpTrustRoots::WebPki);
    assert_eq!(
        restarted.resolve(&context()).await.unwrap(),
        format!("Bearer {jwt}")
    );
    upstream.abort();
}

#[tokio::test]
async fn refused_oauth_refresh_cools_down_without_leaking_the_body() {
    let directory = tempfile::tempdir().unwrap();
    let replies = vec![(
        400,
        r#"{"error":"invalid_grant","error_description":"PRIVATE-PAYLOAD"}"#.into(),
    )];
    let (roots, base, mut forms, token_server) = token_endpoint(replies).await;
    let source = oauth_source(&login_store(&directory, &base), roots);
    let context = context();
    let (first, second) = tokio::join!(source.resolve(&context), source.resolve(&context));
    for error in [first.unwrap_err(), second.unwrap_err()] {
        assert!(!error.to_string().contains("PRIVATE-PAYLOAD"));
    }
    forms.recv().await.unwrap();
    token_server.await.unwrap();
    assert!(forms.recv().await.is_none());
}

/// Runs a sign-in against the fake server and checks what it showed.
async fn sign_in_with(
    provider: LoginProvider,
    replies: Vec<(u16, String)>,
    shown: &str,
) -> (Login, String, Vec<String>) {
    let (roots, base, mut requests, server) = token_endpoint(replies).await;
    let mut seen = None;
    let login = sign_in(
        provider,
        &base,
        "client".into(),
        roots,
        &context(),
        |url, code| {
            seen = Some(format!("{url} {code}"));
        },
    )
    .await
    .unwrap();
    server.await.unwrap();
    assert_eq!(seen.unwrap(), shown.replace("{base}", &base));
    let mut received = Vec::new();
    while let Ok(request) = requests.try_recv() {
        received.push(request);
    }
    (login, base, received)
}

const ISSUED: &str = r#"{"access_token":"access-1","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-1"}"#;

#[tokio::test]
async fn xai_device_sign_in_uses_discovery_and_stores_a_usable_login() {
    let replies = vec![
        (
            200,
            r#"{"device_authorization_endpoint":"{base}/oauth2/device/code","token_endpoint":"{base}/oauth2/token"}"#.into(),
        ),
        (
            200,
            r#"{"device_code":"device-1","user_code":"ABCD-EFGH","verification_uri":"{base}/device","expires_in":600,"interval":0}"#.into(),
        ),
        (400, r#"{"error":"authorization_pending"}"#.into()),
        (200, ISSUED.into()),
    ];
    let (login, base, requests) =
        sign_in_with(LoginProvider::Xai, replies, "{base}/device ABCD-EFGH").await;
    assert_eq!(requests[0], "get /.well-known/openid-configuration ");
    assert_eq!(
        requests[1],
        "post /oauth2/device/code scope=offline_access+api%3Aaccess&client_id=client"
    );
    let poll = "post /oauth2/token grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=device-1&client_id=client";
    assert_eq!(requests[2..], [poll, poll]);
    assert_eq!(login.token_url, format!("{base}/oauth2/token"));
    // The stored login round-trips and serves requests without a refresh.
    let directory = tempfile::tempdir().unwrap();
    hellas_private::restrict_directory(directory.path()).unwrap();
    let source = HttpSecretConfig {
        oauth: Some(OAuthLogin {
            login: "xai".into(),
            directory: Some(directory.path().into()),
        }),
        prefix: "Bearer ".into(),
        ..Default::default()
    };
    let store = source.oauth.as_ref().unwrap().store().unwrap();
    login.save(&store, "xai").unwrap();
    let source = source.into_secret().unwrap();
    assert_eq!(source.resolve(&context()).await.unwrap(), "Bearer access-1");
    assert_eq!(
        Login::load(&store, "xai").unwrap().refresh_token,
        "refresh-1"
    );
}

#[tokio::test]
async fn openai_device_sign_in_exchanges_the_approved_code() {
    let replies = vec![
        (
            200,
            r#"{"device_auth_id":"auth-1","user_code":"WXYZ","interval":"0"}"#.into(),
        ),
        (403, String::new()),
        (
            200,
            r#"{"authorization_code":"code-1","code_verifier":"verifier-1","code_challenge":"challenge"}"#.into(),
        ),
        (200, ISSUED.into()),
    ];
    let (login, base, requests) =
        sign_in_with(LoginProvider::Openai, replies, "{base}/codex/device WXYZ").await;
    assert_eq!(
        requests[0],
        r#"post /api/accounts/deviceauth/usercode {"client_id":"client"}"#
    );
    let poll =
        r#"post /api/accounts/deviceauth/token {"device_auth_id":"auth-1","user_code":"WXYZ"}"#;
    assert_eq!(requests[1..3], [poll, poll]);
    let callback = format!("{base}/deviceauth/callback")
        .replace(':', "%3A")
        .replace('/', "%2F");
    assert_eq!(
        requests[3],
        format!(
            "post /oauth/token grant_type=authorization_code&code=code-1&code_verifier=verifier-1&client_id=client&redirect_uri={callback}"
        )
    );
    assert_eq!(
        (login.token_url, login.access_token, login.refresh_token),
        (
            format!("{base}/oauth/token"),
            "access-1".into(),
            "refresh-1".into()
        )
    );
}
