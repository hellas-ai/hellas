use super::*;
use hellas_auth::Digest;
use hellas_channel::test_support::context;
use hellas_fetch::{HttpTls, HttpTrustRoots};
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
    server_fixture(status, bytes, location, pause, None, None).await
}

async fn server_fixture(
    status: u16,
    bytes: Vec<u8>,
    location: Option<String>,
    pause: Option<Arc<tokio::sync::Notify>>,
    capture: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    wire_response: Option<(Vec<u8>, bool)>,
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
        rustls::crypto::aws_lc_rs::default_provider(),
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
            let wire_response = wire_response.clone();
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
                    if let Some((reply, close_notify)) = &wire_response {
                        let _ = socket.write_all(reply).await;
                        let _ = socket.flush().await;
                        if *close_notify {
                            let _ = socket.shutdown().await;
                        }
                        return;
                    }
                    let header = format!(
                        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: keep-alive, X-Local-Marker\r\nX-Local-Marker: private\r\nX-Hellas-Provider: private\r\nX-Hellas-Commitment-Bin: private\r\nVia: proxy\r\nForwarded: by=proxy\r\nX-Forwarded-For: proxy\r\nTraceparent: origin-trace\r\nTracestate: origin=trace\r\nAuthorization: private\r\nOpenAI-Project: private\r\nAnthropic-Organization-Id: private\r\nX-Vendor-Account: private\r\nSet-Cookie: private\r\nX-Public-Marker: visible\r\nContent-Encoding: identity\r\nETag: v1\r\nWWW-Authenticate: Bearer\r\nX-RateLimit-Remaining: 2\r\nX-Request-Id: abc\r\n{location}{retry_after}\r\n",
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
    assert!(
        head.headers
            .contains(&("x-public-marker".into(), "visible".into()))
    );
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
    request.max_response_bytes = hellas_fetch::http::MAX_HTTP_RESPONSE_BYTES;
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
        origin: format!("https://{address}"),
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
    cleartext_credential.origin = format!("http://{address}");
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
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: account=vendor\r\nX-Request-Id: 7\r\nConnection: close\r\n\r\nok",
            )
            .await
            .unwrap();
    });
    // An authorised credential header is refused over plaintext before any
    // connection; without one, nothing is resolved.
    assert!(
        provider
            .run(authorised(&request, &["authorization"]))
            .await
            .is_err()
    );
    let response = provider.run(prepared(&request)).await.unwrap();
    // The vendor account's cookies never reach the signed head.
    let headers = &response.head.http.as_ref().unwrap().headers;
    assert!(headers.contains(&("x-request-id".into(), "7".into())));
    assert!(headers.iter().all(|(name, _)| name != "set-cookie"));
    assert_eq!(collect(response).await, b"ok");
    server.await.unwrap();
}

fn authority(
    names: &[&str],
) -> Option<hellas_rpc::protocol::invocation::fetch::CredentialSelection> {
    (!names.is_empty()).then(|| {
        let replace: Vec<String> = names.iter().map(|s| (*s).to_owned()).collect();
        hellas_rpc::protocol::invocation::fetch::CredentialSelection {
            resource: hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(
                b"test-resource",
            )),
            operation: 0,
            private: replace.clone(),
            response_headers: hellas_fetch::http::PUBLIC_RESPONSE_HEADERS
                .iter()
                .map(|s| (*s).into())
                .chain(["x-public-marker".into(), "x-vendor-account".into()])
                .collect(),
            replace,
        }
    })
}

fn prepared(request: &HttpFetchRequest) -> PreparedFetchRequest {
    authorised(request, &[])
}

/// A request whose admission authorised the provider to fill `replace`.
fn authorised(request: &HttpFetchRequest, replace: &[&str]) -> PreparedFetchRequest {
    let call = FetchCall::new(
        "http",
        "request",
        JsonBytes::new(serde_json::to_vec(request).unwrap()),
        InputCommitment::from_digest(Digest::from_bytes([1; 32])),
    )
    .with_credentials(authority(replace));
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
    let verification = "TLS certificate verification failed";
    for (request, reason) in [
        (
            wrong_pin,
            "TLS certificate verification failed (SPKI pin mismatch)",
        ),
        (wrong_root, verification),
        (wrong_name, verification),
    ] {
        let error = configured.run(prepared(&request)).await.err().unwrap();
        assert_eq!(
            error.to_string(),
            format!("fetch provider failed: HTTP upstream: {reason}")
        );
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
    let mut capped = provider.run(prepared(&forbidden)).await.unwrap();
    let error = capped.stream.next().await.unwrap().unwrap_err();
    assert_eq!(
        error.kind(),
        hellas_executor::FetchProviderErrorKind::CallerLimit
    );
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test]
async fn a_known_oversized_response_signs_its_head_then_stops() {
    use hellas_executor::FetchProviderErrorKind;
    let (mut request, _, _, task) = server(429, b"ok".to_vec(), None).await;
    request.max_response_bytes = 1;
    let mut response = provider().run(prepared(&request)).await.unwrap();
    assert_eq!(response.head.http.as_ref().unwrap().status, 429);
    let error = response.stream.next().await.unwrap().unwrap_err();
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
                .get(url.as_str().parse().unwrap())
                .await
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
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
        denied.get(url.as_str().parse().unwrap()).await.is_err(),
        "a new DNS answer must not reuse the old address"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    request.tls.as_mut().unwrap().spki_sha256 = vec!["00".repeat(32)];
    let client = clients.get(&request, &url, vec![address, other]).unwrap();
    assert!(client.get(url.as_str().parse().unwrap()).await.is_err());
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
        client
            .get(url.as_str().parse().unwrap())
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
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
async fn generic_signed_heads_keep_end_to_end_fields() {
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
    let (mut head_request, _, _, head_task) =
        server(302, b"representation".to_vec(), Some("/next".into())).await;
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
    for (name, value) in [
        ("location", "/next"),
        ("etag", "v1"),
        ("www-authenticate", "Bearer"),
        ("x-ratelimit-remaining", "2"),
        ("x-request-id", "abc"),
        ("x-public-marker", "visible"),
    ] {
        assert!(headers.contains(&(name.into(), value.into())), "{name}");
    }
    for name in [
        "connection",
        "set-cookie",
        "x-local-marker",
        "x-hellas-provider",
        "x-hellas-commitment-bin",
        "via",
        "forwarded",
        "x-forwarded-for",
        "traceparent",
        "tracestate",
        "authorization",
        "openai-project",
        "anthropic-organization-id",
    ] {
        assert!(!headers.iter().any(|(key, _)| key == name), "{name}");
    }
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
    let mut response = provider().run(prepared(&request)).await.unwrap();
    let head = response.head.http.unwrap();
    assert_eq!(head.status, 200);
    assert!(
        !head
            .headers
            .iter()
            .any(|(name, _)| name == "content-length")
    );
    let error = response.stream.next().await.unwrap().unwrap_err();
    assert_eq!(
        error.kind(),
        hellas_executor::FetchProviderErrorKind::CallerLimit
    );
    task.abort();
}

#[test]
fn credentials_follow_the_authority_not_the_url() {
    let credential = |header_name: &str| HttpCredential {
        trust_roots: HttpTrustRoots::WebPki,
        origin: "https://api.example.com".into(),
        header_name: header_name.into(),
        header_value: "PRIVATE".into(),
    };
    let provider = HttpFetchProvider::new(
        HttpEgressPolicy::default(),
        vec![credential("authorization"), credential("x-api-key")],
        context(),
    )
    .unwrap();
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
    let names = |replace: &[&str], request: &HttpFetchRequest| {
        let replace: Vec<String> = replace.iter().map(|name| (*name).to_owned()).collect();
        provider
            .credentials(&replace, request, &request.parsed_url().unwrap())
            .map(|found| {
                found
                    .iter()
                    .map(|credential| credential.header_name.clone())
                    .collect::<Vec<_>>()
            })
    };
    // Generic egress to the credentialed origin gets nothing.
    assert_eq!(names(&[], &request).unwrap(), Vec::<String>::new());
    assert_eq!(names(&["x-api-key"], &request).unwrap(), ["x-api-key"]);
    assert!(names(&["x-goog-api-key"], &request).is_err());
    request.url = "https://attacker.example/path".into();
    assert!(names(&["authorization"], &request).is_err());
    request.url = "https://api.example.com/path".into();
    request.headers = vec![("x-api-key".into(), "buyer".into())];
    assert!(names(&["x-api-key"], &request).is_err());
    request.headers.clear();
    request.tls.as_mut().unwrap().roots = HttpTrustRoots::Certificates { der_base64: vec![] };
    assert!(names(&["authorization"], &request).is_err());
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

struct SignedExchange {
    input: Vec<hellas_rpc::InputEventEnvelope>,
    output: Vec<hellas_rpc::OutputEventEnvelope>,
    verified: hellas_rpc::protocol::invocation::output::InvocationOutput,
    seller: hellas_auth::PublicKey,
}

impl SignedExchange {
    fn delivered(&self, request: &HttpFetchRequest) -> hellas_rpc::http_fetch::HttpFetchResponse {
        let output =
            hellas_rpc::protocol::invocation::fetch::decode_output(&self.verified, &self.seller)
                .unwrap();
        hellas_rpc::http_fetch::HttpFetchResponse::from_output(request, &output).unwrap()
    }
}

async fn signed_exchange(
    provider: &HttpFetchProvider,
    request: &HttpFetchRequest,
    replace: &[&str],
) -> Result<SignedExchange, Box<dyn std::error::Error>> {
    use hellas_auth::ProducerSigningKey;
    use hellas_channel::work::{Admitted, WorkBackend, admission::WorkAdmission};
    use hellas_executor::{
        Executor, ExecutorSpawnConfig, FetchRoute, FetchRouteEntry, FetchRouteRegistry,
    };
    use hellas_rpc::fetch::{FetchTarget, build_input_events_with_retention};
    use hellas_rpc::protocol::invocation::{Admission, fetch};
    use hellas_rpc::{Assurance, Retention};
    use hellas_store::content::{LocalStore, MemoryStore, Reservations, Scope};

    let buyer = ProducerSigningKey::from_secret_bytes([71; 32]).unwrap();
    let seller = ProducerSigningKey::from_secret_bytes([72; 32]).unwrap();
    let mut policy = hellas_channel::test_support::channel::fetch_policy();
    let [Admission::Fetch { admission }] = policy.admissions.as_mut_slice() else {
        panic!("Fetch fixture")
    };
    let target = if let Some(selection) = authority(replace) {
        let url = request.parsed_url()?;
        let mut op = hellas_fetch::resource::Operation::plain(&request.method, url.path(), 0, &[]);
        op.max_response_bytes = request.max_response_bytes;
        op.replace = selection.replace;
        op.response_headers = selection.response_headers;
        admission.route = fetch::FetchRoutePolicy::sealed_route("http", "request")?;
        admission.resource = Some(Box::new(fetch::SharedResource {
            resource: selection.resource,
            terms: hellas_fetch::HttpResource {
                origin: url.origin().ascii_serialization(),
                tls: request.tls.clone(),
                operations: vec![op],
            },
        }));
        FetchTarget::Resource {
            resource: selection.resource,
            operation: 0,
        }
    } else {
        admission.route =
            fetch::FetchRoutePolicy::open_fetch(request.tls.is_some(), vec!["localhost".into()]);
        FetchTarget::Generic
    };
    let contract = admission.contract.clone();
    let input_events = build_input_events_with_retention(
        target,
        "http",
        "request",
        &serde_json::to_vec(request)?,
        contract.manifest_id(),
        Assurance::ProducerSigned,
        &buyer,
        Retention::Ephemeral,
    )?;
    let prepared = fetch::prepare(
        &input_events,
        &contract,
        seller.public_key(),
        policy.canonical_bytes()?,
        [7; 32],
    )?;
    let facts = policy.admit(&prepared, &buyer.public_key())?;
    let mut routes = FetchRouteRegistry::new();
    routes.register(
        FetchRoute::new("http", "request"),
        FetchRouteEntry::new(
            Arc::new(provider.clone()),
            Arc::new(HttpFetchAdaptorFactory::new()?),
        )?,
    )?;
    let seller = Arc::new(seller);
    let executor =
        Executor::spawn_configured(ExecutorSpawnConfig::new(seller.clone(), routes), context())
            .await?;
    let admitted = Admitted::checked(
        prepared.clone(),
        &policy,
        facts,
        (
            LocalStore::Memory(MemoryStore::new(Reservations::ram(1 << 20))),
            Scope::Owner,
        ),
        WorkAdmission::payment(buyer.public_key()),
    )?;
    let output = executor.execute(admitted).await?;
    let verified = prepared
        .verify_output(&policy, &buyer.public_key(), &seller.public_key(), &output)?
        .output;
    Ok(SignedExchange {
        input: input_events,
        output,
        verified,
        seller: seller.public_key(),
    })
}

#[tokio::test]
async fn signed_204_accepts_an_origin_length_without_a_body() {
    let (mut request, _, _, server) = server_fixture(
        204,
        vec![],
        None,
        None,
        None,
        Some((
            b"HTTP/1.1 204 No Content\r\nContent-Length: 100\r\n\r\n".to_vec(),
            true,
        )),
    )
    .await;
    request.max_response_bytes = 2;
    let delivered = signed_exchange(&provider(), &request, &[])
        .await
        .unwrap()
        .delivered(&request);
    assert_eq!(delivered.status, 204);
    assert!(delivered.body.is_empty());
    assert!(delivered.headers.is_empty());
    assert_eq!(delivered.framing, HttpFraming::Length);
    server.abort();
}

#[tokio::test]
async fn only_head_and_not_modified_sign_a_representation_length() {
    for (method, reply, expected) in [
        (
            "HEAD",
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".as_slice(),
            true,
        ),
        (
            "GET",
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 100\r\n\r\n",
            true,
        ),
        (
            "HEAD",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 100\r\n\r\n",
            false,
        ),
    ] {
        let (mut request, _, _, task) =
            server_fixture(200, vec![], None, None, None, Some((reply.to_vec(), true))).await;
        request.method = method.into();
        request.max_response_bytes = 1;
        let response = signed_exchange(&provider(), &request, &[])
            .await
            .unwrap()
            .delivered(&request);
        assert!(response.body.is_empty());
        assert_eq!(
            response
                .headers
                .contains(&("content-length".into(), "100".into())),
            expected
        );
        task.abort();
    }
}

#[tokio::test]
async fn representation_lengths_are_normalized_or_fail_before_the_head_is_signed() {
    use hellas_rpc::protocol::invocation::{
        fetch,
        output::{FailureReason, Outcome},
    };
    for (method, status) in [("HEAD", 200), ("GET", 304)] {
        for (fields, expected) in [
            ("Content-Length: 0007, 7\r\nContent-Length: 07", Some("7")),
            (
                "Content-Length: 18446744073709551616",
                Some("18446744073709551616"),
            ),
            ("Content-Length: abc", None),
            ("Content-Length: 1, 2", None),
            ("Content-Length: 1\r\nContent-Length: 2", None),
            ("Content-Length: ", None),
        ] {
            let reply = format!("HTTP/1.1 {status} Test\r\n{fields}\r\n\r\n");
            let (mut request, _, _, task) = server_fixture(
                200,
                vec![],
                None,
                None,
                None,
                Some((reply.into_bytes(), true)),
            )
            .await;
            request.method = method.into();
            let exchange = signed_exchange(&provider(), &request, &[]).await.unwrap();
            if let Some(expected) = expected {
                assert_eq!(
                    exchange.delivered(&request).headers,
                    [("content-length".into(), expected.into())]
                );
            } else {
                assert_eq!(
                    exchange.verified.outcome,
                    Outcome::Failed(FailureReason::Execution),
                    "{fields}"
                );
                assert_eq!(fetch::http_events(&exchange.verified).unwrap().count(), 0);
            }
            task.abort();
        }
    }
}

#[tokio::test]
async fn signed_chunked_response_uses_the_decoded_bytes_and_omits_the_overridden_length() {
    let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 100\r\n\r\n1\r\no\r\n1\r\nk\r\n0\r\n\r\n";
    let (mut request, _, _, server) =
        server_fixture(200, vec![], None, None, None, Some((reply.to_vec(), true))).await;
    request.max_response_bytes = 2;
    let delivered = signed_exchange(&provider(), &request, &[])
        .await
        .unwrap()
        .delivered(&request);
    assert_eq!(delivered.status, 200);
    assert_eq!(delivered.body, b"ok");
    assert_eq!(delivered.framing, HttpFraming::ChunkedTerminator);
    assert!(
        !delivered
            .headers
            .iter()
            .any(|(name, _)| matches!(name.as_str(), "content-length" | "transfer-encoding"))
    );
    server.abort();
}

async fn signed_reply(reply: &[u8], close_notify: bool) -> (HttpFetchRequest, SignedExchange) {
    let (request, calls, _, task) = server_fixture(
        200,
        vec![],
        None,
        None,
        None,
        Some((reply.to_vec(), close_notify)),
    )
    .await;
    let exchange = signed_exchange(&provider(), &request, &[]).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    task.abort();
    (request, exchange)
}

#[tokio::test]
async fn only_an_orderly_close_completes_an_unframed_tls_body() {
    use hellas_fetch::http::HttpBodyEnd;
    use hellas_rpc::protocol::invocation::fetch;
    let reply = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nprefix";
    let (request, ok) = signed_reply(reply, true).await;
    assert_eq!(ok.delivered(&request).body, b"prefix");
    assert_eq!(
        fetch::http_body_end(&ok.verified).unwrap(),
        HttpBodyEnd::Complete(HttpFraming::Close)
    );
    let (_, cut) = signed_reply(reply, false).await;
    assert_eq!(
        fetch::http_body_end(&cut.verified).unwrap(),
        HttpBodyEnd::Cut
    );
    let events = fetch::http_events(&cut.verified)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(events.iter().any(|event| matches!(event, HttpResponseEvent::Body { base64 } if *base64 == STANDARD.encode(b"prefix"))));
}

async fn plaintext_origin() -> (tokio::net::TcpListener, HttpFetchProvider, HttpFetchRequest) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let request = HttpFetchRequest {
        method: "GET".into(),
        url: format!("http://localhost:{port}/"),
        tls: None,
        headers: vec![],
        body_base64: String::new(),
        max_response_bytes: 16,
    };
    let provider = HttpFetchProvider::new(
        HttpEgressPolicy {
            allowed_hosts: vec!["localhost".into()],
            plain_http_hosts: vec!["localhost".into()],
            allow_private_addresses: true,
        },
        vec![],
        context(),
    )
    .unwrap();
    (listener, provider, request)
}

async fn accept_get(listener: &tokio::net::TcpListener) -> tokio::net::TcpStream {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"GET / HTTP/1.1\r\n"));
    socket
}

/// A stopped Fetch job drops its provider stream (the executor breaks out of
/// its event loop on cancellation and drops the projection). That drop is the
/// abort: the upstream, still holding the body of an event stream, sees its
/// connection close and can stop work it no longer has a reader for.
#[tokio::test]
async fn dropping_the_response_stream_aborts_the_upstream_request() {
    let (listener, provider, request) = plaintext_origin().await;
    let upstream = tokio::spawn(async move {
        let mut socket = accept_get(&listener).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                  transfer-encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
        // A reader that went away reads as the end of the request stream.
        let mut byte = [0_u8; 1];
        socket.read(&mut byte).await
    });
    let response = provider.run(prepared(&request)).await.unwrap();
    assert_eq!(response.head.http.as_ref().unwrap().status, 200);
    assert!(!upstream.is_finished());
    drop(response);
    let read = tokio::select! {
        read = upstream => read.unwrap(),
        () = context().sleep(Duration::from_secs(5)) => {
            panic!("the upstream request outlived its dropped stream")
        }
    };
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
}

#[tokio::test]
async fn a_refused_plaintext_connection_reports_the_socket_error() {
    let (listener, provider, mut request) = plaintext_origin().await;
    drop(listener);
    request.url.push_str("?token=private");
    let error = provider.run(prepared(&request)).await.err().unwrap();
    assert_eq!(
        error.kind(),
        hellas_executor::FetchProviderErrorKind::Unavailable
    );
    assert_eq!(
        error.to_string(),
        "fetch provider failed: HTTP upstream: connection refused"
    );
}

#[tokio::test]
async fn a_malformed_head_is_a_provider_fault() {
    let (listener, provider, request) = plaintext_origin().await;
    let upstream = async {
        let mut socket = accept_get(&listener).await;
        socket
            .write_all(b"invalid head\r\n\r\nprivate body")
            .await
            .unwrap();
    };
    let (_, response) = tokio::join!(upstream, provider.run(prepared(&request)));
    let error = response.err().unwrap();
    assert_eq!(
        error.kind(),
        hellas_executor::FetchProviderErrorKind::Failed
    );
    assert_eq!(
        error.to_string(),
        "fetch provider failed: malformed HTTP response head"
    );
}

#[test]
fn transport_errors_report_timeouts_and_omit_private_details() {
    use std::io::{Error, ErrorKind};
    assert_eq!(
        transport_reason(&tower::timeout::error::Elapsed::new()),
        "connection timed out"
    );
    assert_eq!(
        transport_reason(&Error::from(ErrorKind::TimedOut)),
        "connection timed out"
    );
    let reset = Error::new(ErrorKind::ConnectionReset, "private details");
    assert_eq!(transport_reason(&reset), "connection reset");
}

/// An upstream that takes the request and never answers fails at the head
/// limit, not the exchange's total deadline, and as unreachable: it produced
/// nothing, so the outcome table pays zero. The clock is paused once the
/// upstream holds the request, so only `advance` and an idle runtime move it.
#[tokio::test]
async fn an_upstream_that_never_sends_a_head_fails_at_the_head_limit() {
    let (listener, provider, request) = plaintext_origin().await;
    let (received, request_read) = tokio::sync::oneshot::channel();
    let upstream = tokio::spawn(async move {
        let _silent = accept_get(&listener).await;
        received.send(()).unwrap();
        std::future::pending::<()>().await;
    });
    let call = tokio::spawn(async move { provider.run(prepared(&request)).await.map(|_| ()) });
    request_read.await.unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(599)).await;
    tokio::task::yield_now().await;
    assert!(!call.is_finished());
    tokio::time::advance(Duration::from_secs(1)).await;
    // With nothing else to run, a paused runtime jumps to its next timer:
    // this second, if the call is still waiting at the head limit.
    let error = tokio::select! {
        biased;
        result = call => result.unwrap().unwrap_err(),
        () = context().sleep(Duration::from_secs(1)) => {
            panic!("the call outlived the head limit")
        }
    };
    assert_eq!(
        error.kind(),
        hellas_executor::FetchProviderErrorKind::Unavailable
    );
    assert_eq!(
        error.to_string(),
        "fetch provider failed: HTTP response head timed out"
    );
    upstream.abort();
}

#[tokio::test]
async fn configured_silence_timeout_applies_between_body_chunks() {
    let (listener, provider, request) = plaintext_origin().await;
    let provider = provider.with_silence_timeout_seconds(std::num::NonZeroU32::new(3));
    let upstream = tokio::spawn(async move {
        let mut socket = accept_get(&listener).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
            .await
            .unwrap();
        socket
    });
    let mut response = provider.run(prepared(&request)).await.unwrap();
    let _socket = upstream.await.unwrap();
    assert_eq!(response.stream.next().await.unwrap().unwrap().len(), 1);
    tokio::time::pause();
    let clock = context();
    tokio::select! {
        _ = response.stream.next() => panic!("body timed out before three seconds"),
        () = clock.sleep(Duration::from_secs(2)) => {}
    }
    tokio::select! {
        next = response.stream.next() => {
            let error = next.unwrap().unwrap_err();
            assert!(error.to_string().contains("HTTP response timed out"));
        }
        () = clock.sleep(Duration::from_secs(2)) => panic!("body outlived the configured timeout"),
    }
}

#[tokio::test]
async fn plaintext_fin_completes_a_close_delimited_body_and_reset_cuts_it() {
    use hellas_fetch::http::HttpBodyEnd;
    use hellas_rpc::protocol::invocation::fetch;
    for reset in [false, true] {
        let (listener, provider, request) = plaintext_origin().await;
        let task = tokio::spawn(async move {
            let mut socket = accept_get(&listener).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nprefix")
                .await
                .unwrap();
            if reset {
                socket.set_zero_linger().unwrap();
            } else {
                socket.shutdown().await.unwrap();
            }
        });
        let exchange = signed_exchange(&provider, &request, &[]).await.unwrap();
        let end = fetch::http_body_end(&exchange.verified).unwrap();
        if reset {
            assert_eq!(end, HttpBodyEnd::Cut);
            assert!(fetch::http_events(&exchange.verified).unwrap().any(|event| matches!(event,
                Ok(HttpResponseEvent::Body { base64 }) if base64 == STANDARD.encode(b"prefix")
            )));
        } else {
            assert_eq!(end, HttpBodyEnd::Complete(HttpFraming::Close));
            assert_eq!(exchange.delivered(&request).body, b"prefix");
        }
        task.await.unwrap();
    }
}

#[tokio::test]
async fn only_the_final_head_is_signed_after_early_hints() {
    let (request, exchange) = signed_reply(b"HTTP/1.1 103 Early Hints\r\nLink: ignored\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
    let response = exchange.delivered(&request);
    assert_eq!(response.status, 200);
    assert!(response.headers.is_empty());
    assert_eq!(response.body, b"ok");
}

#[tokio::test]
async fn incomplete_framed_bodies_sign_a_cut() {
    for reply in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
    ] {
        let (_, cut) = signed_reply(reply, true).await;
        assert_eq!(
            hellas_rpc::protocol::invocation::fetch::http_body_end(&cut.verified).unwrap(),
            hellas_fetch::http::HttpBodyEnd::Cut
        );
    }
}

#[tokio::test]
async fn a_closed_pooled_connection_allows_the_next_call_once() {
    let (listener, provider, request) = plaintext_origin().await;
    let (close, idle) = tokio::sync::oneshot::channel();
    let (closed, ready) = tokio::sync::oneshot::channel();
    let origin = tokio::spawn(async move {
        let mut first = accept_get(&listener).await;
        first
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
            .await
            .unwrap();
        idle.await.unwrap();
        first.shutdown().await.unwrap();
        drop(first);
        closed.send(()).unwrap();
        let mut second = accept_get(&listener).await;
        second
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
            .await
            .unwrap();
    });
    let first = signed_exchange(&provider, &request, &[]).await.unwrap();
    assert_eq!(first.delivered(&request).body, b"one");
    close.send(()).unwrap();
    ready.await.unwrap();
    let second = signed_exchange(&provider, &request, &[]).await.unwrap();
    assert_eq!(second.delivered(&request).body, b"two");
    origin.await.unwrap();
}

#[tokio::test]
async fn a_cut_after_an_upstream_post_never_replays_the_request() {
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab";
    let (mut request, calls, _, task) =
        server_fixture(200, vec![], None, None, None, Some((reply.to_vec(), false))).await;
    request.method = "POST".into();
    request.body_base64 = STANDARD.encode(b"job");
    let exchange = signed_exchange(&provider(), &request, &[]).await.unwrap();
    assert_eq!(
        hellas_rpc::protocol::invocation::fetch::http_body_end(&exchange.verified).unwrap(),
        hellas_fetch::http::HttpBodyEnd::Cut
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test]
async fn reset_content_signs_its_actual_framing_and_requires_an_empty_body() {
    for (suffix, expected) in [
        ("Content-Length: 0\r\n\r\n", HttpFraming::Length),
        (
            "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            HttpFraming::ChunkedTerminator,
        ),
        ("Connection: close\r\n\r\n", HttpFraming::Close),
    ] {
        let reply = format!("HTTP/1.1 205 Reset Content\r\n{suffix}");
        let (request, empty) = signed_reply(reply.as_bytes(), true).await;
        let response = empty.delivered(&request);
        assert_eq!(response.status, 205);
        assert!(response.body.is_empty() && response.headers.is_empty());
        assert_eq!(response.framing, expected);
    }
    let (_, incomplete) = signed_reply(b"HTTP/1.1 205 Reset Content\r\n\r\n", false).await;
    assert_eq!(
        hellas_rpc::protocol::invocation::fetch::http_body_end(&incomplete.verified).unwrap(),
        hellas_fetch::http::HttpBodyEnd::Cut
    );
    let (_, cut) = signed_reply(
        b"HTTP/1.1 205 Reset Content\r\nContent-Length: 1\r\n\r\nx",
        true,
    )
    .await;
    assert_eq!(
        hellas_rpc::protocol::invocation::fetch::http_body_end(&cut.verified).unwrap(),
        hellas_fetch::http::HttpBodyEnd::Cut
    );
}

#[tokio::test]
async fn signed_head_marks_non_ascii_values_and_preserves_end_to_end_fields() {
    let (request, exchange) = signed_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Disposition: caf\xe9\r\nX-Public: yes\r\nConnection: x-hop\r\nX-Hop: omit\r\nVia: omit\r\nX-Real-IP: omit\r\nSet-Cookie: omit\r\n\r\nok", true).await;
    let response = exchange.delivered(&request);
    assert!(response.dropped_non_ascii);
    assert_eq!(response.headers, [("x-public".into(), "yes".into())]);
    assert_eq!(response.body, b"ok");
}

#[tokio::test]
async fn tabs_are_preserved_without_marking_a_dropped_field() {
    let (request, exchange) = signed_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Label: one\ttwo\r\nProxy-Authenticate: ignored\r\nProxy-Authorization: ignored\r\nTrailer: X-Sum\r\n\r\n", true).await;
    let response = exchange.delivered(&request);
    assert!(!response.dropped_non_ascii);
    assert_eq!(response.headers, [("x-label".into(), "one\ttwo".into())]);
}

#[tokio::test]
async fn signed_response_head_accepts_128_fields() {
    let mut wire = String::from("HTTP/1.1 200 OK\r\n");
    for n in 0..128 {
        wire.push_str(&format!("X-Public-{n}: ok\r\n"));
    }
    wire.push_str("\r\n");
    let (request, exchange) = signed_reply(wire.as_bytes(), true).await;
    let response = exchange.delivered(&request);
    assert_eq!(response.headers.len(), 128);
    assert!(!response.dropped_non_ascii);
}

#[tokio::test]
async fn oversized_origin_heads_sign_an_execution_failure_without_a_head() {
    use hellas_rpc::protocol::invocation::{
        fetch,
        output::{FailureReason, Outcome},
    };
    for fields in [
        "X-Public: ok\r\n".repeat(129),
        format!("X-Public: {}\r\n", "x".repeat(16 * 1024)),
    ] {
        let reply = format!("HTTP/1.1 200 OK\r\n{fields}\r\n");
        let (_, exchange) = signed_reply(reply.as_bytes(), true).await;
        assert_eq!(
            exchange.verified.outcome,
            Outcome::Failed(FailureReason::Execution)
        );
        assert_eq!(fetch::http_events(&exchange.verified).unwrap().count(), 0);
    }
}

#[tokio::test]
async fn signed_request_owns_accept_and_no_trace_or_forwarding_fields_are_added() {
    #[cfg(feature = "otel")]
    let _subscriber = {
        use opentelemetry::trace::TracerProvider as _;
        use tracing_subscriber::prelude::*;
        opentelemetry::global::set_text_map_propagator(
            opentelemetry_sdk::propagation::TraceContextPropagator::new(),
        );
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let dispatch = hellas_rpc::observe::scoped_dispatch(
            tracing_subscriber::registry()
                .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("fetch"))),
        );
        tracing::dispatcher::set_default(&dispatch)
    };
    for accept in [None, Some("application/json")] {
        let (send, mut recv) = tokio::sync::mpsc::unbounded_channel();
        let (mut request, _, _, task) =
            server_fixture(200, b"ok".to_vec(), None, None, Some(send), None).await;
        if let Some(value) = accept {
            request.headers.push(("accept".into(), value.into()));
        }
        let exchange = signed_exchange(&provider(), &request, &[]).await.unwrap();
        assert_eq!(exchange.delivered(&request).body, b"ok");
        let bytes = recv.recv().await.unwrap();
        let sent = std::str::from_utf8(&bytes).unwrap();
        let fields = sent
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(": "))
            .collect::<Vec<_>>();
        assert!(
            fields
                .iter()
                .all(|(k, _)| matches!(*k, "host" | "content-length" | "accept")),
            "{fields:?}"
        );
        assert_eq!(
            fields.iter().find(|(k, _)| *k == "accept").map(|(_, v)| *v),
            accept
        );
        task.abort();
    }
}

#[tokio::test]
async fn forbidden_signed_requests_fail_admission_before_egress() {
    let (mut request, calls, _, task) = server(200, vec![], None).await;
    for (name, value) in [
        ("forwarded", "test"),
        ("via", "test"),
        ("x-forwarded-for", "test"),
        ("x-real-ip", "test"),
        ("traceparent", "test"),
        ("tracestate", "test"),
        ("x-hellas-test", "test"),
        ("expect", "100-continue"),
        ("proxy-test", "test"),
        ("sec-test", "test"),
        ("x-method-override", "trace"),
    ] {
        request.headers = vec![(name.into(), value.into())];
        assert!(
            signed_exchange(&provider(), &request, &[]).await.is_err(),
            "{name}"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    task.abort();
}

#[tokio::test]
async fn signed_redirect_preserves_coding_and_encoded_bytes_without_following() {
    let (target, calls, _, task) = server(200, vec![], None).await;
    let encoded = [
        0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0xcb, 0xcf, 6, 0, 0x47, 0xdd, 0xdc, 0x79, 2, 0, 0, 0,
    ];
    let mut reply = format!("HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", target.url, encoded.len()).into_bytes();
    reply.extend(encoded);
    let (request, exchange) = signed_reply(&reply, true).await;
    let response = exchange.delivered(&request);
    assert_eq!(response.status, 302);
    assert_eq!(response.framing, HttpFraming::Length);
    assert_eq!(response.body, encoded);
    assert!(
        response
            .headers
            .contains(&("content-encoding".into(), "gzip".into()))
    );
    assert!(response.headers.contains(&("location".into(), target.url)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    task.abort();
}

/// Offline demonstration: the TLS upstream sees the provider's credential;
/// the secret is absent from the signed buyer request.
#[tokio::test]
async fn provider_injects_secret_without_disclosing_it_to_the_buyer() {
    const SECRET: &str = "Bearer provider-only-demo-key";
    let (capture, mut captured) = tokio::sync::mpsc::unbounded_channel();
    let (request, calls, _, server) = server_fixture(
        200,
        b"upstream response".to_vec(),
        None,
        None,
        Some(capture),
        None,
    )
    .await;
    let url = request.parsed_url().unwrap();
    let provider = HttpFetchProvider::new(
        HttpEgressPolicy {
            plain_http_hosts: vec![],
            allowed_hosts: vec!["localhost".into()],
            allow_private_addresses: true,
        },
        vec![
            HttpCredential {
                trust_roots: request.tls.as_ref().unwrap().roots.clone(),
                origin: url.origin().ascii_serialization(),
                header_name: "authorization".into(),
                header_value: HttpSecret::Value(SECRET.into()),
            },
            HttpCredential {
                trust_roots: request.tls.as_ref().unwrap().roots.clone(),
                origin: url.origin().ascii_serialization(),
                header_name: "x-vendor-account".into(),
                header_value: HttpSecret::Value("private".into()),
            },
        ],
        context(),
    )
    .unwrap();
    let mut substituted = request.clone();
    substituted.tls.as_mut().unwrap().roots = HttpTrustRoots::WebPki;
    assert!(
        provider
            .run(authorised(&substituted, &["authorization"]))
            .await
            .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let exchange = signed_exchange(&provider, &request, &["authorization"])
        .await
        .unwrap();
    let delivered = exchange.delivered(&request);
    let input_events = exchange.input;
    let output_events = exchange.output;
    assert_eq!(delivered.body, b"upstream response");
    assert!(
        delivered
            .headers
            .contains(&("content-encoding".into(), "identity".into()))
    );
    assert!(
        delivered
            .headers
            .contains(&("x-public-marker".into(), "visible".into()))
    );
    for name in [
        "authorization",
        "openai-project",
        "x-vendor-account",
        "anthropic-organization-id",
        "etag",
        "x-request-id",
        "set-cookie",
        "connection",
        "x-local-marker",
    ] {
        assert!(!delivered.headers.iter().any(|(n, _)| n == name), "{name}");
    }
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
    assert!(
        provider
            .run(authorised(&forbidden, &["authorization"]))
            .await
            .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    server.abort();
}

async fn authorised_headers(replace: &[&str]) -> String {
    let (capture, mut captured) = tokio::sync::mpsc::unbounded_channel();
    let (request, _, _, server) =
        server_fixture(200, b"ok".to_vec(), None, None, Some(capture), None).await;
    let url = request.parsed_url().unwrap();
    let credential = |header_name: &str, secret: &str| HttpCredential {
        origin: url.origin().ascii_serialization(),
        trust_roots: request.tls.as_ref().unwrap().roots.clone(),
        header_name: header_name.into(),
        header_value: secret.into(),
    };
    let provider = HttpFetchProvider::new(
        HttpEgressPolicy {
            plain_http_hosts: vec![],
            allowed_hosts: vec!["localhost".into()],
            allow_private_addresses: true,
        },
        vec![
            credential("authorization", "Bearer FIRST"),
            credential("x-api-key", "SECOND"),
        ],
        context(),
    )
    .unwrap();
    assert_eq!(
        collect(provider.run(authorised(&request, replace)).await.unwrap()).await,
        b"ok"
    );
    let headers = String::from_utf8(captured.recv().await.unwrap()).unwrap();
    server.abort();
    headers
}

#[tokio::test]
async fn only_the_authorised_headers_are_sent() {
    let headers = authorised_headers(&["x-api-key"]).await;
    assert!(headers.contains("x-api-key: SECOND\r\n"));
    assert!(!headers.contains("authorization:"));
    let headers = authorised_headers(&[]).await;
    assert!(!headers.contains("x-api-key:") && !headers.contains("authorization:"));
}

#[test]
fn one_credential_per_origin_and_header() {
    let credential = HttpCredential {
        origin: "https://example.com".into(),
        trust_roots: HttpTrustRoots::WebPki,
        header_name: "authorization".into(),
        header_value: "Bearer FIRST".into(),
    };
    let mut other = credential.clone();
    let certificate = generate_simple_self_signed(vec!["example.com".into()]).unwrap();
    other.trust_roots = HttpTrustRoots::Certificates {
        der_base64: vec![STANDARD.encode(certificate.cert.der())],
    };
    let new =
        |credentials| HttpFetchProvider::new(HttpEgressPolicy::default(), credentials, context());
    assert!(new(vec![credential.clone(), other.clone()]).is_err());
    other.header_name = "x-api-key".into();
    assert!(new(vec![credential.clone(), other]).is_ok());
    let mut reserved = credential;
    reserved.header_name = "host".into();
    assert!(new(vec![reserved]).is_err());
}

#[tokio::test]
async fn an_unknown_oversized_response_ends_with_typed_caller_limit() {
    let (mut request, _, _, task) = server_fixture(
        200,
        vec![],
        None,
        None,
        None,
        Some((
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n".to_vec(),
            true,
        )),
    )
    .await;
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

/// The signed byte limit at its boundary, for both framings. A body one
/// byte under or exactly at the limit is delivered whole. One byte over
/// signs its head, then its stream stops with `CallerLimit` having
/// delivered no more than the limit, whether its length was declared or not.
#[tokio::test]
async fn the_signed_byte_limit_admits_its_own_size_and_cuts_one_more() {
    use hellas_executor::FetchProviderErrorKind;
    const LIMIT: u32 = 64;
    let body = |size: u32| (0..size).map(|n| n as u8).collect::<Vec<_>>();
    let fixture = |size: u32, chunked: bool| {
        let wire = chunked.then(|| {
            let mut reply =
                format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{size:x}\r\n")
                    .into_bytes();
            reply.extend(body(size));
            reply.extend_from_slice(b"\r\n0\r\n\r\n");
            (reply, true)
        });
        server_fixture(200, body(size), None, None, None, wire)
    };
    for chunked in [false, true] {
        for size in [LIMIT - 1, LIMIT] {
            let (mut request, _, _, task) = fixture(size, chunked).await;
            request.max_response_bytes = LIMIT;
            let response = provider().run(prepared(&request)).await.unwrap();
            assert_eq!(
                collect(response).await,
                body(size),
                "size={size} chunked={chunked}"
            );
            task.abort();
        }
        let (mut request, _, _, task) = fixture(LIMIT + 1, chunked).await;
        request.max_response_bytes = LIMIT;
        let mut response = provider().run(prepared(&request)).await.unwrap();
        assert_eq!(response.head.http.as_ref().unwrap().status, 200);
        let mut delivered = 0;
        let error = loop {
            match response.stream.next().await {
                Some(Ok(chunk)) => delivered += chunk.len(),
                Some(Err(error)) => break error,
                None => panic!("an over-limit stream must not complete (chunked={chunked})"),
            }
        };
        assert_eq!(
            error.kind(),
            FetchProviderErrorKind::CallerLimit,
            "chunked={chunked}"
        );
        assert!(delivered <= LIMIT as usize, "chunked={chunked}");
        task.abort();
    }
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
    held_token_endpoint(replies, None).await
}

/// [`token_endpoint`], holding its first reply until `release` fires.
async fn held_token_endpoint(
    replies: Vec<(u16, String)>,
    mut release: Option<tokio::sync::oneshot::Receiver<()>>,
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
        rustls::crypto::aws_lc_rs::default_provider(),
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
            if let Some(release) = release.take() {
                release.await.unwrap();
            }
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

fn unix_now() -> u64 {
    use commonware_runtime::Clock as _;
    context()
        .current()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A sign-in made at the token endpoint under `base`.
fn stored_login(base: &str, access: &str, refresh: &str, expires_at: u64) -> Login {
    Login {
        login: LoginProvider::Xai,
        token_url: format!("{base}/oauth/token"),
        client_id: "client".into(),
        access_token: access.to_owned().into(),
        refresh_token: refresh.to_owned().into(),
        expires_at,
    }
}

/// A headless sign-in store holding an expired access token.
fn login_store(directory: &tempfile::TempDir, base: &str) -> hellas_private::SecretStore {
    hellas_private::restrict_directory(directory.path()).unwrap();
    let store = hellas_private::SecretStore::headless_files(directory.path().into(), LOGIN_SERVICE)
        .unwrap();
    stored_login(base, "stale", "refresh-1", 0)
        .save(&store, "work")
        .unwrap();
    store
}

/// An xAI sign-in for client `client` whose issuer is `base`.
fn binding(base: &str) -> oauth::Binding {
    OAuthLogin {
        login: LoginProvider::Xai,
        account: None,
        client_id: Some("client".into()),
        directory: None,
    }
    .binding(base)
    .unwrap()
}

fn oauth_source(
    store: &hellas_private::SecretStore,
    roots: HttpTrustRoots,
    base: &str,
) -> HttpSecret {
    HttpSecret::OAuth {
        refresher: oauth::Refresher::shared(store.clone(), "work".into(), roots).unwrap(),
        binding: binding(base),
        prefix: "Bearer ".into(),
    }
}

#[tokio::test]
async fn oauth_refreshes_ahead_of_expiry_and_writes_rotation_back_to_the_store() {
    let directory = tempfile::tempdir().unwrap();
    // The first token carries its expiry only as a JWT claim, inside the
    // refresh margin, and rotates the refresh token. The second states a
    // lifetime far beyond the 24 hour bound and keeps the refresh token.
    let jwt = format!(
        "e30.{}.sig",
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!(r#"{{"exp":{}}}"#, unix_now() + 10))
    );
    let replies = vec![
        (
            200,
            format!(
                r#"{{"access_token":"{jwt}","token_type":"Bearer","refresh_token":"refresh-2"}}"#
            ),
        ),
        (
            200,
            format!(
                r#"{{"access_token":"access-2","token_type":"bearer","expires_in":{}}}"#,
                u64::MAX
            ),
        ),
    ];
    let (roots, base, mut forms, token_server) = token_endpoint(replies).await;
    let store = login_store(&directory, &base);
    let (capture, mut captured) = tokio::sync::mpsc::unbounded_channel();
    let (request, _, _, upstream) =
        server_fixture(200, b"ok".to_vec(), None, None, Some(capture), None).await;
    let origin = request.parsed_url().unwrap().origin().ascii_serialization();
    let provider = HttpFetchProvider::new(
        HttpEgressPolicy {
            plain_http_hosts: vec![],
            allowed_hosts: vec!["localhost".into()],
            allow_private_addresses: true,
        },
        vec![HttpCredential {
            origin,
            trust_roots: request.tls.as_ref().unwrap().roots.clone(),
            header_name: "authorization".into(),
            header_value: oauth_source(&store, roots, &base),
        }],
        context(),
    )
    .unwrap();
    let mut sent = Vec::new();
    for _ in 0..3 {
        collect(
            provider
                .run(authorised(&request, &["authorization"]))
                .await
                .unwrap(),
        )
        .await;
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
            format!("Bearer {jwt}"),
            "Bearer access-2".to_owned(),
            "Bearer access-2".to_owned(),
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
            stored.login,
        ),
        ("access-2", "refresh-2", "client", LoginProvider::Xai)
    );
    // The stated lifetime is clamped to 24 hours, without overflowing.
    let day = oauth::MAX_LIFETIME.as_secs();
    assert!((unix_now() + day - 60..=unix_now() + day).contains(&stored.expires_at));
    // A restarted provider reuses the stored token without refreshing.
    drop(provider);
    let restarted = oauth_source(&store, HttpTrustRoots::WebPki, &base);
    assert_eq!(
        restarted.resolve(&context()).await.unwrap().as_str(),
        "Bearer access-2"
    );
    upstream.abort();
}

#[tokio::test]
async fn refused_refresh_names_status_and_error_code_but_not_the_body_then_cools_down() {
    let directory = tempfile::tempdir().unwrap();
    let replies = vec![(
        400,
        r#"{"error":"invalid_grant","error_description":"PRIVATE-PAYLOAD"}"#.into(),
    )];
    let (roots, base, mut forms, token_server) = token_endpoint(replies).await;
    let source = oauth_source(&login_store(&directory, &base), roots, &base);
    let context = context();
    let first = source.resolve(&context).await.unwrap_err().to_string();
    assert!(
        first.contains("token refresh failed: HTTP 400, OAuth error invalid_grant"),
        "{first}"
    );
    let second = source.resolve(&context).await.unwrap_err().to_string();
    assert!(second.contains("cooling down"), "{second}");
    for error in [first, second] {
        assert!(!error.contains("PRIVATE-PAYLOAD"));
    }
    forms.recv().await.unwrap();
    token_server.await.unwrap();
    assert!(forms.recv().await.is_none());
}

/// Once the vendor rotates the refresh token, the new one is never lost: a
/// store that refuses the save leaves it in memory, serving and retried,
/// and a response without an expiry is stored before it is refused.
#[cfg(unix)]
#[tokio::test]
async fn a_rotated_refresh_token_survives_a_failing_store_and_a_missing_expiry() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().unwrap();
    // The first token expires inside the refresh margin, so the second
    // refresh starts from the refresh token only memory holds.
    let soon = format!(
        "e30.{}.sig",
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!(r#"{{"exp":{}}}"#, unix_now() + 10))
    );
    let replies = vec![
        (
            200,
            format!(
                r#"{{"access_token":"{soon}","token_type":"Bearer","refresh_token":"refresh-2"}}"#
            ),
        ),
        (
            200,
            r#"{"access_token":"access-2","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-3"}"#.into(),
        ),
    ];
    let (roots, base, mut forms, token_server) = token_endpoint(replies).await;
    let store = login_store(&directory, &base);
    let service = directory.path().join(LOGIN_SERVICE);
    let mode = |mode| std::fs::set_permissions(&service, std::fs::Permissions::from_mode(mode));
    let source = oauth_source(&store, roots, &base);
    let context = context();
    // The store can be read but no longer written: each refresh reports the
    // failed save, and the store keeps the original sign-in.
    mode(0o500).unwrap();
    for _ in 0..2 {
        let error = source.resolve(&context).await.unwrap_err().to_string();
        assert!(error.contains("sign-in store"), "{error}");
        assert_eq!(
            Login::load(&store, "work").unwrap().refresh_token.as_str(),
            "refresh-1"
        );
    }
    // The newest token is served from memory while the save keeps failing.
    assert_eq!(
        source.resolve(&context).await.unwrap().as_str(),
        "Bearer access-2"
    );
    mode(0o700).unwrap();
    assert_eq!(
        source.resolve(&context).await.unwrap().as_str(),
        "Bearer access-2"
    );
    let stored = Login::load(&store, "work").unwrap();
    assert_eq!(
        (stored.access_token.as_str(), stored.refresh_token.as_str()),
        ("access-2", "refresh-3")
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
    assert!(forms.recv().await.is_none());

    let directory = tempfile::tempdir().unwrap();
    let replies = vec![(
        200,
        r#"{"access_token":"opaque","token_type":"Bearer","refresh_token":"refresh-2"}"#.into(),
    )];
    let (roots, base, _forms, token_server) = token_endpoint(replies).await;
    let store = login_store(&directory, &base);
    let error = oauth_source(&store, roots, &base)
        .resolve(&context)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("token expiry unavailable"), "{error}");
    token_server.await.unwrap();
    assert_eq!(
        Login::load(&store, "work").unwrap().refresh_token.as_str(),
        "refresh-2"
    );
}

/// Two upstreams on one account share one refresher, so one expired token
/// costs one refresh and its rotating refresh token is sent once.
#[tokio::test]
async fn two_upstreams_on_one_account_refresh_once() {
    let directory = tempfile::tempdir().unwrap();
    let replies = vec![(
        200,
        r#"{"access_token":"access-1","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-2"}"#.into(),
    )];
    let (roots, base, mut forms, token_server) = token_endpoint(replies).await;
    let store = login_store(&directory, &base);
    let first = oauth_source(&store, roots.clone(), &base);
    let second = oauth_source(&store, roots, &base);
    let (HttpSecret::OAuth { refresher: a, .. }, HttpSecret::OAuth { refresher: b, .. }) =
        (&first, &second)
    else {
        unreachable!()
    };
    assert!(Arc::ptr_eq(a, b));
    let context = context();
    let (one, two) = tokio::join!(first.resolve(&context), second.resolve(&context));
    assert_eq!(
        [one.unwrap().as_str(), two.unwrap().as_str()],
        ["Bearer access-1", "Bearer access-1"]
    );
    forms.recv().await.unwrap();
    token_server.await.unwrap();
    assert!(forms.recv().await.is_none());
    // Configured upstreams naming one entry share it too.
    let config = || HttpSecretConfig {
        oauth: Some(OAuthLogin {
            login: LoginProvider::Xai,
            account: Some("work".into()),
            client_id: None,
            directory: Some(directory.path().into()),
        }),
        ..Default::default()
    };
    let (HttpSecret::OAuth { refresher: a, .. }, HttpSecret::OAuth { refresher: b, .. }) = (
        config().into_secret().unwrap(),
        config().into_secret().unwrap(),
    ) else {
        unreachable!()
    };
    assert!(Arc::ptr_eq(&a, &b));
}

/// A refresh that answers after the entry changed does not overwrite it: a
/// sign-out stays signed out, and a new sign-in is adopted.
#[tokio::test]
async fn a_refresh_never_undoes_a_sign_out_or_a_new_sign_in() {
    for signed_out in [true, false] {
        let directory = tempfile::tempdir().unwrap();
        let (release, held) = tokio::sync::oneshot::channel();
        let replies = vec![(
            200,
            r#"{"access_token":"access-1","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-2"}"#.into(),
        )];
        let (roots, base, mut forms, token_server) = held_token_endpoint(replies, Some(held)).await;
        let store = login_store(&directory, &base);
        let source = oauth_source(&store, roots, &base);
        let resolving = tokio::spawn(async move { source.resolve(&context()).await });
        forms.recv().await.unwrap();
        if signed_out {
            assert!(store.delete("work").unwrap());
        } else {
            stored_login(&base, "access-new", "refresh-new", unix_now() + 3600)
                .save(&store, "work")
                .unwrap();
        }
        release.send(()).unwrap();
        let resolved = resolving.await.unwrap();
        token_server.await.unwrap();
        if signed_out {
            let error = resolved.unwrap_err().to_string();
            assert!(error.contains("signed out"), "{error}");
            assert!(store.get("work").unwrap().is_none());
        } else {
            assert_eq!(resolved.unwrap().as_str(), "Bearer access-new");
            let stored = Login::load(&store, "work").unwrap();
            assert_eq!(stored.refresh_token.as_str(), "refresh-new");
        }
    }
}

/// A stored sign-in is used only by an upstream configured for the same
/// vendor, client and token endpoint.
#[tokio::test]
async fn a_sign_in_made_for_another_vendor_client_or_endpoint_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    hellas_private::restrict_directory(directory.path()).unwrap();
    let store = hellas_private::SecretStore::headless_files(directory.path().into(), LOGIN_SERVICE)
        .unwrap();
    let source = |login, client_id: Option<&str>| {
        HttpSecretConfig {
            oauth: Some(OAuthLogin {
                login,
                account: Some("work".into()),
                client_id: client_id.map(Into::into),
                directory: Some(directory.path().into()),
            }),
            prefix: "Bearer ".into(),
            ..Default::default()
        }
        .into_secret()
        .unwrap()
    };
    let context = context();
    let fresh = unix_now() + 3600;
    stored_login("https://auth.x.ai/oauth2", "access", "refresh", fresh)
        .save(&store, "work")
        .unwrap();
    for client in [None, Some("client")] {
        assert_eq!(
            source(LoginProvider::Xai, client)
                .resolve(&context)
                .await
                .unwrap()
                .as_str(),
            "Bearer access"
        );
    }
    let mismatched = [
        source(LoginProvider::Openai, None),
        source(LoginProvider::Xai, Some("other")),
    ];
    for secret in &mismatched {
        let error = secret.resolve(&context).await.unwrap_err().to_string();
        assert!(error.contains("hellas upstreams login again"), "{error}");
    }
    stored_login("https://auth.example", "access", "refresh", fresh)
        .save(&store, "work")
        .unwrap();
    // With the refresher holding the first sign-in gone, the next one reads
    // the new entry.
    drop(mismatched);
    let error = source(LoginProvider::Xai, None)
        .resolve(&context)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("hellas upstreams login again"), "{error}");
}

/// Runs a sign-in against the fake server and checks what it showed.
async fn sign_in_with(
    provider: LoginProvider,
    replies: Vec<(u16, String)>,
    shown: &str,
) -> (Login, String, Vec<String>) {
    let (result, base, received) = try_sign_in(provider, replies).await;
    let (login, seen) = result.unwrap();
    assert_eq!(seen.unwrap(), shown.replace("{base}", &base));
    (login, base, received)
}

/// A sign-in against the fake server: its result with what it showed, the
/// server's origin and the requests it received.
async fn try_sign_in(
    provider: LoginProvider,
    replies: Vec<(u16, String)>,
) -> (
    Result<(Login, Option<String>), FetchProviderError>,
    String,
    Vec<String>,
) {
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
    .await;
    if login.is_ok() {
        server.await.unwrap();
    } else {
        server.abort();
    }
    let mut received = Vec::new();
    while let Ok(request) = requests.try_recv() {
        received.push(request);
    }
    (login.map(|login| (login, seen)), base, received)
}

const ISSUED: &str = r#"{"access_token":"access-1","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-1"}"#;

#[tokio::test]
async fn xai_device_sign_in_stores_refreshes_into_and_logs_out_of_our_store() {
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
    use commonware_runtime::Clock as _;
    let started = context().current();
    let (login, base, requests) =
        sign_in_with(LoginProvider::Xai, replies, "{base}/device ABCD-EFGH").await;
    // A zero interval still waits the one second minimum between polls.
    assert!(
        context().current().duration_since(started).unwrap() >= std::time::Duration::from_secs(1)
    );
    assert_eq!(requests[0], "get /.well-known/openid-configuration ");
    assert_eq!(
        requests[1],
        "post /oauth2/device/code scope=offline_access+api%3Aaccess&client_id=client"
    );
    let poll = "post /oauth2/token grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=device-1&client_id=client";
    assert_eq!(requests[2..], [poll, poll]);
    assert_eq!(
        (
            login.login,
            login.token_url.as_str(),
            login.client_id.as_str()
        ),
        (
            LoginProvider::Xai,
            format!("{base}/oauth2/token").as_str(),
            "client"
        )
    );
    // The stored sign-in round-trips and serves requests without a refresh.
    let directory = tempfile::tempdir().unwrap();
    hellas_private::restrict_directory(directory.path()).unwrap();
    let config = OAuthLogin {
        login: LoginProvider::Xai,
        account: Some("grok".into()),
        client_id: None,
        directory: Some(directory.path().into()),
    };
    let (store, account) = config.entry().unwrap();
    assert_eq!(account, "grok");
    login.save(&store, &account).unwrap();
    // Only Hellas's own service directory holds it.
    assert!(directory.path().join(LOGIN_SERVICE).is_dir());
    let serving = || HttpSecret::OAuth {
        refresher: oauth::Refresher::shared(store.clone(), account.clone(), HttpTrustRoots::WebPki)
            .unwrap(),
        binding: config.binding(&base).unwrap(),
        prefix: "Bearer ".into(),
    };
    let secret = serving();
    assert_eq!(
        secret.resolve(&context()).await.unwrap().as_str(),
        "Bearer access-1"
    );
    // Logout deletes the entry. A running node keeps the access token it
    // holds until that expires and nothing more: once it is gone, a new
    // one has nothing to send.
    assert!(store.delete(&account).unwrap());
    assert_eq!(
        secret.resolve(&context()).await.unwrap().as_str(),
        "Bearer access-1"
    );
    drop(secret);
    let error = serving().resolve(&context()).await.unwrap_err().to_string();
    assert!(error.contains("hellas upstreams login"), "{error}");
}

/// What the vendor's server sends is bounded: discovered endpoints stay on
/// the issuer's origin and only a short printable user code is shown.
#[tokio::test]
async fn sign_in_refuses_foreign_endpoints_and_unprintable_codes() {
    for endpoint in [
        "https://elsewhere.example/oauth2/token",
        "http://localhost/oauth2/token",
    ] {
        let replies = vec![(
            200,
            format!(
                r#"{{"device_authorization_endpoint":"{{base}}/oauth2/device/code","token_endpoint":"{endpoint}"}}"#
            ),
        )];
        let (result, _, requests) = try_sign_in(LoginProvider::Xai, replies).await;
        let error = result.err().unwrap().to_string();
        assert!(error.contains("issuer's origin"), "{error}");
        assert_eq!(requests.len(), 1);
    }
    for code in [r"\u001b]0;owned\u0007", "", &"A".repeat(33), "AB CD"] {
        let replies = vec![(
            200,
            format!(r#"{{"device_auth_id":"auth-1","user_code":"{code}","interval":"5"}}"#),
        )];
        let (result, _, _) = try_sign_in(LoginProvider::Openai, replies).await;
        let error = result.err().unwrap().to_string();
        assert!(error.contains("unprintable user code"), "{error}");
    }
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
        (
            login.login,
            login.token_url,
            login.access_token.as_str(),
            login.refresh_token.as_str()
        ),
        (
            LoginProvider::Openai,
            format!("{base}/oauth/token"),
            "access-1",
            "refresh-1"
        )
    );
}
