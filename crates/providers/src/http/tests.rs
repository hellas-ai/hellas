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
    wire_response: Option<&'static [u8]>,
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
                    if let Some(reply) = wire_response {
                        let _ = socket.write_all(reply).await;
                        let _ = socket.shutdown().await;
                        return;
                    }
                    let header = format!(
                        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: keep-alive, X-Local-Marker\r\nX-Local-Marker: private\r\nX-Hellas-Provider: private\r\nX-Hellas-Commitment-Bin: private\r\nVia: proxy\r\nForwarded: by=proxy\r\nX-Forwarded-For: proxy\r\nTraceparent: origin-trace\r\nTracestate: origin=trace\r\nAuthorization: private\r\nOpenAI-Project: private\r\nAnthropic-Organization-Id: private\r\nX-Vendor-Account: private\r\nSet-Cookie: private\r\nX-Public-Marker: visible\r\nETag: v1\r\nWWW-Authenticate: Bearer\r\nX-RateLimit-Remaining: 2\r\nX-Request-Id: abc\r\n{location}{retry_after}\r\n",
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
async fn generic_signed_heads_keep_end_to_end_fields() {
    fn content_length(headers: &[(String, String)]) -> Option<&str> {
        headers
            .iter()
            .find(|(name, _)| name == "content-length")
            .map(|(_, value)| value.as_str())
    }
    let (not_modified, _, _, not_modified_task) = server(304, vec![], None).await;
    let (get, _, _, get_task) = server(200, b"representation".to_vec(), None).await;
    for (request, expected) in [(not_modified, Some("0")), (get, Some("14"))] {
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
        head.headers
            .contains(&("content-length".into(), "100".into()))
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

async fn signed_exchange(
    provider: &HttpFetchProvider,
    request: &HttpFetchRequest,
    replace: &[&str],
) -> (
    hellas_rpc::http_fetch::HttpFetchResponse,
    Vec<hellas_rpc::InputEventEnvelope>,
    Vec<hellas_rpc::OutputEventEnvelope>,
) {
    use hellas_auth::ProducerSigningKey;
    use hellas_rpc::fetch::{FetchTarget, build_input_events_with_retention, verify_input_events};
    use hellas_rpc::protocol::invocation::{fetch, output};
    use hellas_rpc::{Assurance, Retention};
    let buyer = ProducerSigningKey::from_secret_bytes([71; 32]).unwrap();
    let seller = ProducerSigningKey::from_secret_bytes([72; 32]).unwrap();
    let credentials = authority(replace);
    let target = credentials
        .as_ref()
        .map_or(FetchTarget::Generic, |selection| FetchTarget::Resource {
            resource: selection.resource,
            operation: selection.operation,
        });
    let contract = hellas_rpc::FetchContract::http().unwrap();
    let input_events = build_input_events_with_retention(
        target,
        "http",
        "request",
        &serde_json::to_vec(request).unwrap(),
        contract.manifest_id(),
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
    )
    .with_credentials(credentials);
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
    let policy = (target == FetchTarget::Generic).then(|| {
        let mut policy = hellas_channel::test_support::channel::fetch_policy();
        let [hellas_rpc::protocol::invocation::Admission::Fetch { admission }] =
            policy.admissions.as_mut_slice()
        else {
            panic!("expected one Fetch admission")
        };
        admission.route = fetch::FetchRoutePolicy::open_fetch(true, vec!["localhost".into()]);
        policy
    });
    let prepared = fetch::prepare(
        &input_events,
        &contract,
        seller.public_key(),
        policy
            .as_ref()
            .map_or_else(Vec::new, |p| p.canonical_bytes().unwrap()),
        [7; 32],
    )
    .unwrap();
    let output_events = fetch::output(&events, &terminal)
        .unwrap()
        .sign(&prepared.request, &seller, 1024)
        .unwrap();
    let verified = match policy {
        Some(policy) => {
            prepared
                .verify_output(
                    &policy,
                    &buyer.public_key(),
                    &seller.public_key(),
                    &output_events,
                )
                .unwrap()
                .output
        }
        None => output::verify(
            &prepared.request,
            &seller.public_key(),
            &output_events,
            1 << 20,
        )
        .unwrap(),
    };
    let verified = fetch::decode_output(&verified, &seller.public_key()).unwrap();
    let delivered =
        hellas_rpc::http_fetch::HttpFetchResponse::from_output(request, &verified).unwrap();
    (delivered, input_events, output_events)
}

#[tokio::test]
async fn signed_204_accepts_an_origin_length_without_a_body() {
    let (mut request, _, _, server) = server_fixture(
        204,
        vec![],
        None,
        None,
        None,
        Some(b"HTTP/1.1 204 No Content\r\nContent-Length: 100\r\n\r\n"),
    )
    .await;
    request.max_response_bytes = 2;
    let (delivered, _, _) = signed_exchange(&provider(), &request, &[]).await;
    assert_eq!(delivered.status, 204);
    assert!(delivered.body.is_empty());
    assert!(
        delivered
            .headers
            .contains(&("content-length".into(), "100".into()))
    );
    server.abort();
}

#[tokio::test]
async fn signed_chunked_response_uses_the_decoded_bytes_and_omits_the_overridden_length() {
    let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 100\r\n\r\n1\r\no\r\n1\r\nk\r\n0\r\n\r\n";
    let (mut request, _, _, server) =
        server_fixture(200, vec![], None, None, None, Some(reply)).await;
    request.max_response_bytes = 2;
    let (delivered, _, _) = signed_exchange(&provider(), &request, &[]).await;
    assert_eq!(delivered.status, 200);
    assert_eq!(delivered.body, b"ok");
    assert!(
        !delivered
            .headers
            .iter()
            .any(|(name, _)| matches!(name.as_str(), "content-length" | "transfer-encoding"))
    );
    server.abort();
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
    let (delivered, input_events, output_events) =
        signed_exchange(&provider, &request, &["authorization"]).await;
    assert_eq!(delivered.body, b"upstream response");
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
        Some(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"),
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

/// A TLS token endpoint answering each refresh with the next status and body
/// and reporting the form it received.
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
    let url = format!(
        "https://localhost:{}/oauth/token",
        listener.local_addr().unwrap().port()
    );
    let (forms, received) = tokio::sync::mpsc::unbounded_channel();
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
                .unwrap()
                .parse()
                .unwrap();
            let mut form = vec![0; length];
            socket.read_exact(&mut form).await.unwrap();
            forms.send(String::from_utf8(form).unwrap()).unwrap();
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
    (roots, url, received, task)
}

fn oauth_file(directory: &tempfile::TempDir) -> std::path::PathBuf {
    let file = directory.path().join("auth.json");
    hellas_private::write_secret_file(
        &file,
        ".tmp",
        br#"{"account":"kept","tokens":{"access_token":"stale","refresh_token":"refresh-1"}}"#,
    )
    .unwrap();
    file
}

fn oauth_source(file: &std::path::Path, roots: HttpTrustRoots, url: String) -> HttpSecret {
    HttpSecretConfig {
        secret_file: Some(file.to_owned()),
        secret_field: Some("/tokens/access_token".into()),
        prefix: "Bearer ".into(),
        oauth: Some(OAuthRefresh {
            token_url: url,
            client_id: "client".into(),
            refresh_token_field: "/tokens/refresh_token".into(),
            scope: None,
            trust_roots: Some(roots),
        }),
        ..Default::default()
    }
    .into_secret()
    .unwrap()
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
    let file = oauth_file(&directory);
    let (roots, url, mut forms, token_server) = token_endpoint(replies).await;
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
            header_value: oauth_source(&file, roots, url),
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
    // The stale non-JWT token is never sent; the expired token is replaced and
    // the third request reuses the unexpired one.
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
            format!("grant_type=refresh_token&refresh_token={refresh}&client_id=client")
        );
    }
    token_server.await.unwrap();
    let stored: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(
        stored,
        serde_json::json!({"account":"kept","tokens":{"access_token":jwt,"refresh_token":"refresh-2"}})
    );
    // A restarted provider reuses the stored JWT without refreshing.
    let restarted = oauth_source(&file, HttpTrustRoots::WebPki, "https://localhost:9/".into());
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
    let file = oauth_file(&directory);
    let (roots, url, mut forms, token_server) = token_endpoint(replies).await;
    let source = oauth_source(&file, roots, url);
    let context = context();
    let (first, second) = tokio::join!(source.resolve(&context), source.resolve(&context));
    for error in [first.unwrap_err(), second.unwrap_err()] {
        assert!(!error.to_string().contains("PRIVATE-PAYLOAD"));
    }
    forms.recv().await.unwrap();
    token_server.await.unwrap();
    assert!(forms.recv().await.is_none());
}
