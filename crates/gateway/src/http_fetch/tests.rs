use super::config::{HttpRoute, public_tls};
use super::*;
use crate::{WorkExecutionBackend, WorkGatewayError as Wge};
use base64::Engine as _;
use hellas_rpc::provenance::{MAX_INLINE_TRANSCRIPT_BYTES, TRANSCRIPT_DIGEST_KEY, encode_hex};
use sha2::Digest as _;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use tower::ServiceExt;

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}
fn hev(ev: HttpResponseEvent) -> WorkEvent<OutputEvent> {
    WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(ev)))
}
fn pairs(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for p in s.split('|').filter(|p| !p.is_empty()) {
        let (k, v) = p.split_once('=').unwrap();
        out.push((k.into(), v.into()));
    }
    out
}
fn rcfg(path: &str, url: &str) -> HttpRoute {
    let v = serde_json::json!({"path": path, "method": "POST", "url": url});
    let mut r: HttpRoute = serde_json::from_value(v).unwrap();
    r.tls = Some(public_tls());
    r
}
fn http(path: &str) -> crate::Route {
    let route = rcfg(path, &format!("https://example.com{path}"));
    let (service, method, formats) = ("http".into(), "request".into(), vec![]);
    let t = crate::HttpTarget {
        service,
        method,
        route,
        formats,
    };
    let targets = [("test".into(), t)].into();
    crate::test_support::route(crate::Presentation::Http { targets })
}
fn head(status: u16, dropped_non_ascii: bool, hs: &str) -> WorkEvent<OutputEvent> {
    let headers = pairs(hs);
    hev(HttpResponseEvent::Head {
        dropped_non_ascii,
        status,
        headers,
    })
}

type Res = Result<crate::WorkFetchStream, Wge>;
type FnF = Box<dyn Fn(WorkFetchRequest) -> Res + Send + Sync>;
struct FnBe(AtomicBool, FnF);
impl FnBe {
    fn new(f: impl Fn(WorkFetchRequest) -> Res + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self(AtomicBool::new(false), Box::new(f)))
    }
}
impl WorkExecutionBackend for FnBe {
    crate::test_support::no_run!();
    crate::test_support::unlimited!();
    fn backends(&self) -> Vec<crate::BackendInfo> {
        crate::test_support::backend(None)
    }
    fn fetch(&self, _: &str, _: Arc<crate::jobs::Job>, req: WorkFetchRequest) -> Res {
        (self.1)(req)
    }
    fn drain(&self) -> futures::future::BoxFuture<'_, Result<(), crate::WorkShutdownError>> {
        Box::pin(async {
            self.0.store(true, SeqCst);
            Ok(())
        })
    }
}

fn proxied(st: u16, ch: Vec<Vec<u8>>, tr: Vec<u8>, url: &'static str) -> Arc<FnBe> {
    FnBe::new(move |req| {
        if !url.is_empty() {
            let p = hellas_fetch::http::HttpFetchRequest::decode(&req.body).unwrap();
            assert!(p.url == url && p.body().unwrap() == b"opaque request");
        }
        let hs = "x-hellas-provider=forged|x-hellas-dropped-non-ascii=forged";
        let mut evs = vec![head(st, true, hs)];
        for c in &ch {
            evs.push(hev(HttpResponseEvent::Body { base64: b64(c) }));
        }
        let (stop_reason, usage) = (StopReason::EndOfText, None);
        let fin = WorkEvent::Output(OutputEvent::Finished { stop_reason, usage });
        evs.extend([WorkEvent::Transcript(tr.clone()), fin]);
        Ok(Box::pin(futures::stream::iter(evs.into_iter().map(Ok))))
    })
}
async fn srv_req(be: Arc<FnBe>, rt: crate::Route, path: &str) -> Vec<u8> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let dir = tempfile::tempdir().unwrap();
    let fix = crate::access::tests::Fixture::new().await;
    let opt = crate::ArchiveOptions {
        directory: dir.path().into(),
        zdr: false,
    };
    let (n, b) = (fix.access.node(), fix.access.bearer());
    let j = crate::test_support::jobs();
    let fut = crate::test_support::server::serve(n, b, opt, be.clone(), j, vec![rt]);
    let srv = fut.await.unwrap();
    let mut s = tokio::net::TcpStream::connect(srv.address()).await.unwrap();
    let auth = srv.bearer();
    let h = format!("POST {path} HTTP/1.1\r\nhost: gateway\r\nauthorization: Bearer {auth}");
    let raw = format!(
        "{h}\r\nte: trailers\r\nconnection: close\r\ncontent-length: 14\r\n\r\nopaque request"
    );
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    srv.shutdown().await.unwrap();
    assert!(be.0.load(SeqCst));
    out
}
async fn call(be: Arc<FnBe>, rt: crate::Route, m: &str, p: &str, b: &str) -> (u16, String) {
    let j = crate::test_support::jobs();
    let r = crate::router::router(vec![rt], be, j, Default::default());
    let app = r.await.unwrap();
    let req = Request::builder().method(m).uri(p);
    let req = req.body(Body::from(b.to_owned())).unwrap();
    let res = app.oneshot(req).await.unwrap();
    let st = res.status().as_u16();
    let bs = axum::body::to_bytes(res.into_body(), 4096).await.unwrap();
    (st, String::from_utf8_lossy(&bs).into_owned())
}

#[test]
fn route_tls_and_header_rules() {
    let parse = |u| {
        let v = serde_json::json!({"path": "/v1/responses", "method": "POST", "url": u});
        serde_json::from_value::<HttpRoute>(v).unwrap()
    };
    let https = parse("https://example.com/v1/responses");
    assert!(https.tls.is_none());
    let https = https.validate().unwrap();
    let em = HeaderMap::new();
    let hreq = https.request(Bytes::new(), &em).unwrap();
    assert!(https.tls == Some(public_tls()) && hreq.tls == https.tls);
    let mut plain = parse("http://example.com/v1/responses").validate().unwrap();
    let preq = plain.request(Bytes::new(), &em).unwrap();
    assert!(plain.tls.is_none() && preq.validate().is_ok());
    plain.tls = Some(public_tls());
    assert!(plain.validate().is_err());

    let mut r = rcfg("/v1/messages", "https://api.example.com/v1/messages");
    r.headers = pairs("anthropic-version=2023-06-01");
    let mut inc = HeaderMap::new();
    let hs = "authorization=Bearer B|x-api-key=B|cookie=s|x-hellas-zdr=true|connection=X-Hop|x-hop=s|content-type=application/json|anthropic-version=x|idempotency-key=k|x-beta=1|x-beta=2";
    for (k, v) in pairs(hs) {
        let n = axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap();
        inc.append(n, HeaderValue::from_str(&v).unwrap());
    }
    let req = r.request(Bytes::from_static(b"{\"p\":1}"), &inc).unwrap();
    let exp = "anthropic-version=2023-06-01|content-type=application/json|idempotency-key=k|x-beta=1|x-beta=2";
    assert!(req.body().unwrap() == b"{\"p\":1}" && req.headers == pairs(exp));
    let rhs = "retry-after=3|x-ratelimit-remaining-tokens=0|content-length=9|set-cookie=s|connection=X-Hop|x-hop=s|location=/next";
    let rh = response_headers(pairs(rhs));
    assert!(rh.len() == 3 && rh["retry-after"] == "3" && rh["location"] == "/next");
    let creds = hellas_fetch::http::CREDENTIAL_HEADERS.iter().copied();
    for name in creds.chain(["host", "connection"]) {
        let mut bad = rcfg("/v1/messages", "https://example.com/v1/messages");
        bad.headers = vec![(name.into(), "secret".into())];
        assert!(bad.validate().is_err());
    }
}

#[tokio::test]
async fn streaming_trailers_limits_models_and_errors() {
    let small = b"provider-signed transcript".to_vec();
    let large = vec![b't'; MAX_INLINE_TRANSCRIPT_BYTES];
    let dig = encode_hex(&sha2::Sha256::digest(&large).into());
    let h1 = format!("x-hellas-transcript: {}", b64(&small));
    let h2 = format!("{TRANSCRIPT_DIGEST_KEY}: {dig}");
    let q = "/v1/responses?x=%2F&x=y";
    let u = "https://example.com/v1/responses?x=%2F&x=y";
    let c1 = (small, h1, 200, vec![b"\x00\xff\n".to_vec()], q, u);
    let c2 = (large, h2, 204, vec![], "/v1/responses", "");
    for (tr, hdr, st, ch, path, url) in [c1, c2] {
        let raw = srv_req(proxied(st, ch, tr, url), http("/v1/responses"), path).await;
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let (hd, rest) = (std::str::from_utf8(&raw[..sep]).unwrap(), &raw[sep + 4..]);
        assert!(hd.starts_with(&format!("HTTP/1.1 {st}")) && !hd.contains("forged"));
        assert!(hd.contains("\r\nx-hellas-dropped-non-ascii: true"));
        if st == 200 {
            let th = "\r\ntrailer: x-hellas-transcript, x-hellas-transcript-digest\r\n";
            let tail = format!("\r\n0\r\n{hdr}\r\n\r\n");
            assert!(hd.contains(th) && !hd.contains("x-hellas-transcript:"));
            assert!(rest.windows(3).any(|w| w == b"\x00\xff\n") && rest.ends_with(tail.as_bytes()));
        } else {
            assert!(!hd.contains("x-hellas-transcript:") && rest.is_empty());
            assert!(hd.contains(&format!("\r\n{hdr}\r\n")));
        }
    }

    let mut lr = http("/v1/responses");
    if let crate::Presentation::Http { targets } = &mut lr.presentation {
        targets.get_mut("test").unwrap().route.max_response_bytes = 16;
    }
    let tr_pat = b"\r\n0\r\nx-hellas-transcript";
    let has_tr = |w: &[u8]| w.windows(tr_pat.len()).any(|x| x == tr_pat);
    for sz in [16usize, 17] {
        let p1 = proxied(200, vec![vec![b'a'; sz]], b"t".into(), "");
        let w1 = srv_req(p1, lr.clone(), "/v1/responses").await;
        let ok = sz <= 16;
        assert!(w1.starts_with(if ok { b"HTTP/1.1 200" } else { b"HTTP/1.1 502" }));
        let ch2 = vec![vec![b'b'; 8], vec![b'c'; sz - 8]];
        let w2 = srv_req(
            proxied(200, ch2, b"t".into(), ""),
            lr.clone(),
            "/v1/responses",
        )
        .await;
        assert!(has_tr(&w1) == ok && has_tr(&w2) == ok);
    }

    let mut rt = http("/v1/models");
    if let crate::Presentation::Http { targets } = &mut rt.presentation {
        targets.get_mut("test").unwrap().route.method = "GET".into();
    }
    let be = proxied(202, vec![b"models".into()], vec![], "");
    let got = call(be, rt, "GET", "/v1/models", "").await;
    assert!(got.0 == 202 && got.1 == "models");

    let pr = "x-hellas-payment-required";
    let cc = crate::work_error(crate::PaymentRequired::ChannelCapacity.into());
    assert!(cc.status() == 402 && cc.headers()[pr] == "channel_capacity_exhausted");
    let bf = crate::work_error(crate::PaymentRequired::BuyerFunds.into());
    assert!(bf.status() == 402 && bf.headers()[pr] == "insufficient_buyer_funds");
    let busy = crate::work_error(crate::WorkGatewayBusy.into());
    assert_eq!(busy.status(), 503);
    for (k, code) in [(0, 502), (1, 403), (2, 429)] {
        let mk = move || match k {
            0 => Wge::IncompatiblePeer,
            1 => Wge::Denied("quarantined".into()),
            _ => Wge::Quota("daily limit".into()),
        };
        let be = FnBe::new(move |_| {
            Ok(Box::pin(async_stream::try_stream! {
                yield head(200, false, "content-type=text/event-stream");
                Err::<(), _>(mk())?;
            }))
        });
        let (st, b) = call(be, http("/v1/responses"), "POST", "/v1/responses", "{}").await;
        assert!(st == code && b.contains(&mk().to_string()));
    }
}
