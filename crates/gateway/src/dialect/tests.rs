use crate::{HttpRoute, HttpTarget, Presentation, WorkEvent, WorkFetchRequest};
use axum::{body::Body, body::to_bytes, http::Request};
use base64::Engine as _;
use hellas_adaptors::seller::{Dialect, Quirk, Seller};
use hellas_fetch::http::{HttpFetchRequest, HttpResponseEvent};
use hellas_fetch::{HttpTls, HttpTrustRoots, profile::Profile, resource::Operation};
use hellas_rpc::output::{AdaptorEvent, OutputEvent, StopReason};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, atomic::AtomicBool, atomic::Ordering::SeqCst};
use tower::ServiceExt;

const C: Dialect = Dialect::OpenaiChat;
const R: Dialect = Dialect::OpenaiResponses;
const M: Dialect = Dialect::AnthropicMessages;
const HI: &str = r#"{"model":"m","input":"hi"}"#;
const HI_S: &str = r#"{"model":"m","input":"hi","stream":true}"#;
const C_HI: &str = r#"{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#;
const R_HI: &str = r#"{"model":"m","max_output_tokens":16,"input":"hi"}"#;
const P_HI: &str = r#"{"model":"m","max_tokens":16,"prompt":"hi"}"#;

fn j(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}
fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}
fn hev(ev: HttpResponseEvent) -> WorkEvent<OutputEvent> {
    WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(ev)))
}
fn path(d: Dialect) -> &'static str {
    match d {
        C => "/v1/chat/completions",
        R => "/v1/responses",
        M => "/v1/messages",
    }
}
fn sel(dialect: Dialect) -> Seller {
    let quirks = Default::default();
    Seller { dialect, quirks }
}
fn cap(v: &Value) -> Option<u64> {
    v["max_tokens"].as_u64().or(v["max_output_tokens"].as_u64())
}

struct DropFlag(Arc<AtomicBool>);
impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, SeqCst);
    }
}

#[derive(Default)]
struct Mock {
    st: u16,
    ct: &'static str,
    rep: Vec<u8>,
    tr: Option<usize>,
    cut: bool,
    rel: Option<Arc<tokio::sync::Notify>>,
    drop: Arc<AtomicBool>,
    reqs: Mutex<Vec<HttpFetchRequest>>,
}
impl Mock {
    fn new(st: u16, ct: &'static str, rep: impl Into<Vec<u8>>) -> Arc<Self> {
        let mut m = Self::default();
        (m.st, m.ct, m.rep) = (st, ct, rep.into());
        Arc::new(m)
    }
}
impl crate::WorkExecutionBackend for Mock {
    crate::test_support::no_run!();
    crate::test_support::unlimited!();
    fn backends(&self) -> Vec<crate::BackendInfo> {
        let mut bs = crate::test_support::backend(None);
        bs.push(bs[0].clone());
        bs[1].id = "other".into();
        bs
    }
    fn drain(&self) -> futures::future::BoxFuture<'_, Result<(), crate::WorkShutdownError>> {
        Box::pin(async { Ok(()) })
    }
    fn fetch(
        &self,
        _: &str,
        _: Arc<crate::jobs::Job>,
        req: WorkFetchRequest,
    ) -> Result<crate::WorkFetchStream, crate::WorkGatewayError> {
        let r = serde_json::from_slice(&req.body).unwrap();
        self.reqs.lock().unwrap().push(r);
        let (st, ct, body) = (self.st, self.ct, b64(&self.rep));
        let (tr, cut, has) = (self.tr, self.cut, !self.rep.is_empty());
        let (rel, flag) = (self.rel.clone(), DropFlag(self.drop.clone()));
        Ok(Box::pin(async_stream::stream! {
            let _f = flag;
            let hs = vec![("content-type".into(), ct.into())];
            let hd = HttpResponseEvent::Head { dropped_non_ascii: true, status: st, headers: hs };
            yield Ok(hev(hd));
            if let Some(n) = rel { n.notified().await; }
            if has { yield Ok(hev(HttpResponseEvent::Body { base64: body })); }
            if let Some(sz) = tr { yield Ok(WorkEvent::Transcript(vec![b't'; sz])); }
            if cut {
                yield Err(crate::WorkGatewayError::Cut);
            } else {
                let f = OutputEvent::Finished { stop_reason: StopReason::EndOfText, usage: None };
                yield Ok(WorkEvent::Output(f));
            }
        }))
    }
}

fn sse(jsonl: &str) -> String {
    let mut out = String::new();
    for l in jsonl.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(t) = j(l)["type"].as_str() {
            out.push_str(&format!("event: {t}\n"));
        }
        out.push_str(&format!("data: {l}\n\n"));
    }
    out
}
fn wrap(d: Dialect, s: &str) -> String {
    let r_end = r#"{"type":"response.completed","response":{"usage":{"input_tokens":6,"output_tokens":1,"total_tokens":7,"input_tokens_details":{"cached_tokens":2,"cache_write_tokens":1}}}}"#;
    let m_h = r#"{"type":"message_start","message":{"usage":{"input_tokens":3,"cache_read_input_tokens":2,"cache_creation_input_tokens":1}}}"#;
    let m_t = "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}\n{\"type\":\"message_stop\"}";
    match d {
        C => sse(s) + "data: [DONE]\n\n",
        R => sse(s) + &sse(r_end),
        M => sse(m_h) + &sse(s) + &sse(m_t),
    }
}
fn hello(d: Dialect) -> String {
    let cs = "{\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hello\"}}]}\n{\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n{\"choices\":[],\"usage\":{\"prompt_tokens\":6,\"completion_tokens\":1,\"total_tokens\":7,\"prompt_tokens_details\":{\"cached_tokens\":2,\"cache_write_tokens\":1}}}";
    let rs = r#"{"type":"response.output_text.delta","output_index":0,"delta":"Hello"}"#;
    let ms = "{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello\"}}\n{\"type\":\"content_block_stop\",\"index\":0}";
    wrap(
        d,
        [cs, rs, ms][usize::from(d == R) + 2 * usize::from(d == M)],
    )
}
fn target(ss: Vec<Seller>, cfg: impl Fn(&mut HttpRoute)) -> HttpTarget {
    let mut formats = Vec::new();
    for seller in ss {
        let up = path(seller.dialect);
        let url = format!("https://seller.example{up}");
        let mut r: HttpRoute = serde_json::from_value(
            json!({"path": up, "method": "POST", "url": url, "models": ["m"]}),
        )
        .unwrap();
        cfg(&mut r);
        formats.push(crate::Format { route: r, seller });
    }
    let (service, method, route) = ("http".into(), "request".into(), formats[0].route.clone());
    HttpTarget {
        service,
        method,
        route,
        formats,
    }
}
async fn router(be: Arc<Mock>, ts: Vec<(&str, HttpTarget)>) -> axum::Router {
    let backends = ts.iter().map(|(id, _)| (*id).into()).collect();
    let targets = ts.into_iter().map(|(k, v)| (k.into(), v)).collect();
    let rt = crate::Route {
        backends,
        presentation: Presentation::Http { targets },
    };
    let j = crate::test_support::jobs();
    let fut = crate::router::router(vec![rt], be, j, Default::default());
    fut.await.unwrap()
}
async fn one(v: Arc<Mock>, d: Dialect) -> axum::Router {
    router(v, vec![("test", target(vec![sel(d)], |_| {}))]).await
}
async fn mk(ss: Vec<Seller>, rep: String, f: impl Fn(&mut HttpRoute)) -> (axum::Router, Arc<Mock>) {
    let v = Mock::new(200, "text/event-stream", rep);
    (router(v.clone(), vec![("test", target(ss, f))]).await, v)
}
async fn app(s: Seller, rep: String) -> (axum::Router, Arc<Mock>) {
    mk(vec![s], rep, |_| {}).await
}
async fn send(r: axum::Router, p: &str, hs: &[(&str, &str)], b: &str) -> axum::response::Response {
    let mut req = Request::post(p).header("content-type", "application/json");
    for (k, v) in hs {
        req = req.header(*k, *v);
    }
    r.oneshot(req.body(Body::from(b.to_owned())).unwrap())
        .await
        .unwrap()
}
async fn bstr(res: axum::response::Response) -> String {
    let bs = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    String::from_utf8(bs.to_vec()).unwrap()
}
async fn post(r: axum::Router, p: &str, body: &str) -> (u16, String) {
    let res = send(r, p, &[], body).await;
    (res.status().as_u16(), bstr(res).await)
}
async fn go(d: Dialect, rep: String, p: &str, body: &str) -> (u16, String) {
    post(app(sel(d), rep).await.0, p, body).await
}
fn sent(v: &Mock, d: Dialect) -> Value {
    let rs = v.reqs.lock().unwrap();
    assert!(rs.len() == 1 && rs[0].url == format!("https://seller.example{}", path(d)));
    serde_json::from_slice(&rs[0].body().unwrap()).unwrap()
}
fn clients() -> [(&'static str, &'static str); 4] {
    let chat = r#"{"model":"m","max_tokens":16,"reasoning_effort":"max","messages":[{"role":"user","content":"hi"}]}"#;
    let responses =
        r#"{"model":"m","max_output_tokens":16,"reasoning":{"effort":"max"},"input":"hi"}"#;
    let messages = r#"{"model":"m","max_tokens":16,"output_config":{"effort":"max"},"messages":[{"role":"user","content":"hi"}]}"#;
    [
        ("/v1/chat/completions", chat),
        ("/v1/responses", responses),
        ("/v1/messages", messages),
        ("/v1/completions", P_HI),
    ]
}
/// Where a request to `path` names its reasoning effort.
fn effort(path: &str) -> &'static str {
    match path {
        "/v1/chat/completions" => "/reasoning_effort",
        "/v1/responses" => "/reasoning/effort",
        "/v1/messages" => "/output_config/effort",
        _ => "/has no such field",
    }
}
fn exp_u(c: &str) -> Value {
    let m = json!({"input_tokens": 3, "output_tokens": 1, "cache_read_input_tokens": 2, "cache_creation_input_tokens": 1});
    let r = json!({"input_tokens": 6, "output_tokens": 1, "total_tokens": 7, "input_tokens_details": {"cached_tokens": 2, "cache_write_tokens": 1}});
    let o = json!({"prompt_tokens": 6, "completion_tokens": 1, "total_tokens": 7, "prompt_tokens_details": {"cached_tokens": 2, "cache_write_tokens": 1}});
    match c {
        "/v1/messages" => m,
        "/v1/responses" => r,
        _ => o,
    }
}
fn prod(d: Dialect, rt: &mut HttpRoute) {
    let max_output_tokens = 16;
    let prof = match d {
        C => Profile::OpenaiChatV1 { max_output_tokens },
        R => Profile::OpenaiResponsesV1 { max_output_tokens },
        M => Profile::AnthropicMessagesV1 { max_output_tokens },
    };
    let mut op = Operation::profiled(path(d), prof, 4096);
    op.replace = vec!["authorization".into()];
    rt.operation = Some(op);
    rt.tls = Some(HttpTls {
        roots: HttpTrustRoots::WebPki,
        spki_sha256: vec![],
    });
}
fn sse_vals(b: &str) -> Vec<Value> {
    let f = |l: &str| l.strip_prefix("data: ").filter(|d| *d != "[DONE]").map(j);
    b.lines().filter_map(f).collect()
}
async fn answers(rep: &str) -> (Value, Vec<Value>) {
    let (_, w) = go(R, rep.into(), path(R), HI).await;
    let (_, s) = go(R, rep.into(), path(R), HI_S).await;
    (j(&w), sse_vals(&s))
}

#[tokio::test]
async fn protocol_matrix_and_messages_cap_fallback() {
    for d in [C, R, M] {
        for (client, raw_s) in clients() {
            let (r, v) = app(sel(d), hello(d)).await;
            let res = send(r, client, &[], raw_s).await;
            assert!(res.status() == 200 && res.headers()["x-hellas-dropped-non-ascii"] == "true");
            let body = bstr(res).await;
            assert!(body.contains("Hello") && j(&body)["usage"] == exp_u(client));
            let up = sent(&v, d);
            let mut req = j(raw_s);
            if client == path(d) {
                assert_eq!(up, req);
            } else {
                assert!(up["stream"] == true && cap(&up) == Some(16));
                assert!(d != C || up["stream_options"] == json!({"include_usage": true}));
                assert!(d != R || up["store"] == false);
            }
            assert_eq!(up.pointer(effort(path(d))), req.pointer(effort(client)));
            req["stream"] = json!(true);
            if client.ends_with("/completions") {
                req["stream_options"] = json!({"include_usage": true});
            }
            let (st, sb) = go(d, hello(d), client, &req.to_string()).await;
            let evs = sse_vals(&sb);
            let u = match client {
                "/v1/responses" => &evs.last().unwrap()["response"]["usage"],
                "/v1/messages" => {
                    assert!(d != M || evs[0]["message"]["usage"]["cache_read_input_tokens"] == 2);
                    assert_eq!(evs.last().unwrap()["type"], "message_stop");
                    &evs[evs.len() - 2]["usage"]
                }
                _ => {
                    assert!(sb.trim_end().ends_with("data: [DONE]"));
                    &evs.last().unwrap()["usage"]
                }
            };
            assert!(st == 200 && *u == exp_u(client));
        }
    }

    for (client, raw_s) in clients() {
        if client == path(M) {
            continue;
        }
        let mut req = j(raw_s);
        let obj = req.as_object_mut().unwrap();
        obj.retain(|k, _| !k.starts_with("max_"));
        let rs = req.to_string();
        let (r, v) = mk(vec![sel(M)], hello(M), |rt| prod(M, rt)).await;
        assert!(post(r, client, &rs).await.0 == 200 && cap(&sent(&v, M)) == Some(16));
        let (r, v) = app(sel(M), hello(M)).await;
        let (st, b) = post(r, client, &rs).await;
        assert!(st == 400 && b.contains("output token limit") && v.reqs.lock().unwrap().is_empty());
        let (r, v) = mk(vec![sel(M), sel(C)], hello(C), |_| {}).await;
        assert_eq!(post(r, client, &rs).await.0, 200);
        sent(&v, C);
    }
    // Messages has neither effort, so the next seller gets the request.
    for effort in ["none", "minimal"] {
        let req = json!({"model": "m", "max_output_tokens": 16, "input": "hi",
            "reasoning": {"effort": effort}});
        let (r, v) = mk(vec![sel(M), sel(C)], hello(C), |_| {}).await;
        assert_eq!(post(r, path(R), &req.to_string()).await.0, 200);
        assert_eq!(sent(&v, C)["reasoning_effort"], effort);
    }

    let req = r#"{"model":"m","stop":["END"],"messages":[{"role":"user","content":"hi"}]}"#;
    let mixed = |rt: &mut HttpRoute| {
        prod(R, rt);
        rt.operation.as_mut().unwrap().formats = [R, M].into();
    };
    let (r, v) = mk(vec![sel(R), sel(M)], hello(M), mixed).await;
    assert!(post(r, path(C), req).await.0 == 400 && v.reqs.lock().unwrap().is_empty());
    let v = Mock::new(200, "text/event-stream", hello(M));
    let capped = target(vec![sel(M)], |rt| {
        prod(M, rt);
        rt.url = "https://capped.example/v1/messages".into();
    });
    let t0 = ("test", target(vec![sel(R), sel(M)], mixed));
    let app = router(v.clone(), vec![t0, ("other", capped)]).await;
    assert_eq!(post(app, path(C), req).await.0, 200);
    let rs = v.reqs.lock().unwrap();
    let up: Value = serde_json::from_slice(&rs[0].body().unwrap()).unwrap();
    assert!(rs[0].url == "https://capped.example/v1/messages" && up["max_tokens"] == 16);
}

#[tokio::test]
async fn operations_headers_queries_head_cut_and_digest() {
    let (r, v) = mk(vec![sel(C), sel(M)], hello(M), |_| {}).await;
    assert_eq!(post(r, path(M), C_HI).await.0, 200);
    sent(&v, M);
    let (r, v) = mk(vec![sel(R), sel(M)], hello(M), |_| {}).await;
    let stop_r = r#"{"model":"m","max_tokens":16,"stop":["END"],"messages":[{"role":"user","content":"hi"}]}"#;
    assert_eq!(post(r, path(C), stop_r).await.0, 200);
    assert_eq!(sent(&v, M)["stop_sequences"], json!(["END"]));

    let av = hellas_fetch::profile::ANTHROPIC_VERSION;
    let ah = |b| [("anthropic-version", av), ("anthropic-beta", b)];
    let (r, v) = mk(vec![sel(C)], hello(C), |rt| prod(C, rt)).await;
    let res = send(r.clone(), path(M), &ah("claude-code-20250219"), C_HI).await;
    assert_eq!(res.status(), 200);
    let no_a = v.reqs.lock().unwrap()[0]
        .headers
        .iter()
        .all(|(n, _)| !n.starts_with("anthropic-"));
    assert!(no_a);
    let doc = r#"{"model":"m","max_tokens":8,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"f1"}}]}]}"#;
    let res = send(r, path(M), &ah("files-api-2025-04-14"), doc).await;
    assert!(res.status() == 400 && bstr(res).await.contains("unsupported Anthropic document"));
    let q1 = (C, "/v1/messages?beta=true");
    let q2 = (M, "/v1/chat/completions?beta=true");
    for (d, c) in [q1, q2] {
        let (r, v) = mk(vec![sel(d)], hello(d), |rt| prod(d, rt)).await;
        assert_eq!(post(r, c, C_HI).await.0, 200);
        sent(&v, d);
    }

    let rel = Arc::new(tokio::sync::Notify::new());
    let mut v = Mock::new(200, "text/event-stream", hello(C));
    Arc::get_mut(&mut v).unwrap().rel = Some(rel);
    let r = one(v.clone(), C).await;
    let s_req = r#"{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
    let res = send(r, path(C), &[], s_req).await;
    let ct = res.headers()["content-type"].to_str().unwrap();
    assert!(res.status() == 200 && ct.starts_with("text/event-stream") && !v.drop.load(SeqCst));
    drop(res);
    assert!(v.drop.load(SeqCst));

    const CUT: &str = "response cut by your cap";
    for (ci, d) in [C, R, M].into_iter().enumerate() {
        let h = hello(d);
        let end = h.find("Hello").unwrap();
        let pre = &h[..end + h[end..].find("\n\n").unwrap() + 2];
        let raw_s = clients()[ci].1;
        let sb = raw_s.replacen('{', r#"{"stream":true,"#, 1);
        for (stream, body) in [(true, sb), (false, raw_s.into())] {
            let mut v = Mock::new(200, "text/event-stream", pre);
            let m = Arc::get_mut(&mut v).unwrap();
            (m.tr, m.cut) = (Some(3), true);
            let (st, b) = post(one(v, d).await, path(d), &body).await;
            if stream {
                let (paid, err) = b.split_at(b.find(CUT).unwrap());
                assert!(st == 200 && paid.contains("Hello"));
                assert!(!err.contains("server_error") && !err.contains("api_error"));
            } else {
                let e = &j(&b)["error"];
                assert!(st == 422 && e["message"].as_str().unwrap().contains(CUT));
                assert!(d != M || e["type"] == "invalid_request_error");
            }
        }
    }

    use hellas_rpc::provenance::{MAX_INLINE_TRANSCRIPT_BYTES, encode_hex};
    use sha2::Digest as _;
    let fits = MAX_INLINE_TRANSCRIPT_BYTES / 4 * 3;
    for (sz, inline) in [(fits, true), (fits + 3, false)] {
        let enc = format!(r#""transcript":"{}""#, b64(&vec![b't'; sz]));
        let dig = format!(
            r#""transcript_digest":"{}""#,
            encode_hex(&sha2::Sha256::digest(vec![b't'; sz]).into())
        );
        for body in [HI_S, HI] {
            let mut v = Mock::new(200, "text/event-stream", hello(C));
            Arc::get_mut(&mut v).unwrap().tr = Some(sz);
            let (st, b) = post(one(v, C).await, path(R), body).await;
            assert!(st == 200 && b.contains(&enc) == inline && b.contains(&dig) == !inline);
        }
    }
}

#[tokio::test]
async fn translation_quirks_errors_and_limits() {
    let d_of = |c| [C, R, M][usize::from(c == "R") + 2 * usize::from(c == "M")];
    let bads = "C|/v1/responses|{\"model\":\"m\",\"input\":\"hi\",\"tools\":[{\"type\":\"web_search\"}]}\nM|/v1/chat/completions|{\"model\":\"m\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"logprobs\":true}\nC|/v1/responses|{\"model\":\"m\",\"input\":[{\"type\":\"message\",\"role\":\"user\",\"content\":\"hi\"},{\"type\":\"reasoning\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"c\"}]}]}";
    for line in bads.lines() {
        let ps: Vec<_> = line.split('|').collect();
        let (r, v) = app(sel(d_of(ps[0])), hello(d_of(ps[0]))).await;
        assert!(post(r, ps[1], ps[2]).await.0 == 400 && v.reqs.lock().unwrap().is_empty());
    }

    let (r, v) = app(sel(M), hello(M)).await;
    let tc = r#"{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}],"tool_choice":"none","parallel_tool_calls":false}"#;
    assert!(post(r, path(C), tc).await.0 == 200 && cap(&sent(&v, M)) == Some(16));

    let two = r#"{"choices":[{"index":0},{"index":1}]}"#;
    let n2 = r#"{"model":"m","n":2,"stream":false,"messages":[{"role":"user","content":"hi"}]}"#;
    let r2 = one(Mock::new(200, "application/json", two), C).await;
    assert_eq!(post(r2, path(C), n2).await, (200, two.into()));
    let (st, b) = go(C, hello(C), path(C), &n2.replace("false", "true")).await;
    assert!(st == 400 && b.contains("`n` must be 1"));

    let mut edit = json!({"model": "m", "max_tokens": 16, "messages": [{"role": "user", "content": "1"}, {"role": "assistant", "content": [{"type": "thinking", "thinking": "old", "signature": "s"}, {"type": "text", "text": "one"}]}, {"role": "user", "content": "2"}], "context_management": {"edits": [{"type": "clear_thinking_20251015", "keep": {"type": "thinking_turns", "value": 1}}]}});
    assert_eq!(go(M, hello(M), path(M), &edit.to_string()).await.0, 200);
    let (r, v) = app(sel(C), hello(C)).await;
    let es = edit.to_string();
    assert!(post(r.clone(), path(M), &es).await.0 == 400 && v.reqs.lock().unwrap().is_empty());
    edit["context_management"]["edits"][0]["keep"] = json!("all");
    assert_eq!(post(r, path(M), &edit.to_string()).await.0, 200);
    assert_eq!(sent(&v, C)["messages"][1]["reasoning_content"], "old");

    let mut no_ns = sel(R);
    no_ns.quirks.insert(Quirk::NoNamespaces);
    let cr = "{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_2\",\"summary\":[],\"encrypted_content\":\"SEALED-2\"}}\n{\"type\":\"response.output_item.done\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"call_id\":\"c2\",\"name\":\"ns__f\",\"arguments\":\"{}\",\"status\":\"completed\"}}";
    let (r, v) = app(no_ns, wrap(R, cr)).await;
    let codex = r#"{"model":"m","include":["reasoning.encrypted_content"],"tool_choice":null,"tools":[{"type":"namespace","name":"ns","tools":[{"type":"function","name":"f","parameters":{"type":"object"}}]}],"input":[{"type":"message","role":"user","content":"r"},{"type":"reasoning","id":"rs_1","summary":[],"content":null,"encrypted_content":"SEALED-1"},{"type":"function_call","call_id":"c1","namespace":"ns","name":"f","arguments":"{}"},{"type":"function_call_output","call_id":"c1","output":"ok"}]}"#;
    let (st, b) = post(r, path(R), codex).await;
    let up = sent(&v, R);
    assert!(
        st == 200 && b.contains("SEALED-2") && up["input"][1]["encrypted_content"] == "SEALED-1"
    );
    assert!(up["input"][1].get("content").is_none() && up.get("tool_choice").is_none());
    assert!(up["tools"][0]["name"] == "ns__f" && up["input"][2]["name"] == "ns__f");
    assert!(j(&b)["output"][1]["name"] == "f" && j(&b)["output"][1]["namespace"] == "ns");

    let mr = "{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\",\"signature\":\"\"}}\n{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"p\"}}\n{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"SIG-2\"}}\n{\"type\":\"content_block_stop\",\"index\":0}\n{\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n{\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello\"}}\n{\"type\":\"content_block_stop\",\"index\":1}";
    let (r, v) = app(sel(M), wrap(M, mr)).await;
    let mreq = r#"{"model":"m","max_tokens":64,"stream":true,"system":[{"type":"text","text":"b","cache_control":{"type":"ephemeral","ttl":"1h"}}],"thinking":{"type":"enabled","budget_tokens":32},"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"thinking","thinking":"hmm","signature":"SIG-1"},{"type":"text","text":"Hi"}]},{"role":"user","content":"again"}]}"#;
    let (st, b) = post(r, path(M), mreq).await;
    let up = sent(&v, M);
    assert!(st == 200 && b.contains("signature_delta") && b.contains("SIG-2"));
    assert_eq!(up["messages"][1]["content"][0]["signature"], "SIG-1");
    assert_eq!(up["system"][0]["cache_control"]["ttl"], "1h");

    let crep = "{\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"think\"}}]}\n{\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"finish_reason\":\"stop\"}]}";
    let (r, _) = app(sel(C), wrap(C, crep)).await;
    let first = j(&post(r.clone(), path(R), HI).await.1);
    let mut inp = vec![json!({"role": "user", "content": "hi"})];
    inp.extend(first["output"].as_array().unwrap().iter().cloned());
    inp.push(json!({"role": "user", "content": "again"}));
    assert_eq!(
        post(r, path(R), &json!({"model": "m", "input": inp}).to_string())
            .await
            .0,
        200
    );

    let (r, v) = app(sel(M), hello(M)).await;
    let pck = r#"{"model":"m","max_output_tokens":16,"input":"hi","prompt_cache_key":"s1"}"#;
    assert!(post(r, path(R), pck).await.0 == 200 && sent(&v, M).get("prompt_cache_key").is_none());
    let (r, v) = app(sel(C), hello(C)).await;
    let dev = r#"{"model":"m","input":[{"type":"message","role":"developer","content":"b"},{"type":"message","role":"user","content":"hi"}]}"#;
    assert!(post(r, path(R), dev).await.0 == 200 && sent(&v, C)["messages"][0]["role"] == "system");

    let good = sse(r#"{"choices":[{"index":0,"delta":{"content":"retained-prefix"}}]}"#);
    let bad_utf8 = [good.as_bytes(), b"data: \xff\n\n"].concat();
    let coal = (good + &sse(r#"{"error":{"message":"late"}}"#)).into_bytes();
    for bytes in [bad_utf8, coal] {
        let r = one(Mock::new(200, "text/event-stream", bytes), C).await;
        let (st, b) = post(r, path(R), HI_S).await;
        assert!(st == 200 && b.contains("retained-prefix") && b.contains("response.failed"));
    }
    let errs = "R|400|j|{\"code\":\"bad\",\"error\":\"Could not decode.\"}|Could not decode.\nM|529|s|data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}};|Overloaded\nR|500|s|data: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"code\":\"server_error\",\"message\":\"failed upstream\"}}};|failed upstream";
    for line in errs.lines() {
        let ps: Vec<_> = line.split('|').collect();
        let ct = ["application/json", "text/event-stream"][usize::from(ps[2] == "s")];
        let m = Mock::new(ps[1].parse().unwrap(), ct, ps[3].replace(';', "\n\n"));
        let (got, b) = post(one(m, d_of(ps[0])).await, path(C), C_HI).await;
        assert!((400..600).contains(&got) && b.contains(&format!("seller refused: {}", ps[4])));
    }
    let m429 = Mock::new(429, "application/json", r#"{"error":{"message":"slow"}}"#);
    assert_eq!(post(one(m429, C).await, path(R), HI).await.0, 503);

    use hellas_adaptors::BackendError;
    let bd = |b: &[u8]| Ok(hev(HttpResponseEvent::Body { base64: b64(b) }));
    let ev = |k: &str| match k {
        "s" => bd(br#"{"error":{"message":"slow"}}"#),
        "9" => bd(b"56789"),
        "e" => Ok(WorkEvent::Output(OutputEvent::Finished {
            stop_reason: StopReason::EndOfText,
            usage: None,
        })),
        _ => Err(crate::WorkGatewayError::Timeout("s".into())),
    };
    for row in "|4096|s e|b;|4096|s|f;{|4096|t|t;1234|8|9 e|f".split(';') {
        let p: Vec<_> = row.split('|').collect();
        let strm = Box::pin(futures::stream::iter(
            p[2].split_whitespace().map(ev).collect::<Vec<_>>(),
        ));
        let got = super::refusal(429, p[0].into(), strm, p[1].parse().unwrap(), C, false).await;
        let tag = match got {
            BackendError::Busy(_) => "b",
            BackendError::Timeout(_) => "t",
            BackendError::Failed(_) => "f",
            _ => panic!(),
        };
        assert_eq!(tag, p[3]);
    }
}

#[tokio::test]
async fn e2e_usage_refusals_cut_calls_and_responses_fidelity() {
    let pu = "{\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":1,\"prompt_tokens_details\":{\"cached_tokens\":7,\"cache_write_tokens\":1}}}\n{\"choices\":[],\"usage\":{\"completion_tokens\":2}}";
    let exp_u = json!({"input_tokens": 10, "output_tokens": 2, "total_tokens": 12, "input_tokens_details": {"cached_tokens": 7, "cache_write_tokens": 1}});
    assert_eq!(j(&go(C, wrap(C, pu), path(R), HI).await.1)["usage"], exp_u);

    let inf = "{\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n{\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1,\"total_tokens\":4,\"prompt_tokens_details\":{\"cached_tokens\":7}}}";
    let u = j(&go(C, wrap(C, inf), path(M), C_HI).await.1)["usage"].clone();
    let ks = "input_tokens|cache_read_input_tokens|cache_creation_input_tokens";
    assert_eq!(ks.split('|').filter_map(|k| u[k].as_u64()).sum::<u64>(), 3);

    let zc = "{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"id1\",\"name\":\"f\",\"input\":{}}}\n{\"type\":\"content_block_stop\",\"index\":0}";
    let zcall = wrap(M, zc).replace("end_turn", "tool_use");
    let c_hi_s = C_HI.replacen('{', r#"{"stream":true,"#, 1);
    let mut args = String::new();
    for e in sse_vals(&go(M, zcall, path(C), &c_hi_s).await.1) {
        if let Some(a) = e["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"].as_str()
        {
            args.push_str(a);
        }
    }
    assert_eq!(args, "{}");

    let rc = "{\"choices\":[{\"index\":0,\"delta\":{\"refusal\":\"I decline\"}}]}\n{\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"length\"}]}";
    let rchat = wrap(C, rc);
    for (p, raw_s) in clients() {
        let (r, _) = app(sel(C), rchat.clone()).await;
        let w = j(&post(r.clone(), p, raw_s).await.1);
        let ok_w = match p {
            "/v1/chat/completions" => w["choices"][0]["message"]["refusal"] == "I decline",
            "/v1/responses" => w["output"][0]["content"][0]["refusal"] == "I decline",
            "/v1/messages" => w["stop_reason"] == "refusal",
            _ => w["choices"][0]["finish_reason"] == "content_filter",
        };
        let (_, sb) = post(r, p, &raw_s.replacen('{', r#"{"stream":true,"#, 1)).await;
        let mut got = String::new();
        for e in sse_vals(&sb) {
            let s = match p {
                "/v1/chat/completions" => &e["choices"][0]["delta"]["refusal"],
                "/v1/messages" => &e["delta"]["text"],
                _ if e["type"] == "response.refusal.delta" => &e["delta"],
                _ => &Value::Null,
            };
            got.push_str(s.as_str().unwrap_or(""));
        }
        let exp = ["I decline", ""][usize::from(p == "/v1/completions")];
        assert!(ok_w && got == exp);
    }
    let declined = |s: &str| {
        let rep = r#""stop_reason":"refusal","stop_details":{"type":"refusal","category":null,"explanation":"I decline"}"#;
        s.replace("\"stop_reason\":\"end_turn\"", rep)
    };
    let mref = declined(&wrap(M, ""));
    let wm = j(&go(M, mref.clone(), path(M), C_HI).await.1);
    let wr = j(&go(M, mref, path(R), R_HI).await.1);
    assert!(
        wm["stop_reason"] == "refusal" && wr["output"][0]["content"][0]["refusal"] == "I decline"
    );
    let (partial, silent) = (hello(M), hello(M).replace("\"end_turn\"", "\"refusal\""));
    let told = declined(&partial);
    fn sf(s: &str) -> &str {
        s.split_inclusive("\n\n")
            .find(|f| f.contains("stop_reason"))
            .unwrap()
    }
    let (s_f, t_f) = (sf(&silent), sf(&told));
    let late = silent.replace(s_f, &format!("{s_f}{t_f}{t_f}"));
    for (rep, words) in [(late, "I decline"), (silent, "")] {
        let m = j(&go(M, rep, path(C), C_HI).await.1)["choices"][0]["message"].clone();
        assert!(m["content"] == "Hello" && m["refusal"].as_str().unwrap_or("") == words);
    }

    let cr = "{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"c\",\"name\":\"f\",\"arguments\":\"{\\\"x\\\":1}\"}}\n{\"type\":\"response.incomplete\",\"response\":{\"output\":[{\"type\":\"function_call\",\"call_id\":\"c\",\"name\":\"f\",\"arguments\":\"{\\\"x\\\":1}\",\"status\":\"incomplete\"}],\"incomplete_details\":{\"reason\":\"max_output_tokens\"},\"usage\":{\"output_tokens\":1}}}";
    let cut_r = sse(cr);
    for (p, raw_s) in &clients()[..3] {
        let w = j(&go(R, cut_r.clone(), p, raw_s).await.1);
        let ch = &w["choices"][0];
        let ok = match *p {
            "/v1/chat/completions" => {
                ch["finish_reason"] == "length" && ch["message"].get("tool_calls").is_none()
            }
            "/v1/messages" => w["stop_reason"] == "max_tokens" && w["content"][0]["type"] == "text",
            _ => w["status"] == "incomplete" && w["output"][0]["status"] == "incomplete",
        };
        assert!(ok);
    }
    let no = r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","function":{"name":"f","arguments":"[1]"}}]},"finish_reason":"tool_calls"}]}"#;
    let non_obj = wrap(C, no);
    for (s, body) in [(false, C_HI), (true, c_hi_s.as_str())] {
        let (st, b) = go(C, non_obj.clone(), path(M), body).await;
        assert!(st == if s { 200 } else { 502 } && b.contains("not a JSON object"));
        assert!(!b.contains("message_stop"));
    }

    let rs = "{\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_1\",\"summary\":[]}}\n{\"type\":\"response.reasoning_summary_text.delta\",\"item_id\":\"rs_1\",\"output_index\":0,\"summary_index\":0,\"delta\":\"why\"}\n{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_1\",\"encrypted_content\":\"SEALED\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"why now\"}]}}\n{\"type\":\"response.output_text.delta\",\"output_index\":1,\"content_index\":0,\"delta\":\"A\"}\n{\"type\":\"response.refusal.delta\",\"output_index\":1,\"content_index\":1,\"delta\":\"R\"}\n{\"type\":\"response.output_text.delta\",\"output_index\":1,\"content_index\":2,\"delta\":\"B\"}\n{\"type\":\"response.output_text.annotation.added\",\"output_index\":1,\"content_index\":2,\"annotation_index\":0,\"annotation\":{\"type\":\"url_citation\",\"start_index\":0,\"end_index\":1,\"url\":\"https://e/\",\"title\":\"b\"}}\n{\"type\":\"response.output_item.done\",\"output_index\":1,\"item\":{\"type\":\"message\",\"id\":\"m\",\"role\":\"assistant\",\"status\":\"completed\",\"content\":[{\"type\":\"output_text\",\"text\":\"A\",\"annotations\":[]},{\"type\":\"refusal\",\"refusal\":\"R\"},{\"type\":\"output_text\",\"text\":\"B\",\"annotations\":[{\"type\":\"url_citation\",\"start_index\":0,\"end_index\":1,\"url\":\"https://e/\",\"title\":\"b\"},{\"type\":\"url_citation\",\"start_index\":0,\"end_index\":1,\"url\":\"https://e/\",\"title\":\"b\"}]}]}}\n{\"type\":\"response.output_text.annotation.added\",\"output_index\":1,\"content_index\":0,\"annotation_index\":0,\"annotation\":{\"type\":\"url_citation\",\"start_index\":0,\"end_index\":1,\"url\":\"https://e/\",\"title\":\"a\"}}\n{\"type\":\"response.output_item.done\",\"output_index\":2,\"item\":{\"type\":\"function_call\",\"call_id\":\"c\",\"name\":\"f\",\"arguments\":\"{}\"}}\n{\"type\":\"response.output_text.delta\",\"output_index\":3,\"content_index\":0,\"delta\":\"after\"}\n{\"type\":\"response.output_item.added\",\"output_index\":4,\"item\":{\"id\":\"ws_1\",\"type\":\"web_search_call\",\"status\":\"completed\",\"action\":{\"type\":\"search\",\"query\":\"w\"}}}\n{\"type\":\"response.output_item.done\",\"output_index\":4,\"item\":{\"id\":\"ws_1\",\"type\":\"web_search_call\",\"status\":\"completed\",\"action\":{\"type\":\"search\",\"query\":\"w\"}}}";
    let rich = wrap(R, rs);
    let (mut w, mut evs) = answers(&rich).await;
    let mut s_out = evs.pop().unwrap()["response"]["output"].take();
    for v in [&mut w["output"], &mut s_out] {
        for it in v.as_array_mut().unwrap() {
            if it["type"] == "message" {
                it["id"] = json!("M");
            }
        }
    }
    assert_eq!(w["output"], s_out);
    let out = w["output"].as_array().unwrap();
    let types: Vec<_> = out.iter().map(|i| i["type"].as_str().unwrap()).collect();
    assert_eq!(
        types.join(","),
        "reasoning,message,function_call,message,web_search_call"
    );
    assert!(out[0]["summary"][0]["text"] == "why now" && out[0]["encrypted_content"] == "SEALED");
    let alen = |i: usize| {
        out[1]["content"][i]["annotations"]
            .as_array()
            .unwrap()
            .len()
    };
    assert!(alen(0) == 1 && alen(2) == 2);
    let (_, chat_b) = go(R, rich, path(C), C_HI).await;
    assert!(!chat_b.contains("web_search_call") && !chat_b.contains("ws_1"));

    let ls = "{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_1\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"why\"}]}}\n{\"type\":\"response.output_text.delta\",\"output_index\":1,\"delta\":\"so\"}\n{\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"reasoning\",\"id\":\"rs_1\",\"encrypted_content\":\"SEALED\",\"summary\":[{\"type\":\"summary_text\",\"text\":\"why now\"}]}],\"usage\":{\"output_tokens\":1}}}";
    let (w, evs) = answers(&sse(ls)).await;
    let is_rs = |e: &&Value| e["type"] == "response.output_item.done" && e["item"]["id"] == "rs_1";
    assert!(evs.iter().filter(is_rs).count() == 1 && w["output"][0]["summary"][0]["text"] == "why");
    assert_eq!(w["output"][0]["encrypted_content"], "SEALED");

    let s1 = "{\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"a\"}\n{\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":1,\"delta\":\"b\"}\n{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"ab\",\"annotations\":[],\"logprobs\":[{\"token\":\"a\",\"logprob\":-0.5,\"bytes\":[97],\"top_logprobs\":[]},{\"token\":\"b\",\"logprob\":-0.5,\"bytes\":[98],\"top_logprobs\":[]}]}]}}";
    let (w, _) = answers(&wrap(R, s1)).await;
    let cs = &w["output"][0]["content"];
    assert!(cs[0]["logprobs"][0]["token"] == "a" && cs[1]["logprobs"][0]["token"] == "b");
    let s2 = "{\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"a\"}\n{\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":1,\"delta\":\"b\",\"logprobs\":[{\"token\":\"b\",\"logprob\":-0.5,\"bytes\":[98],\"top_logprobs\":[]}]}\n{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"ab\",\"annotations\":[],\"logprobs\":[{\"token\":\"ab\",\"logprob\":-0.5,\"bytes\":[97,98],\"top_logprobs\":[]}]}]}}";
    let (w, _) = answers(&wrap(R, s2)).await;
    let cs = &w["output"][0]["content"];
    assert!(cs[0].get("logprobs").is_none() && cs[1]["logprobs"][0]["token"] == "b");
    let clp = r#"{"choices":[{"index":0,"delta":{"content":"a"},"logprobs":{"content":[{"token":"a","logprob":-0.5,"bytes":[97],"top_logprobs":[]}]},"finish_reason":"stop"}]}"#;
    let evs = sse_vals(&go(C, wrap(C, clp), path(R), HI_S).await.1);
    let d = evs
        .iter()
        .find(|e| e["type"] == "response.output_text.delta");
    assert_eq!(d.unwrap()["logprobs"][0]["token"], "a");
}

/// A Chat model thinks, speaks, then calls a tool. Codex sends the three items
/// back, and the seller gets the one message it streamed.
#[tokio::test]
async fn a_tool_turn_goes_back_as_one_message() {
    let rep = r#"{"choices":[{"index":0,"delta":{"reasoning_content":"Read the note."}}]}
        {"choices":[{"index":0,"delta":{"content":"Looking."}}]}
        {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"read","arguments":"{}"}}]}}]}
        {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#;
    let turn = r#"{"model":"m","stream":true,"input":"What does the note say?"}"#;
    let (status, body) = go(C, wrap(C, rep), "/v1/responses", turn).await;
    assert_eq!(status, 200, "{body}");
    let events = sse_vals(&body);
    let done = |event: &&Value| event["type"] == "response.output_item.done";
    let items: Vec<_> = events
        .iter()
        .filter(done)
        .map(|e| e["item"].clone())
        .collect();

    let mut input = vec![
        json!({"role": "user", "content": "What does the note say?"}),
        json!({"role": "assistant", "content": "I will look."}),
        json!({"type": "reasoning", "id": "r0", "summary": [],
            "content": [{"type": "reasoning_text", "text": "List first."}]}),
        json!({"type": "function_call", "call_id": "c0", "name": "list", "arguments": "{}"}),
        json!({"type": "function_call_output", "call_id": "c0", "output": "note"}),
    ];
    input.extend(items);
    input.push(json!({"type": "function_call_output", "call_id": "c1", "output": "tea"}));
    let (r, v) = app(sel(C), hello(C)).await;
    let turn = json!({"model": "m", "input": input}).to_string();
    let (status, body) = post(r, "/v1/responses", &turn).await;
    assert_eq!(status, 200, "{body}");
    let call = |id: &str, name: &str| json!([{"id": id, "type": "function", "function": {"name": name, "arguments": "{}"}}]);
    let messages = json!([
        {"role": "assistant", "content": "I will look."},
        {"role": "assistant", "content": null, "reasoning_content": "List first.", "tool_calls": call("c0", "list")},
        {"role": "tool", "tool_call_id": "c0", "content": "note"},
        {"role": "assistant", "content": "Looking.", "reasoning_content": "Read the note.", "tool_calls": call("c1", "read")},
        {"role": "tool", "tool_call_id": "c1", "content": "tea"},
    ]);
    let sent = sent(&v, C);
    assert_eq!(
        sent["messages"].as_array().unwrap()[1..],
        *messages.as_array().unwrap()
    );
}
