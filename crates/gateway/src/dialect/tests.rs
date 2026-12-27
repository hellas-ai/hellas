use crate::{HttpRoute, HttpTarget, Presentation, WorkEvent, WorkFetchRequest};
use axum::{body::Body, http::Request};
use base64::Engine as _;
use commonware_runtime::Clock as _;
use hellas_adaptors::seller::{Dialect, Quirk, Seller};
use hellas_channel::test_support::context;
use hellas_fetch::http::{HttpFetchRequest, HttpResponseEvent};
use hellas_rpc::output::{AdaptorEvent, OutputEvent, StopReason};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

/// A seller that answers every request with one vendor response.
struct Vendor {
    status: u16,
    content_type: &'static str,
    reply: String,
    requests: Mutex<Vec<HttpFetchRequest>>,
}

impl crate::WorkExecutionBackend for Vendor {
    crate::test_support::no_run!();
    fn backends(&self) -> Vec<crate::BackendInfo> {
        let mut backends = [(); 2]
            .map(|()| crate::test_support::backend(None))
            .concat();
        backends[1].id = "other".into();
        backends
    }
    fn drain(&self) -> futures::future::BoxFuture<'_, Result<(), crate::WorkShutdownError>> {
        Box::pin(async { Ok(()) })
    }
    fn fetch(
        &self,
        _: &str,
        _: Arc<crate::jobs::Job>,
        request: WorkFetchRequest,
    ) -> Result<crate::WorkFetchStream, crate::WorkGatewayError> {
        self.requests
            .lock()
            .unwrap()
            .push(serde_json::from_slice(&request.body).unwrap());
        let http = |event| WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(event)));
        let events = vec![
            http(HttpResponseEvent::Head {
                dropped_non_ascii: true,
                status: self.status,
                headers: vec![("content-type".into(), self.content_type.into())],
            }),
            http(HttpResponseEvent::Body {
                base64: base64::engine::general_purpose::STANDARD.encode(&self.reply),
            }),
            WorkEvent::Output(OutputEvent::Finished {
                stop_reason: StopReason::EndOfText,
                usage: None,
            }),
        ];
        Ok(Box::pin(futures::stream::iter(events.into_iter().map(Ok))))
    }
}

fn path(dialect: Dialect) -> &'static str {
    match dialect {
        Dialect::OpenaiChat => "/v1/chat/completions",
        Dialect::OpenaiResponses => "/v1/responses",
        Dialect::AnthropicMessages => "/v1/messages",
    }
}

fn sse(events: &[Value]) -> String {
    events
        .iter()
        .map(|event| match event["type"].as_str() {
            Some(name) => format!("event: {name}\ndata: {event}\n\n"),
            None => format!("data: {event}\n\n"),
        })
        .collect()
}

/// A vendor's stream of the text "Hello".
fn hello(dialect: Dialect) -> String {
    match dialect {
        Dialect::OpenaiChat => {
            sse(&[
                json!({"choices": [{"index": 0, "delta": {"content": "Hello"}}]}),
                json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}),
                json!({"choices": [], "usage": {
                    "prompt_tokens": 6, "completion_tokens": 1, "total_tokens": 7,
                    "prompt_tokens_details": {"cached_tokens": 2, "cache_write_tokens": 1},
                }}),
            ]) + "data: [DONE]\n\n"
        }
        Dialect::OpenaiResponses => responses(vec![message(0, "Hello")]),
        Dialect::AnthropicMessages => messages(&[
            json!({"type": "content_block_start", "index": 0,
                "content_block": {"type": "text", "text": ""}}),
            json!({"type": "content_block_delta", "index": 0,
                "delta": {"type": "text_delta", "text": "Hello"}}),
            json!({"type": "content_block_stop", "index": 0}),
        ]),
    }
}

/// A completed Responses stream of `events`.
fn responses(mut events: Vec<Value>) -> String {
    events.push(json!({"type": "response.completed", "response": {
        "usage": {"input_tokens": 6, "output_tokens": 1, "total_tokens": 7,
                  "input_tokens_details": {"cached_tokens": 2, "cache_write_tokens": 1}},
    }}));
    sse(&events)
}

fn message(index: usize, text: &str) -> Value {
    json!({"type": "response.output_text.delta", "output_index": index, "delta": text})
}

/// A Messages stream of the content block events `blocks`.
fn messages(blocks: &[Value]) -> String {
    let mut events = vec![json!({"type": "message_start", "message": {"usage": {
        "input_tokens": 3, "cache_read_input_tokens": 2, "cache_creation_input_tokens": 1
    }}})];
    events.extend_from_slice(blocks);
    events.push(
        json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
        "usage": {"input_tokens": 3, "output_tokens": 1}}),
    );
    events.push(json!({"type": "message_stop"}));
    sse(&events)
}

async fn app(seller: Seller, reply: String) -> (axum::Router, Arc<Vendor>) {
    formats(vec![seller], reply).await
}

/// A seller whose operations accept each of `sellers`' formats in turn.
async fn formats(sellers: Vec<Seller>, reply: String) -> (axum::Router, Arc<Vendor>) {
    formats_with(sellers, reply, |_, _| {}).await
}
/// `configure` gets each format's index and route.
async fn formats_with(
    sellers: Vec<Seller>,
    reply: String,
    configure: impl Fn(usize, &mut HttpRoute),
) -> (axum::Router, Arc<Vendor>) {
    answered(sellers, 200, "text/event-stream", reply, configure).await
}
async fn answered(
    sellers: Vec<Seller>,
    status: u16,
    content_type: &'static str,
    reply: String,
    configure: impl Fn(usize, &mut HttpRoute),
) -> (axum::Router, Arc<Vendor>) {
    let vendor = Arc::new(Vendor {
        status,
        content_type,
        reply,
        requests: Mutex::default(),
    });
    (serve(vendor.clone(), sellers, configure).await, vendor)
}

/// The translated route over `sellers`, answered by `backend`.
async fn serve(
    backend: Arc<dyn crate::WorkExecutionBackend>,
    sellers: Vec<Seller>,
    configure: impl Fn(usize, &mut HttpRoute),
) -> axum::Router {
    serve_targets(backend, vec![("test", target(sellers, configure))]).await
}

fn target(sellers: Vec<Seller>, configure: impl Fn(usize, &mut HttpRoute)) -> HttpTarget {
    let route = |index, dialect| {
        let upstream = path(dialect);
        let mut route = HttpRoute {
            path: upstream.into(),
            method: "POST".into(),
            url: format!("https://seller.example{upstream}"),
            tls: None,
            headers: vec![],
            max_response_bytes: hellas_fetch::http::MAX_HTTP_RESPONSE_BYTES,
            models: Some(vec!["m".into()]),
            operation: None,
        };
        configure(index, &mut route);
        route
    };
    HttpTarget {
        service: "http".into(),
        method: "request".into(),
        route: route(0, sellers[0].dialect),
        formats: sellers
            .into_iter()
            .enumerate()
            .map(|(index, seller)| crate::Format {
                route: route(index, seller.dialect),
                seller,
            })
            .collect(),
    }
}

async fn serve_targets(
    backend: Arc<dyn crate::WorkExecutionBackend>,
    targets: Vec<(&str, HttpTarget)>,
) -> axum::Router {
    let route = crate::Route {
        backends: targets.iter().map(|(id, _)| (*id).into()).collect(),
        presentation: Presentation::Http {
            targets: targets
                .into_iter()
                .map(|(id, target)| (id.into(), target))
                .collect(),
        },
    };
    crate::router::router(
        vec![route],
        backend,
        crate::test_support::jobs(),
        Default::default(),
    )
    .await
    .unwrap()
}

async fn post_response(app: axum::Router, path: &str, body: Value) -> axum::response::Response {
    app.oneshot(
        Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn translated_responses_carry_the_signed_header_drop_marker() {
    let dialect = Dialect::AnthropicMessages;
    let (app, _) = app(seller(dialect), hello(dialect)).await;
    let request = json!({"model": "m", "max_output_tokens": 16, "input": "hi"});
    let response = post_response(app, "/v1/responses", request).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-hellas-dropped-non-ascii"], "true");
}

async fn post(app: axum::Router, path: &str, body: Value) -> (u16, String) {
    let response = post_response(app, path, body).await;
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// The JSON body the vendor was sent, after checking where it went.
fn sent(vendor: &Vendor, dialect: Dialect) -> Value {
    let requests = vendor.requests.lock().unwrap();
    let [request] = requests.as_slice() else {
        panic!("one vendor request, not {}", requests.len());
    };
    assert_eq!(
        request.url,
        format!("https://seller.example{}", path(dialect))
    );
    serde_json::from_slice(&request.body().unwrap()).unwrap()
}

fn seller(dialect: Dialect) -> Seller {
    Seller {
        dialect,
        quirks: Default::default(),
    }
}

const DIALECTS: [Dialect; 3] = [
    Dialect::OpenaiChat,
    Dialect::OpenaiResponses,
    Dialect::AnthropicMessages,
];

/// The adaptor's reading of a request in `dialect`, which it must be able to
/// read.
fn read(dialect: Dialect, request: Value) -> hellas_adaptors::CanonicalExecution {
    use hellas_adaptors::{RawRequest, WireAdaptor, anthropic, openai};
    fn parse<A: WireAdaptor>(adaptor: A, request: Value) -> hellas_adaptors::CanonicalExecution {
        let raw = RawRequest::from_value(request.clone()).unwrap();
        let parsed = adaptor
            .parse(raw)
            .unwrap_or_else(|e| panic!("{e}: {request}"));
        adaptor.to_execution_request(&parsed).unwrap().canonical
    }
    match dialect {
        Dialect::OpenaiChat => parse(
            openai::chat_completions::OpenAiChatCompletionsAdaptor,
            request,
        ),
        Dialect::OpenaiResponses => parse(openai::responses::OpenAiResponsesAdaptor, request),
        Dialect::AnthropicMessages => parse(anthropic::AnthropicMessagesAdaptor, request),
    }
}

fn clients() -> [(&'static str, Value); 4] {
    [
        (
            "/v1/chat/completions",
            json!({"model": "m", "max_tokens": 16,
                "messages": [{"role": "user", "content": "hi"}]}),
        ),
        (
            "/v1/responses",
            json!({"model": "m", "max_output_tokens": 16, "input": "hi"}),
        ),
        (
            "/v1/messages",
            json!({"model": "m", "max_tokens": 16,
                "messages": [{"role": "user", "content": "hi"}]}),
        ),
        (
            "/v1/completions",
            json!({"model": "m", "max_tokens": 16, "prompt": "hi"}),
        ),
    ]
}

#[tokio::test]
async fn streaming_cache_usage_survives_every_protocol_pair() {
    for dialect in DIALECTS {
        for (client, mut request) in clients() {
            let (router, _) = app(seller(dialect), hello(dialect)).await;
            request["stream"] = json!(true);
            if client.ends_with("/completions") {
                request["stream_options"] = json!({"include_usage": true});
            }
            let (status, body) = post(router, client, request).await;
            assert_eq!(status, 200, "{client} to {dialect:?}: {body}");
            let mut data = body
                .lines()
                .filter_map(|line| line.strip_prefix("data: "))
                .rev();
            let last = data.next().unwrap();
            let usage = match client {
                "/v1/responses" => {
                    let event: Value = serde_json::from_str(last).unwrap();
                    assert_eq!(event["type"], "response.completed");
                    event["response"]["usage"].clone()
                }
                "/v1/messages" => {
                    assert_eq!(
                        serde_json::from_str::<Value>(last).unwrap()["type"],
                        "message_stop"
                    );
                    let delta: Value = serde_json::from_str(data.next().unwrap()).unwrap();
                    assert_eq!(delta["type"], "message_delta");
                    delta["usage"].clone()
                }
                _ => {
                    assert_eq!(last, "[DONE]");
                    let chunk: Value = serde_json::from_str(data.next().unwrap()).unwrap();
                    assert_eq!(chunk["choices"], json!([]));
                    chunk["usage"].clone()
                }
            };
            assert_eq!(usage, expected_usage(client), "{client} to {dialect:?}");
        }
    }
}

fn expected_usage(client: &str) -> Value {
    match client {
        "/v1/messages" => json!({
            "input_tokens": 3, "output_tokens": 1,
            "cache_read_input_tokens": 2, "cache_creation_input_tokens": 1,
        }),
        "/v1/responses" => json!({
            "input_tokens": 6, "output_tokens": 1, "total_tokens": 7,
            "input_tokens_details": {"cached_tokens": 2, "cache_write_tokens": 1},
        }),
        _ => json!({
            "prompt_tokens": 6, "completion_tokens": 1, "total_tokens": 7,
            "prompt_tokens_details": {"cached_tokens": 2, "cache_write_tokens": 1},
        }),
    }
}

/// Every client protocol reaches every seller protocol through the one
/// translated route, and a client in the seller's own protocol is sent its
/// request as it would be natively.
#[tokio::test]
async fn every_client_protocol_reaches_every_seller_protocol() {
    for dialect in DIALECTS {
        for (client, request) in &clients() {
            let (app, vendor) = app(seller(dialect), hello(dialect)).await;
            let (status, body) = post(app, client, request.clone()).await;
            assert_eq!(status, 200, "{client} to {dialect:?}: {body}");
            assert!(body.contains("Hello"), "{client} to {dialect:?}: {body}");
            let response: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                response["usage"],
                expected_usage(client),
                "{client} to {dialect:?}"
            );
            let sent = sent(&vendor, dialect);
            assert_eq!(sent["model"], "m");
            if *client == path(dialect) {
                assert_eq!(&sent, request);
                continue;
            }
            assert_eq!(sent["stream"], true);
            let read = read(dialect, sent.clone());
            assert_eq!(read.sampling.max_output_tokens, Some(16));
            match dialect {
                Dialect::OpenaiChat => {
                    assert_eq!(sent["stream_options"], json!({"include_usage": true}))
                }
                Dialect::OpenaiResponses => assert_eq!(sent["store"], false),
                Dialect::AnthropicMessages => {}
            }
        }
    }
}

/// Messages needs an output cap. A client that names none gets the signed
/// operation's, and an operation without one is passed over before it is sent
/// a request its vendor would refuse.
#[tokio::test]
async fn a_request_without_a_cap_reaches_messages_only_with_the_operations() {
    let messages = Dialect::AnthropicMessages;
    for (client, mut request) in clients() {
        if client == path(messages) {
            continue;
        }
        let fields = request.as_object_mut().unwrap();
        fields.retain(|name, _| !name.starts_with("max_"));
        let (router, vendor) = formats_with(vec![seller(messages)], hello(messages), |_, route| {
            production(messages, route)
        })
        .await;
        let (status, body) = post(router, client, request.clone()).await;
        assert_eq!(status, 200, "{client}: {body}");
        let sent_body = sent(&vendor, messages);
        let cap = read(messages, sent_body).sampling.max_output_tokens;
        assert_eq!(cap, Some(16), "{client}");

        let (router, vendor) = app(seller(messages), hello(messages)).await;
        let (status, body) = post(router, client, request.clone()).await;
        assert_eq!(status, 400, "{client}: {body}");
        assert!(body.contains("output token limit"), "{client}: {body}");
        assert!(vendor.requests.lock().unwrap().is_empty());

        // Legacy Completions has no format of its own, so the order decides.
        let chat = Dialect::OpenaiChat;
        let (router, vendor) = formats(vec![seller(messages), seller(chat)], hello(chat)).await;
        let (status, body) = post(router, client, request).await;
        assert_eq!(status, 200, "{client}: {body}");
        sent(&vendor, chat);
    }

    // An operation's cap is its profile's, not that of its other formats: this
    // request fits only Messages, and gets no cap from Responses.
    let request = json!({"model": "m", "stop": ["END"],
                         "messages": [{"role": "user", "content": "hi"}]});
    let mixed = |_: usize, route: &mut HttpRoute| {
        production(Dialect::OpenaiResponses, route);
        let formats = &mut route.operation.as_mut().unwrap().formats;
        *formats = [Dialect::OpenaiResponses, messages].into();
    };
    let sellers = || vec![seller(Dialect::OpenaiResponses), seller(messages)];
    let (router, vendor) = formats_with(sellers(), hello(messages), mixed).await;
    let (status, body) = post(router, path(Dialect::OpenaiChat), request.clone()).await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("output token limit"), "{body}");
    assert!(vendor.requests.lock().unwrap().is_empty());

    // Another backend's operation may have one, whichever is asked first.
    for reversed in [false, true] {
        let vendor = Arc::new(Vendor {
            status: 200,
            content_type: "text/event-stream",
            reply: hello(messages),
            requests: Mutex::default(),
        });
        let capped = target(vec![seller(messages)], |_, route| {
            production(messages, route);
            route.url = "https://capped.example/v1/messages".into();
        });
        let mut targets = vec![("test", target(sellers(), mixed)), ("other", capped)];
        if reversed {
            targets.reverse();
        }
        let router = serve_targets(vendor.clone(), targets).await;
        let (status, body) = post(router, path(Dialect::OpenaiChat), request.clone()).await;
        assert_eq!(status, 200, "{reversed}: {body}");
        let requests = vendor.requests.lock().unwrap();
        let [request] = &requests[..] else {
            panic!("{requests:?}");
        };
        assert_eq!(request.url, "https://capped.example/v1/messages");
        let body: Value = serde_json::from_slice(&request.body().unwrap()).unwrap();
        assert_eq!(body["max_tokens"], 16);
    }
}

/// What the seller's protocol cannot express is refused before anything is
/// sent.
#[tokio::test]
async fn inexpressible_requests_are_refused_before_sending() {
    for (dialect, client, request) in [
        (
            Dialect::OpenaiChat,
            "/v1/responses",
            json!({"model": "m", "input": "hi", "tools": [{"type": "web_search"}]}),
        ),
        (
            Dialect::AnthropicMessages,
            "/v1/chat/completions",
            json!({"model": "m", "messages": [{"role": "user", "content": "hi"}],
                "logprobs": true}),
        ),
        (
            Dialect::OpenaiChat,
            "/v1/responses",
            json!({"model": "m", "input": [
                {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "x"},
                {"type": "message", "role": "user", "content": "hi"},
            ]}),
        ),
    ] {
        let (app, vendor) = app(seller(dialect), hello(dialect)).await;
        let (status, body) = post(app, client, request).await;
        assert_eq!(status, 400, "{client} to {dialect:?}: {body}");
        assert!(vendor.requests.lock().unwrap().is_empty());
    }
}

/// Encrypted reasoning goes back to a Responses seller as it came, and the
/// seller's new reasoning reaches the client.
#[tokio::test]
async fn responses_reasoning_is_replayed_encrypted() {
    let reasoning = json!({"type": "reasoning", "id": "rs_2", "summary": [],
        "encrypted_content": "SEALED-2"});
    let reply = responses(vec![
        json!({"type": "response.output_item.done", "output_index": 0, "item": reasoning}),
        message(1, "Hello"),
    ]);
    let (app, vendor) = app(seller(Dialect::OpenaiResponses), reply).await;
    let replayed = json!({"type": "reasoning", "id": "rs_1", "summary": [],
        "encrypted_content": "SEALED-1"});
    let (status, body) = post(
        app,
        "/v1/responses",
        json!({"model": "m", "include": ["reasoning.encrypted_content"], "input": [
            {"type": "message", "role": "user", "content": "hi"},
            replayed,
            {"type": "message", "role": "user", "content": "again"},
        ]}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let sent = sent(&vendor, Dialect::OpenaiResponses);
    assert_eq!(sent["input"][1], replayed);
    assert_eq!(sent["include"], json!(["reasoning.encrypted_content"]));
    let body: Value = serde_json::from_str(&body).unwrap();
    assert!(
        body["output"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["encrypted_content"] == "SEALED-2"),
        "{body}"
    );
}

/// A signed thinking block goes back to a Messages seller in its turn, and
/// the seller's new one reaches a streaming client with its signature.
#[tokio::test]
async fn messages_thinking_is_replayed_with_its_signature() {
    let reply = messages(&[
        json!({"type": "content_block_start", "index": 0,
            "content_block": {"type": "thinking", "thinking": "", "signature": ""}}),
        json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "thinking_delta", "thinking": "ponder"}}),
        json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "signature_delta", "signature": "SIG-2"}}),
        json!({"type": "content_block_stop", "index": 0}),
        json!({"type": "content_block_start", "index": 1,
            "content_block": {"type": "text", "text": ""}}),
        json!({"type": "content_block_delta", "index": 1,
            "delta": {"type": "text_delta", "text": "Hello"}}),
        json!({"type": "content_block_stop", "index": 1}),
    ]);
    let (app, vendor) = app(seller(Dialect::AnthropicMessages), reply).await;
    let thinking = json!({"type": "thinking", "thinking": "hmm", "signature": "SIG-1"});
    let (status, body) = post(
        app,
        "/v1/messages",
        json!({"model": "m", "max_tokens": 64, "stream": true,
        "thinking": {"type": "enabled", "budget_tokens": 32},
        "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": [thinking, {"type": "text", "text": "Hello"}]},
            {"role": "user", "content": "again"},
        ]}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let sent = sent(&vendor, Dialect::AnthropicMessages);
    assert_eq!(sent["messages"][1]["content"][0], thinking);
    assert_eq!(
        sent["thinking"],
        json!({"type": "enabled", "budget_tokens": 32})
    );
    assert!(
        body.contains("signature_delta") && body.contains("SIG-2"),
        "{body}"
    );
}

/// A vendor that refuses namespaces (xAI) is sent flat tool names, and the
/// client gets its calls back under their namespace.
#[tokio::test]
async fn namespaces_are_flattened_for_a_vendor_that_refuses_them() {
    let call = json!({"type": "function_call", "call_id": "call_2", "name": "ns__f",
        "arguments": "{}", "status": "completed"});
    let reply = responses(vec![
        json!({"type": "response.output_item.added", "output_index": 0,
            "item": {"type": "function_call", "call_id": "call_2", "name": "ns__f",
                "arguments": ""}}),
        json!({"type": "response.output_item.done", "output_index": 0, "item": call}),
    ]);
    let seller = Seller {
        dialect: Dialect::OpenaiResponses,
        quirks: [Quirk::NoNamespaces].into(),
    };
    let (app, vendor) = app(seller, reply).await;
    let (status, body) = post(
        app,
        "/v1/responses",
        json!({"model": "m",
        "tools": [{"type": "namespace", "name": "ns", "description": "tools", "tools": [
            {"type": "function", "name": "f", "parameters": {"type": "object"}},
        ]}],
        "input": [
            {"type": "message", "role": "user", "content": "hi"},
            {"type": "function_call", "call_id": "call_1", "namespace": "ns", "name": "f",
                "arguments": "{}"},
            {"type": "function_call_output", "call_id": "call_1", "output": "ok"},
        ]}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let sent = sent(&vendor, Dialect::OpenaiResponses);
    assert_eq!(
        sent["tools"],
        json!([{"type": "function", "name": "ns__f", "parameters": {"type": "object"}}])
    );
    assert_eq!(sent["input"][1]["name"], "ns__f");
    assert!(sent["input"][1].get("namespace").is_none());
    let body: Value = serde_json::from_str(&body).unwrap();
    let call = body["output"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["type"] == "function_call")
        .unwrap();
    assert_eq!(
        (&call["name"], &call["namespace"]),
        (&json!("f"), &json!("ns"))
    );
}

#[tokio::test]
async fn chat_tool_history_translates_to_messages_and_responses() {
    for body in crate::test_support::chat_tool_history() {
        for dialect in [Dialect::AnthropicMessages, Dialect::OpenaiResponses] {
            let (router, vendor) = app(seller(dialect), hello(dialect)).await;
            let (status, reply) = post(router, "/v1/chat/completions", body.clone()).await;
            assert_eq!(status, 200, "{reply}");
            let sent = sent(&vendor, dialect);
            if dialect == Dialect::AnthropicMessages {
                let messages = &sent["messages"];
                assert_eq!(messages[1]["content"][0]["type"], "tool_use");
                assert_eq!(messages[2]["content"][0]["tool_use_id"], "a");
                assert_eq!(messages[2]["content"][0]["content"], "ok");
                assert_eq!(messages[2]["content"][1]["text"], "next");
            } else {
                let input = &sent["input"];
                assert_eq!(input[1]["type"], "function_call");
                assert_eq!(input[2]["call_id"], "a");
                assert_eq!(input[2]["output"], "ok");
                assert_eq!(input[3]["content"][0]["text"], "next");
            }
        }
    }
}

/// Prompt cache hints reach a seller that takes them, as the client sent
/// them, and are left out for one that has no equivalent.
#[tokio::test]
async fn prompt_cache_hints_reach_the_seller() {
    let cache = json!({"type": "ephemeral"});
    let long = json!({"type": "ephemeral", "ttl": "1h"});
    let tool = json!({"name": "f", "input_schema": {"type": "object"}, "cache_control": long});
    let (messages, vendor) = app(
        seller(Dialect::AnthropicMessages),
        hello(Dialect::AnthropicMessages),
    )
    .await;
    let (status, body) = post(
        messages,
        "/v1/messages",
        json!({"model": "m", "max_tokens": 16, "tools": [tool],
        "system": [{"type": "text", "text": "be brief", "cache_control": long}],
        "messages": [
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1",
                "name": "f", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1",
                "content": "ok", "cache_control": cache}]},
            {"role": "assistant", "content": "noted"},
            {"role": "user", "content": [{"type": "text", "text": "hi",
                "cache_control": cache}]},
        ]}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let upstream = sent(&vendor, Dialect::AnthropicMessages);
    assert_eq!(upstream["tools"], json!([tool]));
    assert_eq!(
        upstream["system"],
        json!([{"type": "text", "text": "be brief", "cache_control": long}])
    );
    assert_eq!(
        upstream["messages"][1]["content"][0]["cache_control"],
        cache
    );
    assert_eq!(
        upstream["messages"][3]["content"][0]["cache_control"],
        cache
    );
    for (dialect, client, request, pointers) in [
        (
            Dialect::OpenaiResponses,
            "/v1/responses",
            json!({"model": "m", "input": "hi", "prompt_cache_key": "s1",
                "text": {"verbosity": "low"}}),
            ["/prompt_cache_key", "/text/verbosity"],
        ),
        (
            Dialect::OpenaiChat,
            "/v1/chat/completions",
            json!({"model": "m", "messages": [{"role": "user", "content": "hi"}],
                "prompt_cache_key": "s1", "verbosity": "low"}),
            ["/prompt_cache_key", "/verbosity"],
        ),
    ] {
        let (app, vendor) = app(seller(dialect), hello(dialect)).await;
        assert_eq!(post(app, client, request.clone()).await.0, 200);
        let sent = sent(&vendor, dialect);
        for pointer in pointers {
            assert_eq!(sent.pointer(pointer), request.pointer(pointer), "{pointer}");
        }
    }
    // Messages has no cache key: it is left out, not refused.
    let (app, vendor) = app(
        seller(Dialect::AnthropicMessages),
        hello(Dialect::AnthropicMessages),
    )
    .await;
    let request = json!({"model": "m", "max_output_tokens": 16, "input": "hi",
        "prompt_cache_key": "s1"});
    assert_eq!(post(app, "/v1/responses", request).await.0, 200);
    assert!(
        sent(&vendor, Dialect::AnthropicMessages)
            .get("prompt_cache_key")
            .is_none()
    );
}

/// A seller whose operations accept two formats is sent a request in the
/// client's own format when one accepts it, and in the first otherwise.
#[tokio::test]
async fn the_operation_in_the_clients_format_is_chosen() {
    let sellers = || {
        vec![
            seller(Dialect::OpenaiChat),
            seller(Dialect::AnthropicMessages),
        ]
    };
    let messages = json!({"model": "m", "max_tokens": 16,
        "messages": [{"role": "user", "content": "hi"}]});
    let (app, vendor) = formats(sellers(), hello(Dialect::AnthropicMessages)).await;
    let (status, body) = post(app, "/v1/messages", messages).await;
    assert_eq!(status, 200, "{body}");
    sent(&vendor, Dialect::AnthropicMessages);
    let (app, vendor) = formats(sellers(), hello(Dialect::OpenaiChat)).await;
    let (status, body) = post(app, "/v1/responses", json!({"model": "m", "input": "hi"})).await;
    assert_eq!(status, 200, "{body}");
    sent(&vendor, Dialect::OpenaiChat);
}

#[tokio::test]
async fn same_protocol_preserves_raw_bytes_and_checks_beta_before_dispatch() {
    use hellas_fetch::{
        profile::Profile,
        resource::{HeaderRule, HeaderValues, Operation},
    };
    let dialect = Dialect::AnthropicMessages;
    let (app, vendor) = formats_with(vec![seller(dialect)], hello(dialect), |_, route| {
        let mut op = Operation::profiled(
            "/v1/messages",
            Profile::AnthropicMessagesV1 {
                max_output_tokens: 16,
            },
            4096,
        );
        op.headers.push(HeaderRule {
            name: "anthropic-beta".into(),
            required: false,
            values: HeaderValues::ListOf(vec!["allowed".into()]),
        });
        route.operation = Some(op);
        route.tls = Some(hellas_fetch::HttpTls {
            roots: hellas_fetch::HttpTrustRoots::WebPki,
            spki_sha256: vec![],
        });
    })
    .await;
    let raw =
        r#"{  "messages": [ { "role":"user","content":"hi" } ], "max_tokens":8, "model":"m" }"#;
    for (beta, expected) in [("forbidden", 400), ("allowed", 200)] {
        let request = Request::post("/v1/messages")
            .header("content-type", "application/json")
            .header("anthropic-beta", beta)
            .body(Body::from(raw))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status().as_u16(), expected);
    }
    let sent = vendor.requests.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].body().unwrap(), raw.as_bytes());
    assert!(
        sent[0]
            .headers
            .contains(&("anthropic-beta".into(), "allowed".into()))
    );
}

#[tokio::test]
async fn failed_translation_tries_the_next_signed_format_before_proposing() {
    let (app, vendor) = formats(
        vec![
            seller(Dialect::OpenaiResponses),
            seller(Dialect::AnthropicMessages),
        ],
        hello(Dialect::AnthropicMessages),
    )
    .await;
    let (status, body) = post(
        app,
        "/v1/chat/completions",
        json!({"model":"m","max_tokens":16,"stop":["END"],"messages":[{"role":"user","content":"hi"}]}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        sent(&vendor, Dialect::AnthropicMessages)["stop_sequences"],
        json!(["END"])
    );
}

/// A Messages client sends its normal version header. Under production
/// operation policies for Chat and Responses, which list no
/// `anthropic-version` or `anthropic-beta`, the request is translated and sent
/// with the destination's headers only: an unsupported version is refused
/// before anything is sent, and the client's beta tokens, like Claude Code's,
/// stay behind.
#[tokio::test]
async fn messages_clients_reach_openai_operations_with_their_version_header() {
    use hellas_fetch::{profile::Profile, resource::Operation};
    for dialect in [Dialect::OpenaiChat, Dialect::OpenaiResponses] {
        let (app, vendor) = formats_with(vec![seller(dialect)], hello(dialect), |_, route| {
            let profile = match dialect {
                Dialect::OpenaiChat => Profile::OpenaiChatV1 {
                    max_output_tokens: 16,
                },
                _ => Profile::OpenaiResponsesV1 {
                    max_output_tokens: 16,
                },
            };
            let mut op = Operation::profiled(path(dialect), profile, 4096);
            op.replace = vec!["authorization".into()];
            route.operation = Some(op);
            route.tls = Some(hellas_fetch::HttpTls {
                roots: hellas_fetch::HttpTrustRoots::WebPki,
                spki_sha256: vec![],
            });
        })
        .await;
        let send = |name: &'static str, value: &'static str| {
            let request = Request::post("/v1/messages")
                .header("content-type", "application/json")
                .header(
                    "anthropic-version",
                    hellas_fetch::profile::ANTHROPIC_VERSION,
                )
                .header(name, value)
                .body(Body::from(
                    json!({"model": "m", "max_tokens": 8,
                        "messages": [{"role": "user", "content": "hi"}]})
                    .to_string(),
                ))
                .unwrap();
            app.clone().oneshot(request)
        };
        let response = send("anthropic-version", "2020-01-01").await.unwrap();
        assert_eq!(response.status(), 400, "{dialect:?}");
        assert!(vendor.requests.lock().unwrap().is_empty());
        for (name, value) in [
            ("user-agent", "claude-cli/2"),
            (
                "anthropic-beta",
                "claude-code-20250219,interleaved-thinking-2025-05-14",
            ),
        ] {
            let response = send(name, value).await.unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            assert_eq!(status, 200, "{dialect:?} {name}: {body:?}");
            assert!(String::from_utf8_lossy(&body).contains("Hello"));
            assert_eq!(sent(&vendor, dialect)["model"], "m");
            let requests = std::mem::take(&mut *vendor.requests.lock().unwrap());
            assert!(
                requests[0]
                    .headers
                    .iter()
                    .all(|(name, _)| !name.starts_with("anthropic-")),
                "{:?}",
                requests[0].headers
            );
        }
    }
}

/// The client's beta tokens govern nothing once translated, but a body field
/// the destination cannot express is still refused, whatever beta named it.
#[tokio::test]
async fn a_translated_beta_still_refuses_what_the_destination_cannot_express() {
    let dialect = Dialect::OpenaiChat;
    let (app, vendor) = formats_with(vec![seller(dialect)], hello(dialect), |_, route| {
        let mut op = hellas_fetch::resource::Operation::profiled(
            path(dialect),
            hellas_fetch::profile::Profile::OpenaiChatV1 {
                max_output_tokens: 16,
            },
            4096,
        );
        op.replace = vec!["authorization".into()];
        route.operation = Some(op);
        route.tls = Some(hellas_fetch::HttpTls {
            roots: hellas_fetch::HttpTrustRoots::WebPki,
            spki_sha256: vec![],
        });
    })
    .await;
    let request = Request::post("/v1/messages")
        .header("content-type", "application/json")
        .header(
            "anthropic-version",
            hellas_fetch::profile::ANTHROPIC_VERSION,
        )
        .header("anthropic-beta", "files-api-2025-04-14")
        .body(Body::from(
            json!({"model": "m", "max_tokens": 8, "messages": [{"role": "user",
                "content": [{"type": "document",
                    "source": {"type": "file", "file_id": "file_1"}}]}]})
            .to_string(),
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), 400);
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    assert!(
        String::from_utf8_lossy(&body).contains("unsupported Anthropic document block"),
        "{body:?}"
    );
    assert!(vendor.requests.lock().unwrap().is_empty());
}

/// A paid response the caller's response cap cut: the head, `prefix` as
/// body, the signed transcript, then the cut.
struct Cut {
    content_type: &'static str,
    prefix: String,
}

impl crate::WorkExecutionBackend for Cut {
    crate::test_support::no_run!();
    fn backends(&self) -> Vec<crate::BackendInfo> {
        crate::test_support::backend(None)
    }
    fn drain(&self) -> futures::future::BoxFuture<'_, Result<(), crate::WorkShutdownError>> {
        Box::pin(async { Ok(()) })
    }
    fn fetch(
        &self,
        _: &str,
        _: Arc<crate::jobs::Job>,
        _: WorkFetchRequest,
    ) -> Result<crate::WorkFetchStream, crate::WorkGatewayError> {
        let http = |event| {
            Ok(WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
                event,
            ))))
        };
        let mut events = vec![http(HttpResponseEvent::Head {
            dropped_non_ascii: false,
            status: 200,
            headers: vec![("content-type".into(), self.content_type.into())],
        })];
        if !self.prefix.is_empty() {
            events.push(http(HttpResponseEvent::Body {
                base64: base64::engine::general_purpose::STANDARD.encode(&self.prefix),
            }));
        }
        events.push(Ok(WorkEvent::Transcript(vec![1, 2, 3])));
        events.push(Err(crate::WorkGatewayError::Cut));
        Ok(Box::pin(futures::stream::iter(events)))
    }
}

/// A paid response cut by the caller's cap reaches every client protocol
/// as what was paid for and an error it does not retry: a stream forwards
/// the prefix and ends with the protocol's error event, and a whole
/// response is a 4xx error in the protocol's shape. Never a 5xx.
#[tokio::test]
async fn a_paid_response_cut_by_the_callers_cap_is_a_client_error() {
    const CUT: &str = "response cut by your cap";
    for dialect in DIALECTS {
        let request = |stream: bool| match dialect {
            Dialect::OpenaiChat => json!({"model": "m", "stream": stream,
                "messages": [{"role": "user", "content": "hi"}]}),
            Dialect::OpenaiResponses => json!({"model": "m", "stream": stream, "input": "hi"}),
            Dialect::AnthropicMessages => json!({"model": "m", "max_tokens": 16,
                "stream": stream, "messages": [{"role": "user", "content": "hi"}]}),
        };
        let hello = hello(dialect);
        let end = hello.find("Hello").unwrap();
        let sse_prefix = hello[..end + hello[end..].find("\n\n").unwrap() + 2].to_owned();
        let app = |content_type, prefix: &str| {
            serve(
                Arc::new(Cut {
                    content_type,
                    prefix: prefix.into(),
                }),
                vec![seller(dialect)],
                |_, _| {},
            )
        };

        let streamed = app("text/event-stream", &sse_prefix).await;
        let (status, body) = post(streamed, path(dialect), request(true)).await;
        assert_eq!(status, 200, "{dialect:?}: {body}");
        let (paid, error) = body.split_at(
            body.find(CUT)
                .unwrap_or_else(|| panic!("{dialect:?}: {body}")),
        );
        assert!(paid.contains("Hello"), "{dialect:?}: {body}");
        assert!(
            !error.contains("server_error") && !error.contains("api_error"),
            "{dialect:?}: {body}"
        );

        for (content_type, prefix) in [
            ("application/json", r#"{"id":"partial","choices":[{"mess"#),
            ("text/event-stream", sse_prefix.as_str()),
            ("application/json", ""),
        ] {
            for stream in [false, true] {
                // A stream with a prefix is checked above.
                if !prefix.is_empty() && stream {
                    continue;
                }
                let response = post_response(
                    app(content_type, prefix).await,
                    path(dialect),
                    request(stream),
                )
                .await;
                let status = response.status().as_u16();
                let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap();
                let body: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(
                    status, 422,
                    "{dialect:?} {content_type} stream={stream}: {body}"
                );
                let message = body["error"]["message"].as_str().unwrap();
                assert!(message.contains(CUT), "{dialect:?}: {body}");
                if dialect == Dialect::AnthropicMessages {
                    assert_eq!(body["type"], "error");
                    assert_eq!(body["error"]["type"], "invalid_request_error");
                }
            }
        }
    }
}

/// Codex's second turn echoes its reasoning item with `"content": null`. An
/// explicit null means the field is absent, so the seller sends the item
/// without the key, and a typed optional field set to null is left out too.
#[tokio::test]
async fn codex_turn_two_sends_its_reasoning_without_null_fields() {
    let seller = Seller {
        dialect: Dialect::OpenaiResponses,
        quirks: [Quirk::NoNamespaces].into(),
    };
    let (app, vendor) = app(seller, hello(Dialect::OpenaiResponses)).await;
    let (status, body) = post(
        app,
        "/v1/responses",
        json!({"model": "m", "include": ["reasoning.encrypted_content"],
        "tool_choice": null,
        "tools": [{"type": "namespace", "name": "multi_agent_v1", "description": "agents",
            "tools": [{"type": "function", "name": "spawn", "parameters": {"type": "object"}}]}],
        "input": [
            {"type": "message", "role": "user", "content": "read SPEC.md"},
            {"type": "reasoning", "id": "rs_1", "summary": [], "content": null,
                "encrypted_content": "SEALED-1"},
            {"type": "function_call", "call_id": "call_1", "name": "exec_command",
                "arguments": "{}"},
            {"type": "function_call_output", "call_id": "call_1", "output": "spec"},
        ]}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let sent = sent(&vendor, Dialect::OpenaiResponses);
    assert_eq!(
        sent["input"][1],
        json!({"type": "reasoning", "id": "rs_1", "summary": [],
            "encrypted_content": "SEALED-1"})
    );
    assert!(sent.get("tool_choice").is_none(), "{sent}");
}

/// Turn two of a reasoning model's tool loop replays its reasoning. A Chat
/// seller takes it back as the `reasoning_content` of the assistant turn it
/// preceded, from codex's Responses items and claude's thinking blocks alike.
#[tokio::test]
async fn replayed_reasoning_reaches_a_chat_seller_as_reasoning_content() {
    let call = json!({"id": "call_1", "type": "function",
        "function": {"name": "read", "arguments": "{}"}});
    for (dialect, body, expected) in [
        (
            Dialect::OpenaiResponses,
            json!({"model": "m", "input": [
                {"type": "message", "role": "user", "content": "read SPEC.md"},
                {"type": "reasoning", "id": "rs_1", "content": null,
                    "summary": [{"type": "summary_text", "text": "Read the spec."}]},
                {"type": "function_call", "call_id": "call_1", "name": "read",
                    "arguments": "{}"},
                {"type": "function_call_output", "call_id": "call_1", "output": "spec"},
            ]}),
            json!({"role": "assistant", "content": null, "tool_calls": [call],
                "reasoning_content": "Read the spec."}),
        ),
        (
            Dialect::AnthropicMessages,
            json!({"model": "m", "max_tokens": 16, "messages": [
                {"role": "user", "content": "read SPEC.md"},
                {"role": "assistant", "content": [
                    {"type": "thinking", "thinking": "Read the spec."},
                    {"type": "tool_use", "id": "call_1", "name": "read", "input": {}},
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "call_1", "content": "spec"},
                ]},
            ]}),
            json!({"role": "assistant", "content": null, "tool_calls": [call],
                "reasoning_content": "Read the spec."}),
        ),
    ] {
        let (app, vendor) = app(seller(Dialect::OpenaiChat), hello(Dialect::OpenaiChat)).await;
        let (status, reply) = post(app, path(dialect), body).await;
        assert_eq!(status, 200, "{dialect:?}: {reply}");
        let sent = sent(&vendor, Dialect::OpenaiChat);
        assert_eq!(sent["messages"][1], expected, "{dialect:?}: {sent}");
    }
}

/// A vendor's refusal reaches the client in the vendor's words, read from
/// the same error evidence the outcome classifier reads, whatever its shape.
#[tokio::test]
async fn a_vendor_refusal_is_quoted_from_the_classifiers_evidence() {
    let failed = json!({"type": "response.failed", "response": {"status": "failed",
        "error": {"code": "server_error", "message": "failed upstream"}}});
    for (dialect, status, content_type, reply, words) in [
        (
            Dialect::OpenaiResponses,
            400,
            "application/json",
            json!({"code": "Client specified an invalid argument",
                "error": "Could not decode the compaction blob."})
            .to_string(),
            "Could not decode the compaction blob.",
        ),
        (
            Dialect::OpenaiChat,
            400,
            "application/json",
            json!({"error": {"message": "bad tool", "type": "invalid_request_error",
                "code": null}})
            .to_string(),
            "bad tool",
        ),
        (
            Dialect::AnthropicMessages,
            400,
            "application/json",
            json!({"type": "error", "error": {"type": "invalid_request_error",
                "message": "Invalid message role."}})
            .to_string(),
            "Invalid message role.",
        ),
        (
            Dialect::AnthropicMessages,
            529,
            "text/event-stream",
            sse(&[
                json!({"type": "error", "error": {"type": "overloaded_error",
                "message": "Overloaded"}}),
            ]),
            "Overloaded",
        ),
        (
            Dialect::OpenaiResponses,
            500,
            "text/event-stream",
            sse(&[failed]),
            "failed upstream",
        ),
    ] {
        let (app, _) = answered(
            vec![seller(dialect)],
            status,
            content_type,
            reply,
            |_, _| {},
        )
        .await;
        // A client in another protocol: the gateway reads the refusal itself.
        let client = match dialect {
            Dialect::OpenaiChat => "/v1/responses",
            _ => "/v1/chat/completions",
        };
        let request = match client {
            "/v1/responses" => json!({"model": "m", "max_output_tokens": 16, "input": "hi"}),
            _ => {
                json!({"model": "m", "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]})
            }
        };
        let (got, body) = post(app, client, request).await;
        assert!((400..600).contains(&got), "{dialect:?}: {got} {body}");
        assert!(
            body.contains(&format!("seller refused: {words}")),
            "{dialect:?}: {body}"
        );
    }
}

/// Claude Code puts a `system` entry inside `messages[]`. A vendor whose
/// Messages operation declares `hoist-system` gets it, in order, at the end
/// of the top-level `system` blocks; any other keeps it in its place.
#[tokio::test]
async fn hoist_system_moves_inner_system_entries_where_the_vendor_declares_it() {
    let request = json!({"model": "m", "max_tokens": 16,
    "system": [{"type": "text", "text": "be brief"}],
    "messages": [
        {"role": "user", "content": "hi"},
        {"role": "system", "content": "# Environment"},
        {"role": "user", "content": "again"},
    ]});
    let hoisting = Seller {
        dialect: Dialect::AnthropicMessages,
        quirks: [Quirk::HoistSystem].into(),
    };
    let (hoisted, vendor) = app(hoisting, hello(Dialect::AnthropicMessages)).await;
    let (status, body) = post(hoisted, "/v1/messages", request.clone()).await;
    assert_eq!(status, 200, "{body}");
    let upstream = sent(&vendor, Dialect::AnthropicMessages);
    assert_eq!(
        upstream["system"],
        json!([{"type": "text", "text": "be brief"}, {"type": "text", "text": "# Environment"}])
    );
    assert_eq!(
        upstream["messages"],
        json!([{"role": "user", "content": [
            {"type": "text", "text": "hi"}, {"type": "text", "text": "again"},
        ]}])
    );
    // Without the quirk, the client's request goes as it came.
    let (app, vendor) = app(
        seller(Dialect::AnthropicMessages),
        hello(Dialect::AnthropicMessages),
    )
    .await;
    assert_eq!(post(app, "/v1/messages", request).await.0, 200);
    assert_eq!(
        sent(&vendor, Dialect::AnthropicMessages)["messages"][1]["role"],
        "system"
    );
}

/// When every operation refuses a request, the refusal lists their reasons,
/// the closest first: the operation at the request's own path that got
/// furthest, not the last one tried.
#[tokio::test]
async fn a_refusal_names_the_closest_operations_reason_first() {
    use hellas_fetch::{
        profile::Profile,
        resource::{HeaderRule, HeaderValues, Operation},
    };
    let dialect = Dialect::AnthropicMessages;
    let (app, vendor) = formats_with(
        vec![seller(dialect), seller(dialect)],
        hello(dialect),
        |index, route| {
            let mut op = Operation::profiled(
                "/v1/messages",
                Profile::AnthropicMessagesV1 {
                    max_output_tokens: 16,
                },
                4096,
            );
            if index == 0 {
                op.queries = vec!["beta=true".into()];
                op.headers.push(HeaderRule {
                    name: "anthropic-beta".into(),
                    required: false,
                    values: HeaderValues::ListOf(vec!["claude-code-20250219".into()]),
                });
            }
            route.operation = Some(op);
            route.tls = Some(hellas_fetch::HttpTls {
                roots: hellas_fetch::HttpTrustRoots::WebPki,
                spki_sha256: vec![],
            });
        },
    )
    .await;
    let request = Request::post("/v1/messages?beta=true")
        .header("content-type", "application/json")
        .header(
            "anthropic-beta",
            "claude-code-20250219,files-api-2025-04-14",
        )
        .body(Body::from(
            json!({"model": "m", "max_tokens": 8,
                "messages": [{"role": "user", "content": "hi"}]})
            .to_string(),
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), 400);
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    let message = body["error"]["message"].as_str().unwrap();
    let headers = message
        .find("/v1/messages?beta=true: ")
        .unwrap_or_else(|| panic!("{message}"));
    let query = message
        .find("/v1/messages: query outside the offered operation")
        .unwrap_or_else(|| panic!("{message}"));
    assert!(headers < query, "{message}");
    assert!(vendor.requests.lock().unwrap().is_empty());
}

/// The signed operation a production seller offers for `dialect`: a profile
/// with an output cap, no queries, a credential header and public TLS.
fn production(dialect: Dialect, route: &mut HttpRoute) {
    use hellas_fetch::{profile::Profile, resource::Operation};
    let profile = match dialect {
        Dialect::OpenaiChat => Profile::OpenaiChatV1 {
            max_output_tokens: 16,
        },
        Dialect::OpenaiResponses => Profile::OpenaiResponsesV1 {
            max_output_tokens: 16,
        },
        Dialect::AnthropicMessages => Profile::AnthropicMessagesV1 {
            max_output_tokens: 16,
        },
    };
    let mut op = Operation::profiled(path(dialect), profile, 4096);
    op.replace = vec!["authorization".into()];
    route.operation = Some(op);
    route.tls = Some(hellas_fetch::HttpTls {
        roots: hellas_fetch::HttpTrustRoots::WebPki,
        spki_sha256: vec![],
    });
}

/// A query belongs to the client's protocol. Claude Code posts Messages to
/// `/v1/messages?beta=true`; translated for a seller of another protocol,
/// whose operation offers no query, the request goes without it.
#[tokio::test]
async fn a_translated_request_leaves_the_clients_query_behind() {
    let clients = [
        (
            Dialect::OpenaiChat,
            json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}),
        ),
        (
            Dialect::OpenaiResponses,
            json!({"model": "m", "input": "hi"}),
        ),
        (
            Dialect::AnthropicMessages,
            json!({"model": "m", "max_tokens": 8,
                "messages": [{"role": "user", "content": "hi"}]}),
        ),
    ];
    for dialect in DIALECTS {
        for (client, body) in &clients {
            if *client == dialect {
                continue;
            }
            let (app, vendor) = formats_with(vec![seller(dialect)], hello(dialect), |_, route| {
                production(dialect, route)
            })
            .await;
            let (status, reply) =
                post(app, &format!("{}?beta=true", path(*client)), body.clone()).await;
            assert_eq!(status, 200, "{client:?} to {dialect:?}: {reply}");
            // `sent` checks the URL is the operation's path, with no query.
            assert_eq!(sent(&vendor, dialect)["model"], "m");
        }
    }
}

/// Responses names instructions `developer`. Chat sellers all take
/// `system`, and some chat templates refuse `developer`, so a translated
/// request carries `system`; a Chat client's own role is sent as it chose.
#[tokio::test]
async fn developer_instructions_reach_a_chat_seller_as_system() {
    let dialect = Dialect::OpenaiChat;
    let (responses, vendor) = app(seller(dialect), hello(dialect)).await;
    let (status, reply) = post(
        responses,
        "/v1/responses",
        json!({"model": "m", "input": [
            {"type": "message", "role": "developer", "content": "be brief"},
            {"type": "message", "role": "user", "content": "hi"},
        ]}),
    )
    .await;
    assert_eq!(status, 200, "{reply}");
    let roles: Vec<_> = sent(&vendor, dialect)["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| message["role"].clone())
        .collect();
    assert_eq!(roles, [json!("system"), json!("user")]);

    let (chat, vendor) = app(seller(dialect), hello(dialect)).await;
    let request = json!({"model": "m", "messages": [
        {"role": "developer", "content": "be brief"},
        {"role": "user", "content": "hi"},
    ]});
    let (status, reply) = post(chat, "/v1/chat/completions", request.clone()).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(sent(&vendor, dialect), request);
}

/// A seller that sends its event-stream head, then holds the body until
/// released, and records when its stream is dropped.
struct Held {
    release: Arc<tokio::sync::Notify>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
    reply: Vec<u8>,
}

struct DropFlag(Arc<std::sync::atomic::AtomicBool>);
impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl crate::WorkExecutionBackend for Held {
    crate::test_support::no_run!();
    fn backends(&self) -> Vec<crate::BackendInfo> {
        crate::test_support::backend(None)
    }
    fn drain(&self) -> futures::future::BoxFuture<'_, Result<(), crate::WorkShutdownError>> {
        Box::pin(async { Ok(()) })
    }
    fn fetch(
        &self,
        _: &str,
        _: Arc<crate::jobs::Job>,
        _: WorkFetchRequest,
    ) -> Result<crate::WorkFetchStream, crate::WorkGatewayError> {
        let http = |event| WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(event)));
        let release = self.release.clone();
        let flag = DropFlag(self.dropped.clone());
        let body = base64::engine::general_purpose::STANDARD.encode(&self.reply);
        Ok(Box::pin(async_stream::stream! {
            let _flag = flag;
            yield Ok(http(HttpResponseEvent::Head {
                dropped_non_ascii: false,
                status: 200,
                headers: vec![("content-type".into(), "text/event-stream".into())],
            }));
            release.notified().await;
            yield Ok(http(HttpResponseEvent::Body { base64: body }));
            yield Ok(WorkEvent::Output(OutputEvent::Finished {
                stop_reason: StopReason::EndOfText,
                usage: None,
            }));
        }))
    }
}

/// A vendor reading a long prompt sends its event-stream head long before
/// its first event. A streaming client gets its status and SSE headers at
/// that head, in every protocol and whether or not the request is
/// translated, and dropping the response drops the Fetch stream.
#[tokio::test]
async fn a_streamed_response_is_committed_at_the_sellers_head() {
    let clients = [
        (
            "/v1/chat/completions",
            json!({"model": "m", "max_tokens": 16, "stream": true, "messages": [{"role": "user", "content": "hi"}]}),
        ),
        (
            "/v1/responses",
            json!({"model": "m", "max_output_tokens": 16, "stream": true, "input": "hi"}),
        ),
        (
            "/v1/messages",
            json!({"model": "m", "max_tokens": 16, "stream": true,
                "messages": [{"role": "user", "content": "hi"}]}),
        ),
    ];
    for dialect in DIALECTS {
        for (client, request) in &clients {
            let held = Arc::new(Held {
                release: Arc::new(tokio::sync::Notify::new()),
                dropped: Default::default(),
                reply: hello(dialect).into_bytes(),
            });
            let app = serve(held.clone(), vec![seller(dialect)], |_, _| {}).await;
            let response = tokio::select! {
                response = post_response(app.clone(), client, request.clone()) => response,
                () = context().sleep(std::time::Duration::from_secs(5)) => {
                    panic!("{client} to {dialect:?}: no head before the body")
                }
            };
            assert_eq!(response.status(), 200, "{client} to {dialect:?}");
            assert!(
                response.headers()["content-type"]
                    .to_str()
                    .unwrap()
                    .starts_with("text/event-stream"),
                "{client} to {dialect:?}"
            );
            assert!(!held.dropped.load(std::sync::atomic::Ordering::SeqCst));
            drop(response);
            assert!(
                held.dropped.load(std::sync::atomic::Ordering::SeqCst),
                "{client} to {dialect:?}: the Fetch stream outlived its client"
            );

            // Released, the same request streams the vendor's words.
            let response = post_response(app, client, request.clone()).await;
            held.release.notify_one();
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            assert!(
                String::from_utf8_lossy(&body).contains("Hello"),
                "{client} to {dialect:?}: {body:?}"
            );
        }
    }
}

/// A non-streaming request still waits for the body: its status may yet be
/// a refusal read from it.
#[tokio::test]
async fn an_unstreamed_response_waits_for_the_body() {
    let dialect = Dialect::OpenaiChat;
    let held = Arc::new(Held {
        release: Arc::new(tokio::sync::Notify::new()),
        dropped: Default::default(),
        reply: hello(dialect).into_bytes(),
    });
    let app = serve(held.clone(), vec![seller(dialect)], |_, _| {}).await;
    let pending = post_response(app, "/v1/responses", json!({"model": "m", "input": "hi"}));
    tokio::pin!(pending);
    tokio::select! {
        response = &mut pending => panic!("answered before the body: {}", response.status()),
        () = context().sleep(std::time::Duration::from_millis(200)) => {}
    }
    held.release.notify_one();
    assert_eq!(pending.await.status(), 200);
}

/// A complete seller response followed by a signed transcript of `size`
/// bytes.
struct Signed {
    reply: String,
    size: usize,
}

impl crate::WorkExecutionBackend for Signed {
    crate::test_support::no_run!();
    fn backends(&self) -> Vec<crate::BackendInfo> {
        crate::test_support::backend(None)
    }
    fn drain(&self) -> futures::future::BoxFuture<'_, Result<(), crate::WorkShutdownError>> {
        Box::pin(async { Ok(()) })
    }
    fn fetch(
        &self,
        _: &str,
        _: Arc<crate::jobs::Job>,
        _: WorkFetchRequest,
    ) -> Result<crate::WorkFetchStream, crate::WorkGatewayError> {
        let http = |event| {
            Ok(WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
                event,
            ))))
        };
        Ok(Box::pin(futures::stream::iter([
            http(HttpResponseEvent::Head {
                dropped_non_ascii: false,
                status: 200,
                headers: vec![("content-type".into(), "text/event-stream".into())],
            }),
            http(HttpResponseEvent::Body {
                base64: base64::engine::general_purpose::STANDARD.encode(&self.reply),
            }),
            Ok(WorkEvent::Transcript(vec![b't'; self.size])),
            Ok(WorkEvent::Output(OutputEvent::Finished {
                stop_reason: StopReason::EndOfText,
                usage: None,
            })),
        ])))
    }
}

/// A translated response carries its signed transcript inline in `hellas`
/// while the base64 fits the raw route's inline bound, and otherwise only its
/// SHA-256 as `transcript_digest`, so a long job's final SSE line stays small.
#[tokio::test]
async fn a_large_transcript_reaches_the_client_as_its_digest() {
    use hellas_rpc::provenance::{MAX_INLINE_TRANSCRIPT_BYTES, encode_hex};
    use sha2::Digest as _;
    let dialect = Dialect::OpenaiChat;
    // The largest transcript whose base64 fits, and one byte-triple more.
    let fits = MAX_INLINE_TRANSCRIPT_BYTES / 4 * 3;
    for (size, inline) in [(fits, true), (fits + 3, false)] {
        for stream in [true, false] {
            let app = serve(
                Arc::new(Signed {
                    reply: hello(dialect),
                    size,
                }),
                vec![seller(dialect)],
                |_, _| {},
            )
            .await;
            let (status, body) = post(
                app,
                "/v1/responses",
                json!({"model": "m", "stream": stream, "input": "hi"}),
            )
            .await;
            assert_eq!(status, 200, "{size} stream={stream}: {body}");
            let encoded = base64::engine::general_purpose::STANDARD.encode(vec![b't'; size]);
            let digest = encode_hex(&sha2::Sha256::digest(vec![b't'; size]).into());
            assert_eq!(
                body.contains(&format!(r#""transcript":"{encoded}""#)),
                inline,
                "{size} stream={stream}"
            );
            assert_eq!(
                body.contains(&format!(r#""transcript_digest":"{digest}""#)),
                !inline,
                "{size} stream={stream}"
            );
        }
    }
}

#[tokio::test]
async fn a_chat_stream_without_done_does_not_complete_a_response() {
    let chat = Dialect::OpenaiChat;
    let reply = hello(chat).replace("data: [DONE]\n\n", "");
    for stream in [false, true] {
        let (app, _) = app(seller(chat), reply.clone()).await;
        let (status, body) = post(
            app,
            "/v1/responses",
            json!({"model": "m", "input": "hi", "stream": stream}),
        )
        .await;
        assert!(body.contains("without [DONE]"), "{status} {body}");
        assert!(!body.contains("response.completed"), "{body}");
        if stream {
            assert_eq!(status, 200);
            assert!(body.contains("Hello"));
        } else {
            assert!(status >= 400);
        }
    }
}

#[tokio::test]
async fn thinking_edits_survive_passthrough_and_cannot_be_lost_in_translation() {
    let mut request = json!({"model":"m","max_tokens":16,"messages":[
        {"role":"user","content":"first"},
        {"role":"assistant","content":[
            {"type":"thinking","thinking":"old","signature":"sig"},
            {"type":"text","text":"one"}
        ]},
        {"role":"user","content":"second"},
        {"role":"assistant","content":[
            {"type":"thinking","thinking":"new","signature":"sig"},
            {"type":"text","text":"two"}
        ]},
        {"role":"user","content":"next"}
    ],"context_management":{"edits":[{"type":"clear_thinking_20251015",
        "keep":{"type":"thinking_turns","value":1}}]}});
    let messages = Dialect::AnthropicMessages;
    let chat = Dialect::OpenaiChat;
    let (native, vendor) = app(seller(messages), hello(messages)).await;
    let (status, body) = post(native, path(messages), request.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(sent(&vendor, messages), request);

    let (translated, vendor) = app(seller(chat), hello(chat)).await;
    let (status, body) = post(translated.clone(), path(messages), request.clone()).await;
    assert_eq!(status, 400, "{body}");
    assert!(vendor.requests.lock().unwrap().is_empty());

    request["context_management"]["edits"][0]["keep"] = json!("all");
    let (status, body) = post(translated, path(messages), request).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        sent(&vendor, chat)["messages"][1]["reasoning_content"],
        "old"
    );
}

#[tokio::test]
async fn chat_translation_rejects_reasoning_without_an_assistant_turn() {
    let reason = json!({"type":"reasoning", "summary":[{"type":"summary_text","text":"context"}]});
    let user = json!({"type":"message","role":"user","content":"hello"});
    for input in [json!([user, reason]), json!([reason, user])] {
        let (app, vendor) = app(seller(Dialect::OpenaiChat), hello(Dialect::OpenaiChat)).await;
        let (status, _) = post(app, "/v1/responses", json!({"model":"m","input":input})).await;
        assert_eq!(status, 400);
        assert!(vendor.requests.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_frame_that_is_not_utf8_keeps_the_frames_before_it() {
    let good = sse(&[json!({"choices":[{"index":0,"delta":{"content":"retained-prefix"}}]})]);
    let bytes = [good.as_bytes(), b"data: \xff\n\n"].concat();
    let mut decoder = hellas_adaptors::seller::Decoder::for_dialect(Dialect::OpenaiChat);
    let before = decoder.push(&bytes).unwrap();
    assert!(
        matches!(&before[..], [OutputEvent::TextDelta {delta, ..}] if delta == "retained-prefix"),
        "{before:?}"
    );
    assert!(decoder.failure().unwrap().to_string().contains("UTF-8"));
    let held = Arc::new(Held {
        release: Arc::new(tokio::sync::Notify::new()),
        dropped: Default::default(),
        reply: bytes,
    });
    held.release.notify_one();
    let router = serve(held, vec![seller(Dialect::OpenaiChat)], |_, _| {}).await;
    let request = json!({"model":"m","input":"hi","stream":true});
    let (status, body) = post(router, "/v1/responses", request).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("retained-prefix"), "{body}");
    assert!(body.contains("response.failed"), "{body}");
}

#[tokio::test]
async fn qa_stream_keeps_a_whole_sse_frame_before_a_coalesced_error() {
    let prefix = sse(&[json!({"choices":[{"index":0,"delta":{"content":"retained-prefix"}}]})]);
    let error = sse(&[json!({"error":{"message":"late failure"}})]);
    let mut separate = hellas_adaptors::seller::Decoder::for_dialect(Dialect::OpenaiChat);
    let before = separate.push(prefix.as_bytes()).unwrap();
    assert!(
        matches!(&before[..], [OutputEvent::TextDelta {delta, ..}] if delta == "retained-prefix")
    );
    assert!(separate.push(error.as_bytes()).is_err());
    let (router, _) = app(seller(Dialect::OpenaiChat), prefix + &error).await;
    let (status, body) = post(
        router,
        "/v1/responses",
        json!({"model":"m","input":"hi","stream":true}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("response.failed"), "{body}");
    assert!(body.contains("retained-prefix"), "{body}");
}

#[tokio::test]
async fn qa_buffered_responses_can_replay_their_own_reasoning_to_chat() {
    let reply = sse(&[
        json!({"choices":[{"index":0,"delta":{"reasoning_content":"think"}}]}),
        json!({"choices":[{"index":0,"delta":{"content":"hello"},"finish_reason":"stop"}]}),
    ]) + "data: [DONE]\n\n";
    let (router, _) = app(seller(Dialect::OpenaiChat), reply).await;
    let (status, first) = post(
        router.clone(),
        "/v1/responses",
        json!({"model":"m","input":"hi"}),
    )
    .await;
    assert_eq!(status, 200, "{first}");
    let first: Value = serde_json::from_str(&first).unwrap();
    let mut input = vec![json!({"role":"user","content":"hi"})];
    input.extend(first["output"].as_array().unwrap().iter().cloned());
    input.push(json!({"role":"user","content":"again"}));
    let (status, second) = post(router, "/v1/responses", json!({"model":"m","input":input})).await;
    assert_eq!(
        status, 200,
        "could not replay {}: {second}",
        first["output"]
    );
}

#[tokio::test]
async fn qa_responses_keeps_parts_present_only_in_the_done_item() {
    let reply = responses(vec![
        json!({"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"A"}),
        json!({"type":"response.output_item.done","output_index":0,"item":{
            "type":"message","content":[{"type":"output_text","text":"A"},{"type":"output_text","text":"B"}]
        }}),
    ]);
    let (app, _) = app(seller(Dialect::OpenaiResponses), reply).await;
    let (status, body) = post(
        app,
        "/v1/chat/completions",
        json!({"model":"m","messages":[{"role":"user","content":"hi"}]}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "AB");
}

#[tokio::test]
async fn qa_responses_tool_arguments_use_the_complete_value() {
    let args = r#"{"x":1}"#;
    let reply = responses(vec![
        json!({"type":"response.output_item.added","output_index":0,"item":{
            "type":"function_call","name":"f","call_id":"a","arguments":""
        }}),
        json!({"type":"response.function_call_arguments.delta","output_index":0,"delta":"{\"x\":"}),
        json!({"type":"response.function_call_arguments.done","output_index":0,"arguments":args}),
        json!({"type":"response.output_item.done","output_index":0,"item":{
            "type":"function_call","name":"f","call_id":"a","arguments":args,"status":"completed"
        }}),
    ]);
    let (app, _) = app(seller(Dialect::OpenaiResponses), reply).await;
    let (status, body) = post(
        app,
        "/v1/chat/completions",
        json!({"model":"m","messages":[{"role":"user","content":"hi"}]}),
    )
    .await;
    if status == 200 {
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"],
            args
        );
    }
}

#[tokio::test]
async fn qa_incomplete_function_call_is_not_reported_as_executable_to_chat() {
    let reply = responses(vec![
        json!({"type":"response.output_item.done","output_index":0,
        "item":{"type":"function_call","call_id":"c","name":"f","arguments":"{}","status":"incomplete"}}),
    ]);
    let (router, _) = app(seller(Dialect::OpenaiResponses), reply).await;
    let (status, body) = post(
        router,
        "/v1/chat/completions",
        json!({
            "model":"m","messages":[{"role":"user","content":"hi"}],
            "tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}]
        }),
    )
    .await;
    if status == 200 {
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_ne!(body["choices"][0]["finish_reason"], "tool_calls", "{body}");
    }
}

#[tokio::test]
async fn qa_later_partial_chat_usage_does_not_erase_known_input_counts() {
    let reply = sse(&[
        json!({"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}],
               "usage":{"prompt_tokens":10,"completion_tokens":1,
                        "prompt_tokens_details":{"cached_tokens":7,"cache_write_tokens":1}}}),
        json!({"choices":[],"usage":{"completion_tokens":2}}),
    ]) + "data: [DONE]\n\n";
    let (router, _) = app(seller(Dialect::OpenaiChat), reply).await;
    let (status, body) = post(router, "/v1/responses", json!({"model":"m","input":"hi"})).await;
    if status == 200 {
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            body["usage"],
            json!({"input_tokens":10,"output_tokens":2,"total_tokens":12,
            "input_tokens_details":{"cached_tokens":7,"cache_write_tokens":1}})
        );
    }
}

#[tokio::test]
async fn qa_encrypted_reasoning_id_is_stable_across_sse_events() {
    let reply = responses(vec![
        json!({"type":"response.output_item.added","output_index":0,
            "item":{"type":"reasoning","id":"rs_1","summary":[]}}),
        json!({"type":"response.reasoning_summary_text.delta","item_id":"rs_1",
            "output_index":0,"summary_index":0,"delta":"why"}),
        json!({"type":"response.output_item.done","output_index":0,
            "item":{"type":"reasoning","id":"rs_1","encrypted_content":"SEALED",
                    "summary":[{"type":"summary_text","text":"why"}]}}),
    ]);
    let (router, _) = app(seller(Dialect::OpenaiResponses), reply).await;
    let (status, body) = post(
        router,
        "/v1/responses",
        json!({
            "model":"m","input":"hi","stream":true,"include":["reasoning.encrypted_content"]
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let events: Vec<Value> = body
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .map(|data| serde_json::from_str(data).unwrap())
        .collect();
    let find = |kind: &str| events.iter().find(|event| event["type"] == kind).unwrap();
    let id = &find("response.output_item.done")["item"]["id"];
    assert_eq!(id, "rs_1");
    assert_eq!(&find("response.output_item.added")["item"]["id"], id);
    assert_eq!(
        &find("response.reasoning_summary_text.delta")["item_id"],
        id
    );
}

#[tokio::test]
async fn qa_responses_keeps_messages_on_opposite_sides_of_a_call_separate() {
    let reply = responses(vec![
        message(0, "before"),
        json!({"type":"response.output_item.done","output_index":0,"item":{
            "type":"message","role":"assistant","status":"completed",
            "content":[{"type":"output_text","text":"before"}]}}),
        json!({"type":"response.output_item.done","output_index":1,"item":{
            "type":"function_call","name":"f","call_id":"c","arguments":"{}","status":"completed"}}),
        message(2, "after"),
        json!({"type":"response.output_item.done","output_index":2,"item":{
            "type":"message","role":"assistant","status":"completed",
            "content":[{"type":"output_text","text":"after"}]}}),
    ]);
    let (router, _) = app(seller(Dialect::OpenaiResponses), reply).await;
    let (status, body) = post(
        router,
        "/v1/responses",
        json!({"model":"m","input":"hi","stream":true}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let last: Value = serde_json::from_str(
        body.lines()
            .rev()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(last["type"], "response.completed");
    let items = &last["response"]["output"];
    assert_eq!(items[0]["content"][0]["text"], "before", "{items}");
    assert_eq!(items[1]["type"], "function_call");
    assert_eq!(items[2]["content"][0]["text"], "after");
}

#[tokio::test]
async fn qa_zero_argument_messages_tool_call_streams_as_valid_json_to_chat() {
    let reply = messages(&[
        json!({"type":"content_block_start","index":0,
            "content_block":{"type":"tool_use","id":"id1","name":"f","input":{}}}),
        json!({"type":"content_block_stop","index":0}),
    ])
    .replace("end_turn", "tool_use");
    let (router, _) = app(seller(Dialect::AnthropicMessages), reply).await;
    let mut input = json!({"model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}],
        "tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}]});
    let (status, buffered) = post(router.clone(), "/v1/chat/completions", input.clone()).await;
    assert_eq!(status, 200, "{buffered}");
    let whole: Value = serde_json::from_str(&buffered).unwrap();
    let expected = &whole["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"];
    assert_eq!(expected, "{}");
    input["stream"] = json!(true);
    let (status, body) = post(router, "/v1/chat/completions", input).await;
    assert_eq!(status, 200, "{body}");
    let mut arguments = String::new();
    for line in body.lines().filter_map(|line| line.strip_prefix("data: ")) {
        if line == "[DONE]" {
            break;
        }
        let event: Value = serde_json::from_str(line).unwrap();
        if let Some(delta) =
            event["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"].as_str()
        {
            arguments.push_str(delta);
        }
    }
    assert_eq!(&json!(arguments), expected, "{body}");
}

#[tokio::test]
async fn qa_inconsistent_cache_details_cannot_inflate_input_usage() {
    let reply = sse(&[
        json!({"choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":"stop"}]}),
        json!({"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":1,
            "total_tokens":4,"prompt_tokens_details":{"cached_tokens":7}}}),
    ]) + "data: [DONE]\n\n";
    let (router, _) = app(seller(Dialect::OpenaiChat), reply).await;
    let (status, body) = post(
        router,
        "/v1/messages",
        json!({
            "model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}]
        }),
    )
    .await;
    if status == 200 {
        let body: Value = serde_json::from_str(&body).unwrap();
        let u = &body["usage"];
        let total: u64 = [
            "input_tokens",
            "cache_read_input_tokens",
            "cache_creation_input_tokens",
        ]
        .iter()
        .filter_map(|field| u[*field].as_u64())
        .sum();
        assert_eq!(total, 3, "{u}");
    }
}

#[tokio::test]
async fn integrity_gateway_chat_refusal_reaches_messages() {
    let d = Dialect::OpenaiChat;
    let reply = hello(d).replace("\"content\":\"Hello\"", "\"refusal\":\"declined\"");
    assert!(reply.contains("declined"));
    let (router, _) = app(seller(d), reply).await;
    let (status, body) = post(
        router,
        "/v1/messages",
        json!({
            "model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}]
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("declined"), "{body}");
}

#[tokio::test]
async fn integrity_gateway_chat_answer_excludes_reasoning() {
    let d = Dialect::OpenaiChat;
    let reply = hello(d).replace(
        "\"content\":\"Hello\"",
        "\"reasoning_content\":\"planning\",\"content\":\"Hello\"",
    );
    assert!(reply.contains("planning"));
    let (router, _) = app(seller(d), reply).await;
    let (status, body) = post(
        router,
        path(d),
        json!({
            "model":"m","messages":[{"role":"user","content":"hi"}]
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let reply: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        reply["choices"][0]["message"]["content"], "Hello",
        "{reply}"
    );
}

/// Each client's answer and refusal texts, from a buffered response.
fn said(path: &str, body: &str) -> (String, String) {
    let body: Value = serde_json::from_str(body).unwrap();
    let texts = |parts: &Value, kind: &str, field: &str| -> String {
        parts
            .as_array()
            .into_iter()
            .flatten()
            .filter(|part| part["type"] == kind)
            .map(|part| part[field].as_str().unwrap())
            .collect()
    };
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    match path {
        "/v1/chat/completions" => {
            let message = &body["choices"][0]["message"];
            (text(&message["content"]), text(&message["refusal"]))
        }
        "/v1/responses" => {
            let content = &body["output"][0]["content"];
            (
                texts(content, "output_text", "text"),
                texts(content, "refusal", "refusal"),
            )
        }
        // Messages has no refusal of its own: a separate block carries it.
        "/v1/messages" if body["stop_reason"] == "refusal" => {
            (String::new(), texts(&body["content"], "text", "text"))
        }
        "/v1/messages" => (texts(&body["content"], "text", "text"), String::new()),
        _ => (text(&body["choices"][0]["text"]), String::new()),
    }
}

/// The seller's refusal reaches each client once, as a refusal, however the
/// seller spreads it over deltas, `done` events and the terminal. One whose
/// words the output limit cut is still a refusal.
#[tokio::test]
async fn a_refusal_reaches_every_client_once_and_apart_from_the_answer() {
    let part = json!({"type": "refusal", "refusal": "I decline"});
    let item = json!({"type": "message", "role": "assistant", "content": [part]});
    let delta = |text: &str| {
        json!({"type": "response.refusal.delta", "output_index": 0,
               "content_index": 0, "delta": text})
    };
    let done = json!({"type": "response.refusal.done", "output_index": 0,
                      "content_index": 0, "refusal": "I decline"});
    let item_done =
        json!({"type": "response.output_item.done", "output_index": 0, "item": item.clone()});
    let mut terminal_only = responses(vec![]);
    terminal_only = terminal_only.replace(
        "\"response\":{",
        &format!("\"response\":{{\"output\":[{item}],"),
    );
    assert!(terminal_only.contains("I decline"));
    let chat = sse(&[
        json!({"choices": [{"index": 0, "delta": {"refusal": "I "}}]}),
        json!({"choices": [{"index": 0, "delta": {"refusal": "decline"}}]}),
        json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}),
    ]) + "data: [DONE]\n\n";
    for (label, dialect, reply) in [
        ("chat", Dialect::OpenaiChat, chat.clone()),
        (
            "cut chat",
            Dialect::OpenaiChat,
            chat.replace("\"stop\"", "\"length\""),
        ),
        (
            "messages",
            Dialect::AnthropicMessages,
            declined(&messages(&[])),
        ),
        (
            "everything",
            Dialect::OpenaiResponses,
            responses(vec![
                delta("I "),
                delta("decline"),
                done.clone(),
                item_done.clone(),
            ]),
        ),
        (
            "a late suffix",
            Dialect::OpenaiResponses,
            responses(vec![delta("I "), done]),
        ),
        (
            "only the item",
            Dialect::OpenaiResponses,
            responses(vec![item_done]),
        ),
        ("only the terminal", Dialect::OpenaiResponses, terminal_only),
    ] {
        for (path, mut request) in clients() {
            let (router, _) = app(seller(dialect), reply.clone()).await;
            let (status, body) = post(router.clone(), path, request.clone()).await;
            assert_eq!(status, 200, "{label} {path}: {body}");
            let (answer, refusal) = said(path, &body);
            assert_eq!(answer, "", "{label} {path}: {body}");
            let whole: Value = serde_json::from_str(&body).unwrap();
            match path {
                // One text and no field for a refusal: only the reason tells.
                "/v1/completions" => {
                    assert_eq!(whole["choices"][0]["finish_reason"], "content_filter")
                }
                _ => assert_eq!(refusal, "I decline", "{label} {path}: {body}"),
            }
            if path == "/v1/responses" {
                assert_eq!(whole["status"], "completed", "{label}");
            }
            request["stream"] = json!(true);
            let (status, body) = post(router, path, request).await;
            assert_eq!(status, 200, "{label} {path}: {body}");
            let deltas: String = body
                .lines()
                .filter_map(|line| line.strip_prefix("data: "))
                .filter(|data| *data != "[DONE]")
                .map(|data| serde_json::from_str::<Value>(data).unwrap())
                .filter_map(|event| {
                    let delta = match path {
                        "/v1/chat/completions" => &event["choices"][0]["delta"]["refusal"],
                        "/v1/messages" => &event["delta"]["text"],
                        _ if event["type"] == "response.refusal.delta" => &event["delta"],
                        _ => &Value::Null,
                    };
                    delta.as_str().map(str::to_owned)
                })
                .collect();
            let expected = if path == "/v1/completions" {
                ""
            } else {
                "I decline"
            };
            assert_eq!(deltas, expected, "{label} {path}: {body}");
        }
    }
}

/// `reply` as a Messages seller ends it when the model declines.
fn declined(reply: &str) -> String {
    let stop = "\"stop_reason\":\"end_turn\"";
    assert_eq!(reply.matches(stop).count(), 1);
    reply.replace(
        stop,
        r#""stop_reason":"refusal","stop_details":{"type":"refusal","category":null,"explanation":"I decline"}"#,
    )
}

/// A Messages seller that declines midway: what it had said stays the answer,
/// and its explanation is the refusal.
#[tokio::test]
async fn a_messages_refusal_after_an_answer_keeps_both_apart() {
    let dialect = Dialect::AnthropicMessages;
    let partial = hello(dialect);
    let silent = partial.replace("\"end_turn\"", "\"refusal\"");
    assert_ne!(silent, partial);
    // A vendor may stop more than once, and explain only later.
    let told = declined(&partial);
    let stop = |reply: &str| {
        let mut frames = reply.split_inclusive("\n\n");
        frames
            .find(|frame| frame.contains("stop_reason"))
            .unwrap()
            .to_owned()
    };
    let late = silent.replace(&stop(&silent), &(stop(&silent) + &stop(&told).repeat(2)));
    for (reply, words) in [(told, "I decline"), (late, "I decline"), (silent, "")] {
        for (path, request) in clients() {
            let (router, _) = app(seller(dialect), reply.clone()).await;
            let (status, body) = post(router, path, request).await;
            assert_eq!(status, 200, "{path}: {body}");
            let whole: Value = serde_json::from_str(&body).unwrap();
            let texts = |parts: &Value, field: &str| -> Vec<String> {
                let parts = parts.as_array().unwrap().iter();
                parts
                    .filter_map(|part| Some(part[field].as_str()?.to_owned()))
                    .collect()
            };
            let mut both = vec!["Hello"];
            both.extend((!words.is_empty()).then_some(words));
            match path {
                "/v1/chat/completions" => {
                    let message = &whole["choices"][0]["message"];
                    assert_eq!(message["content"], "Hello", "{body}");
                    assert_eq!(message["refusal"].as_str().unwrap_or(""), words, "{body}");
                }
                "/v1/messages" => {
                    assert_eq!(texts(&whole["content"], "text"), both, "{body}");
                    assert_eq!(whole["stop_reason"], "refusal");
                }
                "/v1/responses" => {
                    let output = whole["output"].as_array().unwrap();
                    let parts: Value = output
                        .iter()
                        .flat_map(|item| item["content"].as_array().unwrap().clone())
                        .collect();
                    assert_eq!(texts(&parts, "text"), ["Hello"], "{body}");
                    assert_eq!(texts(&parts, "refusal").concat(), words, "{body}");
                }
                _ => {
                    assert_eq!(whole["choices"][0]["text"], "Hello");
                    assert_eq!(whole["choices"][0]["finish_reason"], "content_filter");
                }
            }
        }
    }
}

/// Text, calls and text again keep their order and their items, and the
/// buffered response has the items the stream ends with.
#[tokio::test]
async fn buffered_and_streamed_responses_hold_the_same_items() {
    let reply = responses(vec![
        json!({"type": "response.output_item.added", "output_index": 0,
            "item": {"type": "reasoning", "id": "rs_1", "summary": []}}),
        json!({"type": "response.reasoning_summary_text.delta", "output_index": 0,
            "summary_index": 0, "delta": "why"}),
        message(1, "before"),
        json!({"type": "response.output_item.done", "output_index": 2, "item": {
            "type": "function_call", "call_id": "c", "name": "f", "arguments": "{}"}}),
        message(3, "after"),
        message(4, "last"),
    ]);
    let (router, _) = app(seller(Dialect::OpenaiResponses), reply).await;
    let request = json!({"model": "m", "input": "hi"});
    let shape = |output: &Value| -> Vec<Value> {
        output
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                json!([
                    item["type"],
                    item["status"],
                    item["content"][0]["text"],
                    item["summary"][0]["text"],
                    item["arguments"]
                ])
            })
            .collect()
    };
    let ids = |output: &Value| {
        let ids: Vec<_> = output
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["id"].to_string())
            .collect();
        ids.iter().collect::<std::collections::BTreeSet<_>>().len()
    };
    let (_, body) = post(router.clone(), "/v1/responses", request.clone()).await;
    let buffered: Value = serde_json::from_str(&body).unwrap();
    let mut streaming = request;
    streaming["stream"] = json!(true);
    let (_, body) = post(router, "/v1/responses", streaming).await;
    let last = body
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap();
    let streamed: Value = serde_json::from_str::<Value>(last).unwrap()["response"].take();
    let expected = [
        json!(["reasoning", "completed", null, "why", null]),
        json!(["message", "completed", "before", null, null]),
        json!(["function_call", "completed", null, null, "{}"]),
        json!(["message", "completed", "after", null, null]),
        json!(["message", "completed", "last", null, null]),
    ];
    for response in [&buffered, &streamed] {
        assert_eq!(shape(&response["output"]), expected, "{response}");
        assert_eq!(ids(&response["output"]), 5, "{response}");
    }
}

#[tokio::test]
async fn several_choices_reach_only_a_seller_that_answers_the_client_as_is() {
    let chat = "/v1/chat/completions";
    let request = |stream: bool| {
        json!({"model": "m", "n": 2, "stream": stream,
               "messages": [{"role": "user", "content": "hi"}]})
    };
    let two = r#"{"choices":[{"index":0},{"index":1}]}"#;
    let (router, _) = answered(
        vec![seller(Dialect::OpenaiChat)],
        200,
        "application/json",
        two.into(),
        |_, _| {},
    )
    .await;
    assert_eq!(post(router, chat, request(false)).await, (200, two.into()));
    for (dialect, stream) in [
        (Dialect::OpenaiChat, true),
        (Dialect::OpenaiResponses, false),
        (Dialect::AnthropicMessages, false),
    ] {
        let (router, vendor) = app(seller(dialect), hello(dialect)).await;
        let (status, body) = post(router, chat, request(stream)).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("`n` must be 1"), "{body}");
        assert!(vendor.requests.lock().unwrap().is_empty());
    }
}

/// A call the output cap cut short is not offered to a client to run.
#[tokio::test]
async fn a_cut_tool_call_ends_as_a_length_stop() {
    let start = json!({"index": 0, "id": "c", "function": {"name": "f", "arguments": "{\"x\":"}});
    let chat = sse(&[
        json!({"choices": [{"index": 0, "delta": {"tool_calls": [start]}}]}),
        json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "length"}]}),
    ]) + "data: [DONE]\n\n";
    let cut = messages(&[
        json!({"type": "content_block_start", "index": 0,
            "content_block": {"type": "tool_use", "id": "c", "name": "f", "input": {}}}),
        json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "input_json_delta", "partial_json": "{\"x\":"}}),
        json!({"type": "content_block_stop", "index": 0}),
    ])
    .replace("end_turn", "max_tokens");
    // One that ended before its first argument looks like a call of none.
    let unsaid = messages(&[
        json!({"type": "content_block_start", "index": 0,
            "content_block": {"type": "tool_use", "id": "c", "name": "f", "input": {}}}),
        json!({"type": "content_block_stop", "index": 0}),
    ])
    .replace("end_turn", "max_tokens");
    let call = json!({"type": "function_call", "call_id": "c", "name": "f", "arguments": ""});
    let limited = |events: Vec<Value>| {
        responses(events)
            .replace("response.completed", "response.incomplete")
            .replace(
                "\"response\":{",
                "\"response\":{\"incomplete_details\":{\"reason\":\"max_output_tokens\"},",
            )
    };
    let unstated = limited(vec![
        json!({"type": "response.output_item.added", "output_index": 0, "item": call}),
        json!({"type": "response.output_item.done", "output_index": 0, "item": call}),
    ]);
    assert!(unstated.contains("incomplete_details"));
    // One that reads as whole is still cut if the vendor says so.
    let mut stated = call.clone();
    stated["arguments"] = json!("{\"x\":1}");
    let unclear = done_item(0, &stated);
    stated["status"] = json!("incomplete");
    // Or if it says so only at the end.
    let ending = limited(vec![unclear]).replace(
        "\"incomplete_details\"",
        &format!("\"output\":[{stated}],\"incomplete_details\""),
    );
    assert!(ending.contains("\"output\""));
    let stated = limited(vec![done_item(0, &stated)]);
    for (dialect, reply) in [
        (Dialect::OpenaiChat, chat),
        (Dialect::AnthropicMessages, cut),
        (Dialect::AnthropicMessages, unsaid),
        (Dialect::OpenaiResponses, unstated),
        (Dialect::OpenaiResponses, stated),
        (Dialect::OpenaiResponses, ending),
    ] {
        for (path, request) in clients().into_iter().filter(|c| c.0 != "/v1/completions") {
            let (router, _) = app(seller(dialect), reply.clone()).await;
            let (status, body) = post(router, path, request).await;
            assert_eq!(status, 200, "{body}");
            let body: Value = serde_json::from_str(&body).unwrap();
            match path {
                "/v1/chat/completions" => {
                    assert_eq!(body["choices"][0]["finish_reason"], "length");
                    assert!(body["choices"][0]["message"].get("tool_calls").is_none());
                }
                "/v1/messages" => {
                    assert_eq!(body["stop_reason"], "max_tokens");
                    assert_eq!(body["content"][0]["type"], "text", "{body}");
                }
                // Responses marks the call itself.
                _ => {
                    assert_eq!(body["status"], "incomplete");
                    assert_eq!(body["output"][0]["status"], "incomplete");
                }
            }
        }
    }
}

/// A Messages client could not send back a call whose input is no object.
#[tokio::test]
async fn a_messages_client_gets_only_calls_it_can_replay() {
    let call = json!({"index": 0, "id": "c", "function": {"name": "f", "arguments": "[1]"}});
    let chat = sse(&[
        json!({"choices": [{"index": 0, "delta": {"tool_calls": [call]},
                                         "finish_reason": "tool_calls"}]}),
    ]) + "data: [DONE]\n\n";
    for stream in [false, true] {
        let request = json!({"model": "m", "max_tokens": 8, "stream": stream,
                             "messages": [{"role": "user", "content": "hi"}]});
        let (router, _) = app(seller(Dialect::OpenaiChat), chat.clone()).await;
        let (status, body) = post(router, "/v1/messages", request).await;
        assert_eq!(status, if stream { 200 } else { 502 }, "{body}");
        assert!(body.contains("not a JSON object"), "{body}");
        assert!(!body.contains("message_stop"), "{body}");
    }
}

/// A call the response went on after was whole, though it had no arguments:
/// the client gets that one, and the cut one only as unfinished.
#[tokio::test]
async fn a_whole_call_before_a_cut_one_is_kept() {
    let tool = |index: usize| {
        [
            json!({"type": "content_block_start", "index": index, "content_block":
                {"type": "tool_use", "id": format!("c{index}"), "name": "f", "input": {}}}),
            json!({"type": "content_block_stop", "index": index}),
        ]
    };
    let anthropic = messages(&[tool(0), tool(1)].concat());
    let item = |index: usize, kind: &str| {
        json!({"type": format!("response.output_item.{kind}"), "output_index": index, "item":
            {"type": "function_call", "call_id": format!("c{index}"), "name": "f", "arguments": ""}})
    };
    let openai = responses(vec![
        item(0, "added"),
        item(0, "done"),
        item(1, "added"),
        item(1, "done"),
    ]);
    for (dialect, whole, cut) in [
        (
            Dialect::AnthropicMessages,
            anthropic.replace("end_turn", "tool_use"),
            anthropic.replace("end_turn", "max_tokens"),
        ),
        (
            Dialect::OpenaiResponses,
            openai.clone(),
            openai
                .replace("response.completed", "response.incomplete")
                .replace(
                    "\"response\":{",
                    "\"response\":{\"incomplete_details\":{\"reason\":\"max_output_tokens\"},",
                ),
        ),
    ] {
        for (reply, calls, reason) in [(whole, 2, "tool_calls"), (cut, 1, "length")] {
            let (router, _) = app(seller(dialect), reply).await;
            let (path, request) = clients()[0].clone();
            let (status, body) = post(router, path, request).await;
            assert_eq!(status, 200, "{body}");
            let body: Value = serde_json::from_str(&body).unwrap();
            let choice = &body["choices"][0];
            assert_eq!(choice["finish_reason"], reason, "{dialect:?}: {body}");
            let given = choice["message"]["tool_calls"].as_array().unwrap();
            assert_eq!(given.len(), calls, "{dialect:?}: {body}");
            assert!(
                given
                    .iter()
                    .all(|call| call["function"]["arguments"] == "{}")
            );
        }
    }
}

/// `reply`, from a Responses seller, as a Responses client gets it: the whole
/// response, and the events of a stream.
async fn answers(reply: &str) -> (Value, Vec<Value>) {
    let mut request = json!({"model": "m", "input": "hi"});
    let ask = async |request: Value| {
        let (router, _) = app(seller(Dialect::OpenaiResponses), reply.to_owned()).await;
        let (status, body) = post(router, "/v1/responses", request).await;
        assert_eq!(status, 200, "{body}");
        body
    };
    let whole = serde_json::from_str(&ask(request.clone()).await).unwrap();
    request["stream"] = json!(true);
    let events = ask(request).await;
    let events = events
        .lines()
        .filter_map(|line| line.strip_prefix("data: "));
    (
        whole,
        events
            .map(|data| serde_json::from_str(data).unwrap())
            .collect(),
    )
}

fn of_type<'a>(events: &'a [Value], kind: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|event| event["type"] == kind)
        .collect()
}

fn done_item(index: usize, item: &Value) -> Value {
    json!({"type": "response.output_item.done", "output_index": index, "item": item})
}

/// Parts keep their order and what describes each: an answer, a refusal and
/// an answer again are three parts of one message, however they arrive.
#[tokio::test]
async fn message_parts_keep_their_order_and_their_annotations() {
    let citation = |title: &str| {
        json!({"type": "url_citation", "start_index": 0, "end_index": 1,
               "url": "https://example.com/", "title": title})
    };
    let text = |text: &str, annotations: Value| json!({"type": "output_text", "text": text, "annotations": annotations});
    let refusal = json!({"type": "refusal", "refusal": "R"});
    let delta = |part: usize, kind: &str, delta: &str| {
        json!({"type": format!("response.{kind}.delta"), "output_index": 0,
               "content_index": part, "delta": delta})
    };
    let cited = |part: usize, title: &str| {
        json!({"type": "response.output_text.annotation.added", "output_index": 0,
               "content_index": part, "annotation_index": 0, "annotation": citation(title)})
    };
    let message = |parts: &[Value]| {
        json!({"type": "message", "id": "m", "role": "assistant", "status": "completed",
               "content": parts})
    };
    let none = || json!([]);
    let mixed = [
        text("A", none()),
        refusal,
        text("B", json!([citation("b")])),
    ];
    let twins = [
        text("A", none()),
        text("B", json!([citation("b"), citation("b")])),
    ];
    let bare = [text("A", none()), text("B", none())];
    let deltas = || vec![delta(0, "output_text", "A"), delta(1, "output_text", "B")];
    let twice = || vec![cited(1, "b"), cited(1, "b")];
    for (label, expected, events) in [
        (
            "only the item",
            &mixed[..],
            vec![done_item(0, &message(&mixed))],
        ),
        (
            "deltas",
            &mixed,
            vec![
                delta(0, "output_text", "A"),
                delta(1, "refusal", "R"),
                delta(2, "output_text", "B"),
                cited(2, "b"),
            ],
        ),
        (
            "a missing middle",
            &mixed[..2],
            vec![
                delta(0, "output_text", "A"),
                done_item(0, &message(&mixed[..2])),
            ],
        ),
        (
            "inline",
            &twins,
            [deltas(), vec![done_item(0, &message(&twins))]].concat(),
        ),
        (
            "events",
            &twins,
            [deltas(), twice(), vec![done_item(0, &message(&bare))]].concat(),
        ),
        (
            "both",
            &twins,
            [deltas(), twice(), vec![done_item(0, &message(&twins))]].concat(),
        ),
        (
            "both, the item first",
            &twins,
            [deltas(), vec![done_item(0, &message(&twins))], twice()].concat(),
        ),
        (
            "one of two in an event",
            &twins,
            [
                deltas(),
                vec![cited(1, "b"), done_item(0, &message(&twins))],
            ]
            .concat(),
        ),
        (
            "between the texts",
            &twins,
            vec![
                delta(0, "output_text", "A"),
                cited(1, "b"),
                cited(1, "b"),
                delta(1, "output_text", "B"),
            ],
        ),
    ] {
        let (whole, events) = answers(&responses(events)).await;
        let last = &events.last().unwrap()["response"];
        for response in [&whole, last] {
            let output = response["output"].as_array().unwrap();
            assert_eq!(output.len(), 1, "{label}: {response}");
            assert_eq!(output[0]["content"], json!(expected), "{label}: {response}");
        }
        for event in of_type(&events, "response.output_text.annotation.added") {
            let part = event["content_index"].as_u64().unwrap() as usize;
            assert_eq!(part, expected.len() - 1, "{label}: {event}");
        }
    }
    // An annotation of a part that has ended still names it.
    let late = [deltas(), vec![cited(0, "a")]].concat();
    let (whole, events) = answers(&responses(late)).await;
    let [event] = of_type(&events, "response.output_text.annotation.added")[..] else {
        panic!("{events:?}");
    };
    assert_eq!(event["content_index"], 0);
    let parts = &whole["output"][0]["content"];
    assert_eq!(parts[0]["annotations"], json!([citation("a")]));
    assert_eq!(
        parts,
        &events.last().unwrap()["response"]["output"][0]["content"]
    );
}

/// The reasoning a client was streamed is the reasoning its final item has,
/// under one id, whatever the vendor's sealed item says again.
#[tokio::test]
async fn sealed_reasoning_keeps_the_summary_and_id_already_sent() {
    let summary = |texts: &[&str]| -> Value {
        let parts = texts
            .iter()
            .map(|text| json!({"type": "summary_text", "text": text}));
        parts.collect()
    };
    let sealed = |texts: &[&str]| {
        json!({"type": "reasoning", "id": "rs_1", "encrypted_content": "SEALED",
               "summary": summary(texts)})
    };
    let delta = |part: usize, delta: &str| {
        json!({"type": "response.reasoning_summary_text.delta", "item_id": "rs_1",
               "output_index": 0, "summary_index": part, "delta": delta})
    };
    let added = json!({"type": "response.output_item.added", "output_index": 0,
                       "item": {"type": "reasoning", "id": "rs_1", "summary": []}});
    for (label, events, expected) in [
        (
            "empty",
            vec![added.clone(), delta(0, "why"), done_item(0, &sealed(&[]))],
            &["why"][..],
        ),
        (
            "conflicting",
            vec![
                added.clone(),
                delta(0, "why"),
                done_item(0, &sealed(&["not"])),
            ],
            &["why"],
        ),
        (
            "longer",
            vec![
                added.clone(),
                delta(0, "why"),
                done_item(0, &sealed(&["why so"])),
            ],
            &["why so"],
        ),
        (
            "two parts",
            vec![
                added.clone(),
                delta(0, "why"),
                delta(1, "how"),
                done_item(0, &sealed(&["why", "how"])),
            ],
            &["why", "how"],
        ),
        (
            "not added",
            vec![delta(0, "why"), done_item(0, &sealed(&["why"]))],
            &["why"],
        ),
        (
            "only the item",
            vec![done_item(0, &sealed(&["why"]))],
            &["why"],
        ),
        ("no text", vec![done_item(0, &sealed(&[]))], &[]),
        (
            "after the answer began",
            vec![
                added.clone(),
                delta(0, "why"),
                message(1, "so"),
                done_item(0, &sealed(&[])),
            ],
            &["why"],
        ),
        (
            "longer, after the answer began",
            vec![
                added.clone(),
                delta(0, "why"),
                message(1, "so"),
                done_item(0, &sealed(&["why now"])),
            ],
            &["why now"],
        ),
    ] {
        let (whole, events) = answers(&responses(events)).await;
        let mut done = of_type(&events, "response.output_item.done");
        done.retain(|event| event["item"]["type"] == "reasoning");
        let [last] = done[..] else {
            panic!("{label}: {done:?}");
        };
        let end = events.last().unwrap();
        for item in [
            &whole["output"][0],
            &end["response"]["output"][0],
            &last["item"],
        ] {
            assert_eq!(item["summary"], summary(expected), "{label}: {item}");
            assert_eq!(item["encrypted_content"], "SEALED", "{label}");
        }
        assert_eq!(whole["output"][0]["id"], "rs_1", "{label}");
        let said = of_type(&events, "response.reasoning_summary_text.done");
        let said: Vec<_> = said
            .iter()
            .map(|event| event["text"].as_str().unwrap())
            .collect();
        assert_eq!(said, expected, "{label}");
        for event in events.iter().filter(|event| event["output_index"] == 0) {
            let id = event.get("item_id").unwrap_or(&event["item"]["id"]);
            assert_eq!(id, "rs_1", "{label}: {event}");
        }
    }
}

/// An item that was done is done once. A seal the vendor gives only in the
/// terminal is in the whole response, under the summary already sent.
#[tokio::test]
async fn a_seal_after_its_item_was_done_completes_nothing_twice() {
    let item = |text: &str| {
        json!({"type": "reasoning", "id": "rs_1",
               "summary": [{"type": "summary_text", "text": text}]})
    };
    let mut sealed = item("why now");
    sealed["encrypted_content"] = json!("SEALED");
    let reply = responses(vec![done_item(0, &item("why")), message(1, "so")]).replace(
        "\"response\":{",
        &format!("\"response\":{{\"output\":[{sealed}],"),
    );
    let (whole, events) = answers(&reply).await;
    let mut done = of_type(&events, "response.output_item.done");
    done.retain(|event| event["item"]["id"] == "rs_1");
    assert_eq!(done.len(), 1, "{done:?}");
    assert_eq!(
        of_type(&events, "response.reasoning_summary_text.done").len(),
        1
    );
    for response in [&whole, &events.last().unwrap()["response"]] {
        assert_eq!(
            response["output"].as_array().unwrap().len(),
            2,
            "{response}"
        );
        let item = &response["output"][0];
        assert_eq!(item["summary"][0]["text"], "why", "{item}");
        assert_eq!(item["encrypted_content"], "SEALED", "{item}");
    }
}

/// The log probabilities of a text go out with it, all of them again when it
/// is done, and each once however often the vendor repeats them.
#[tokio::test]
async fn text_events_carry_their_log_probabilities() {
    let token = |text: &str| json!({"token": text, "logprob": -0.5, "bytes": text.as_bytes(), "top_logprobs": []});
    let delta = |part: usize, text: &str, logprobs: Option<Value>| {
        let mut event = json!({"type": "response.output_text.delta", "output_index": 0,
                               "content_index": part, "delta": text});
        if let Some(logprobs) = logprobs {
            event["logprobs"] = logprobs;
        }
        event
    };
    let done = |text: &str, logprobs: Value| {
        json!({"type": "response.output_text.done", "output_index": 0, "content_index": 0,
               "text": text, "logprobs": logprobs})
    };
    let item = |logprobs: Value| {
        done_item(
            0,
            &json!({"type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": "ab", "annotations": [], "logprobs": logprobs}]}),
        )
    };
    let both = || json!([token("a"), token("b")]);
    let streamed = || {
        vec![
            delta(0, "a", Some(json!([token("a")]))),
            delta(0, "b", Some(json!([token("b")]))),
        ]
    };
    let silent = || vec![delta(0, "a", None), delta(0, "b", Some(json!([])))];
    let some = || {
        vec![
            delta(0, "a", None),
            delta(0, "b", Some(json!([token("b")]))),
        ]
    };
    let paired = || vec![json!([token("a")]), json!([token("b")])];
    for (label, events, deltas, aggregate) in [
        ("none", silent(), vec![json!([]), json!([])], json!([])),
        ("deltas", streamed(), paired(), both()),
        (
            "repeated",
            [streamed(), vec![done("ab", both()), item(both())]].concat(),
            paired(),
            both(),
        ),
        (
            "only when done",
            [silent(), vec![done("ab", both())]].concat(),
            vec![json!([]), json!([])],
            both(),
        ),
        (
            "only in the item",
            [silent(), vec![item(both())]].concat(),
            vec![json!([]), json!([])],
            both(),
        ),
        ("no deltas", vec![item(both())], vec![both()], both()),
        (
            "the rest when done",
            vec![delta(0, "a", Some(json!([token("a")]))), done("ab", both())],
            paired(),
            both(),
        ),
        (
            "some, then all when done",
            [some(), vec![done("ab", both()), item(both())]].concat(),
            vec![json!([]), json!([])],
            both(),
        ),
        (
            "some twice, then all",
            [some(), vec![done("ab", json!([token("b")])), item(both())]].concat(),
            vec![json!([]), json!([])],
            both(),
        ),
        (
            "some, never all",
            [some(), vec![done("ab", json!([]))]].concat(),
            vec![json!([]), json!([])],
            json!([token("b")]),
        ),
    ] {
        let (whole, events) = answers(&responses(events)).await;
        let sent = of_type(&events, "response.output_text.delta");
        let sent: Vec<_> = sent.iter().map(|event| event["logprobs"].clone()).collect();
        assert_eq!(sent, deltas, "{label}");
        let [done] = of_type(&events, "response.output_text.done")[..] else {
            panic!("{label}: {events:?}");
        };
        assert_eq!(done["logprobs"], aggregate, "{label}");
        let end = &events.last().unwrap()["response"];
        for response in [&whole, end] {
            let given = response["output"][0]["content"][0].get("logprobs");
            let given = given.cloned().unwrap_or_else(|| json!([]));
            assert_eq!(given, aggregate, "{label}: {response}");
        }
    }
    // Two parts: each has its own, even if the item has them as one.
    let own = |text: &str| Some(json!([token(text)]));
    for (first, second) in [("a", "b"), ("a", ""), ("", "b"), ("", "")] {
        let given = |text: &str| own(text).filter(|_| !text.is_empty());
        let two = vec![delta(0, "a", given(first)), delta(1, "b", given(second))];
        let (whole, events) = answers(&responses([two, vec![item(both())]].concat())).await;
        let done = of_type(&events, "response.output_text.done");
        // The first part ended before the item, so it tells what it had.
        assert_eq!(done[0]["logprobs"], given(first).unwrap_or(json!([])));
        assert_eq!(Some(&done[1]["logprobs"]), own("b").as_ref());
        for response in [&whole, &events.last().unwrap()["response"]] {
            for (part, text) in ["a", "b"].into_iter().enumerate() {
                let part = &response["output"][0]["content"][part];
                assert_eq!(part.get("logprobs"), own(text).as_ref(), "{response}");
            }
        }
    }
    // A token of both parts tells nothing of either.
    let two = vec![
        delta(0, "a", None),
        delta(1, "b", own("b")),
        item(json!([token("ab")])),
    ];
    let (whole, _) = answers(&responses(two)).await;
    let content = &whole["output"][0]["content"];
    assert_eq!(content[0].get("logprobs"), None);
    assert_eq!(content[1].get("logprobs"), own("b").as_ref());
    // A Chat seller's come beside their text.
    let chat = sse(&[
        json!({"choices": [{"index": 0, "delta": {"content": "a"},
            "logprobs": {"content": [token("a")]}}]}),
        json!({"choices": [{"index": 0, "delta": {"content": "b"},
            "logprobs": {"content": [token("b")]}, "finish_reason": "stop"}]}),
    ]) + "data: [DONE]\n\n";
    let (router, _) = app(seller(Dialect::OpenaiChat), chat).await;
    let request = json!({"model": "m", "input": "hi", "stream": true});
    let (_, body) = post(router, "/v1/responses", request).await;
    let events: Vec<Value> = body
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .map(|data| serde_json::from_str(data).unwrap())
        .collect();
    let sent = of_type(&events, "response.output_text.delta");
    let sent: Vec<_> = sent.iter().map(|event| event["logprobs"].clone()).collect();
    assert_eq!(sent, paired());
}

/// A built-in tool's item is no part of the answer: only a Responses client
/// gets it, whole or streamed.
#[tokio::test]
async fn a_built_in_item_reaches_only_a_responses_client() {
    let search = json!({"id": "ws_1", "type": "web_search_call", "status": "completed",
                        "action": {"type": "search", "query": "weather"}});
    let reply = responses(vec![
        json!({"type": "response.output_item.added", "output_index": 0, "item": search}),
        done_item(0, &search),
        message(1, "Sunny"),
    ]);
    for (path, mut request) in clients() {
        let (router, _) = app(seller(Dialect::OpenaiResponses), reply.clone()).await;
        let (status, whole) = post(router.clone(), path, request.clone()).await;
        assert_eq!(status, 200, "{path}: {whole}");
        request["stream"] = json!(true);
        let (status, streamed) = post(router, path, request).await;
        assert_eq!(status, 200, "{path}: {streamed}");
        for body in [&whole, &streamed] {
            let shown = body.contains("web_search_call") || body.contains("ws_1");
            assert_eq!(shown, path == "/v1/responses", "{path}: {body}");
            assert!(body.contains("Sunny"), "{path}: {body}");
        }
        let whole: Value = serde_json::from_str(&whole).unwrap();
        match path {
            "/v1/chat/completions" => {
                assert_eq!(whole["choices"][0]["message"]["content"], "Sunny")
            }
            "/v1/completions" => assert_eq!(whole["choices"][0]["text"], "Sunny"),
            "/v1/messages" => {
                assert_eq!(whole["content"], json!([{"type": "text", "text": "Sunny"}]))
            }
            _ => assert_eq!(whole["output"][0], search),
        }
    }
}

#[tokio::test]
async fn integrity_hoisted_write_preserves_error_flag() {
    let d = Dialect::AnthropicMessages;
    let request = json!({"model":"m","max_tokens":16,"messages":[
        {"role":"user","content":"write it"},
        {"role":"system","content":"context"},
        {"role":"assistant","content":[{"type":"tool_use","id":"a","name":"Write","input":{}}]},
        {"role":"user","content":[{"type":"tool_result","tool_use_id":"a","content":"","is_error":true}]}
    ]});
    for hoist in [false, true] {
        let target = if hoist {
            Seller {
                dialect: d,
                quirks: [Quirk::HoistSystem].into(),
            }
        } else {
            seller(d)
        };
        let (router, vendor) = app(target, hello(d)).await;
        let (status, body) = post(router, path(d), request.clone()).await;
        assert_eq!(status, 200, "{body}");
        let upstream = sent(&vendor, d);
        let block = &upstream["messages"].as_array().unwrap().last().unwrap()["content"][0];
        assert_eq!(block["type"], "tool_result");
        assert_eq!(block["is_error"], true, "hoist={hoist}: {block}");
    }
}

#[tokio::test]
async fn qa_messages_without_message_stop_cannot_complete_a_response() {
    let dialect = Dialect::AnthropicMessages;
    let reply = hello(dialect)
        .split_once("event: message_stop")
        .unwrap()
        .0
        .to_owned();
    let (app, _) = app(seller(dialect), reply).await;
    let (status, body) = post(app, "/v1/responses", json!({"model":"m","input":"hi"})).await;
    assert!(
        status >= 400,
        "accepted an incomplete Messages stream with {status} {body}"
    );
}

#[tokio::test]
async fn qa_messages_start_keeps_the_sellers_prompt_and_cache_counts() {
    let d = Dialect::AnthropicMessages;
    let reply = sse(&[json!({"type":"message_start","message":{"usage":{
        "input_tokens":3,"output_tokens":1,"cache_read_input_tokens":2,
        "cache_creation_input_tokens":1
    }}})])
        + hello(d).split_once("\n\n").unwrap().1;
    let (router, _) = app(seller(d), reply).await;
    let (status, body) = post(
        router,
        "/v1/messages",
        json!({
            "model":"m","max_tokens":16,"stream":true,"messages":[{"role":"user","content":"hi"}]
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let start: Value = serde_json::from_str(
        body.lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(start["type"], "message_start");
    let u = &start["message"]["usage"];
    assert_eq!(
        json!([
            u["input_tokens"],
            u["cache_read_input_tokens"],
            u["cache_creation_input_tokens"]
        ]),
        json!([3, 2, 1]),
        "{body}"
    );
}

#[tokio::test]
async fn qa_chat_disabling_tools_and_parallel_calls_encodes_valid_messages() {
    use hellas_adaptors::{RawRequest, WireAdaptor, anthropic::AnthropicMessagesAdaptor};
    let d = Dialect::AnthropicMessages;
    let (router, vendor) = app(seller(d), hello(d)).await;
    let (status, _) = post(
        router,
        "/v1/chat/completions",
        json!({
            "model":"m","max_tokens":16,"messages":[{"role":"user","content":"hi"}],
            "tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}],
            "tool_choice":"none","parallel_tool_calls":false
        }),
    )
    .await;
    if status == 200 {
        let upstream = sent(&vendor, d);
        AnthropicMessagesAdaptor
            .parse(RawRequest::from_value(upstream).unwrap())
            .unwrap();
    }
}

#[tokio::test]
async fn qa_unsupported_assistant_audio_is_not_dropped_before_dispatch() {
    let d = Dialect::OpenaiResponses;
    let (router, vendor) = app(seller(d), hello(d)).await;
    let (status, _) = post(
        router,
        "/v1/chat/completions",
        json!({
            "model":"m","messages":[
                {"role":"user","content":"say hi"},
                {"role":"assistant","content":"hi","audio":{"id":"audio_1"}},
                {"role":"user","content":"continue"}
            ]
        }),
    )
    .await;
    if status == 200 {
        let upstream = sent(&vendor, d);
        assert!(
            upstream["input"].to_string().contains("audio_1"),
            "{upstream}"
        );
    }
}

/// However a refusal's body fails to arrive, that failure is the answer.
#[tokio::test]
async fn a_refusal_that_does_not_arrive_whole_is_not_the_vendors() {
    use crate::WorkGatewayError;
    use hellas_adaptors::BackendError;
    let http = |base64: &str| {
        let base64 = base64.into();
        Ok(WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
            HttpResponseEvent::Body { base64 },
        ))))
    };
    let finished = |stop_reason| {
        Ok(WorkEvent::Output(OutputEvent::Finished {
            stop_reason,
            usage: None,
        }))
    };
    let end = || finished(StopReason::EndOfText);
    // {"error":{"message":"slow down"}}
    let body = || http("eyJlcnJvciI6eyJtZXNzYWdlIjoic2xvdyBkb3duIn19");
    let refused = async |events: Vec<Result<WorkEvent<OutputEvent>, WorkGatewayError>>| {
        let events: crate::WorkFetchStream = Box::pin(futures::stream::iter(events));
        super::refusal(429, Vec::new(), events, 4096, Dialect::OpenaiChat, false).await
    };
    let whole = refused(vec![body(), end()]).await;
    assert!(
        matches!(&whole, BackendError::Busy(m) if m.contains("slow down")),
        "{whole}"
    );
    for events in [
        vec![],
        vec![body()],
        vec![http("!"), end()],
        vec![body(), finished(StopReason::Cancelled)],
    ] {
        let error = refused(events).await;
        assert!(matches!(error, BackendError::Failed(_)), "{error}");
    }
}

#[tokio::test]
async fn qa_translated_rate_limit_classification_is_independent_of_error_body() {
    let mut statuses = Vec::new();
    for reply in [r#"{"error":{"message":"slow down"}}"#, ""] {
        let (app, _) = answered(
            vec![seller(Dialect::OpenaiChat)],
            429,
            "application/json",
            reply.into(),
            |_, _| {},
        )
        .await;
        let (status, _) = post(app, "/v1/responses", json!({"model":"m","input":"hi"})).await;
        statuses.push(status);
    }
    assert_eq!(statuses, [503, 503]);
}

#[tokio::test]
async fn qa_translated_refusal_keeps_work_timeout() {
    let events: crate::WorkFetchStream = Box::pin(futures::stream::iter([Err(
        crate::WorkGatewayError::Timeout("response stalled".into()),
    )]));
    let error = super::refusal(400, b"{".to_vec(), events, 4096, Dialect::OpenaiChat, false).await;
    assert!(
        matches!(error, hellas_adaptors::BackendError::Timeout(_)),
        "{error}"
    );
}

#[tokio::test]
async fn qa_buffered_seller_json_requires_verified_completion_before_commit() {
    // EOF after a Body and before Finished is how a cancelled requester ends.
    let opened = crate::http_fetch::Opened {
        accepted: None,
        status: 200,
        headers: vec![("content-type".into(), "application/json".into())],
        dropped_non_ascii: false,
        first: crate::http_fetch::First::Chunk(br#"{"id":"a","choices":[]}"#.to_vec()),
        events: Box::pin(futures::stream::empty()),
    };
    assert!(crate::http_fetch::buffered(opened, 4096).await.is_err());
}

/// A refusal longer than the limit is never read to its end, so what would
/// have followed is not hidden behind the vendor's status.
#[tokio::test]
async fn an_over_limit_refusal_is_not_the_vendors() {
    use hellas_adaptors::BackendError;
    let body = |text: &str| {
        let base64 = base64::engine::general_purpose::STANDARD.encode(text);
        Ok(WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
            HttpResponseEvent::Body { base64 },
        ))))
    };
    let end = || {
        Ok(WorkEvent::Output(OutputEvent::Finished {
            stop_reason: StopReason::EndOfText,
            usage: None,
        }))
    };
    let stalled = || Err(crate::WorkGatewayError::Timeout("response stalled".into()));
    let refused = async |first: &str, events| {
        let events: crate::WorkFetchStream = Box::pin(futures::stream::iter::<
            Vec<Result<WorkEvent<OutputEvent>, crate::WorkGatewayError>>,
        >(events));
        super::refusal(429, first.into(), events, 8, Dialect::OpenaiChat, false).await
    };
    let fits = refused("1234", vec![body("5678"), end()]).await;
    assert!(matches!(fits, BackendError::Busy(_)), "{fits}");
    for (first, events) in [
        ("1234", vec![body("56789"), stalled()]),
        ("1234", vec![body("56789"), end()]),
        ("123456789", vec![stalled()]),
    ] {
        let error = refused(first, events).await;
        assert!(
            matches!(&error, BackendError::Failed(m) if m.contains("exceeds")),
            "{error}"
        );
    }
    let late = refused("1234", vec![body("5678"), stalled()]).await;
    assert!(matches!(late, BackendError::Timeout(_)), "{late}");
}

/// Each later chunk of a buffered body is read before the status is chosen.
#[tokio::test]
async fn a_buffered_body_is_checked_whole_before_its_status() {
    let opened = |chunks: &[&str]| {
        let body = |base64: &str| {
            Ok(WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
                HttpResponseEvent::Body {
                    base64: base64.into(),
                },
            ))))
        };
        let mut events: Vec<_> = chunks.iter().map(|chunk| body(chunk)).collect();
        events.push(Ok(WorkEvent::Output(OutputEvent::Finished {
            stop_reason: StopReason::EndOfText,
            usage: None,
        })));
        crate::http_fetch::Opened {
            accepted: None,
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            dropped_non_ascii: false,
            first: crate::http_fetch::First::Chunk(b"1234".to_vec()),
            events: Box::pin(futures::stream::iter(events)),
        }
    };
    // "NTY3OA==" is "5678".
    for (chunks, limit, whole) in [
        (&["NTY3OA=="][..], 8, true),
        (&["NTY3OA=="], 7, false),
        (&["!"], 8, false),
        (&["NTY3OA==", "!"], 100, false),
        (&[], 3, false),
    ] {
        let read = crate::http_fetch::buffered(opened(chunks), limit).await;
        assert_eq!(read.is_ok(), whole, "{chunks:?} within {limit}");
    }
}
