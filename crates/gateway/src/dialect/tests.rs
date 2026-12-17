use crate::{HttpRoute, HttpTarget, Presentation, WorkEvent, WorkFetchRequest};
use axum::{body::Body, http::Request};
use base64::Engine as _;
use hellas_adaptors::seller::{Dialect, Quirk, Seller};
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
        crate::test_support::backend(None)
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
                    "prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4,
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
        "usage": {"input_tokens": 3, "output_tokens": 1, "total_tokens": 4},
    }}));
    sse(&events)
}

fn message(index: usize, text: &str) -> Value {
    json!({"type": "response.output_text.delta", "output_index": index, "delta": text})
}

/// A Messages stream of the content block events `blocks`.
fn messages(blocks: &[Value]) -> String {
    let mut events =
        vec![json!({"type": "message_start", "message": {"usage": {"input_tokens": 3}}})];
    events.extend_from_slice(blocks);
    events.push(
        json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
        "usage": {"output_tokens": 1}}),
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
    let route = crate::test_support::route(Presentation::Http {
        targets: [(
            "test".into(),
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
            },
        )]
        .into(),
    });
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
    let response = post_response(app, "/v1/responses", json!({"model": "m", "input": "hi"})).await;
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

/// Every client protocol reaches every seller protocol through the one
/// translated route, and a client in the seller's own protocol is sent its
/// request as it would be natively.
#[tokio::test]
async fn every_client_protocol_reaches_every_seller_protocol() {
    let clients = [
        (
            "/v1/chat/completions",
            json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}),
        ),
        ("/v1/responses", json!({"model": "m", "input": "hi"})),
        (
            "/v1/messages",
            json!({"model": "m", "max_tokens": 16,
                "messages": [{"role": "user", "content": "hi"}]}),
        ),
        ("/v1/completions", json!({"model": "m", "prompt": "hi"})),
    ];
    for dialect in DIALECTS {
        for (client, request) in &clients {
            let (app, vendor) = app(seller(dialect), hello(dialect)).await;
            let (status, body) = post(app, client, request.clone()).await;
            assert_eq!(status, 200, "{client} to {dialect:?}: {body}");
            assert!(body.contains("Hello"), "{client} to {dialect:?}: {body}");
            let sent = sent(&vendor, dialect);
            assert_eq!(sent["model"], "m");
            if *client == path(dialect) {
                assert_eq!(&sent, request);
                continue;
            }
            assert_eq!(sent["stream"], true);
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
    let request = json!({"model": "m", "input": "hi", "prompt_cache_key": "s1"});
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
        json!({"model":"m","stop":["END"],"messages":[{"role":"user","content":"hi"}]}),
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
/// `anthropic-version`, the request is translated and sent with the
/// destination's headers only; an unsupported version or a beta is refused
/// before anything is sent.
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
        for (name, value) in [
            ("anthropic-version", "2020-01-01"),
            ("anthropic-beta", "files-api-2025-04-14"),
        ] {
            let response = send(name, value).await.unwrap();
            assert_eq!(response.status(), 400, "{dialect:?} {name}");
            assert!(vendor.requests.lock().unwrap().is_empty());
        }
        let response = send("user-agent", "claude-cli/2").await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        assert_eq!(status, 200, "{dialect:?}: {body:?}");
        assert!(String::from_utf8_lossy(&body).contains("Hello"));
        assert_eq!(sent(&vendor, dialect)["model"], "m");
        let requests = vendor.requests.lock().unwrap();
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
            "/v1/responses" => json!({"model": "m", "input": "hi"}),
            _ => json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}),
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
