use super::*;
use crate::{Provenance, Usage, WireBody, WireEventData};

fn adaptor() -> AnthropicMessagesAdaptor {
    AnthropicMessagesAdaptor
}

fn raw(value: JsonValue) -> RawRequest {
    RawRequest::from_value(value).unwrap()
}

fn sample_request() -> ParsedAnthropicMessageRequest {
    adaptor()
        .parse(raw(json!({
            "model": "claude-3-5-sonnet",
            "system": [{"type": "text", "text": "Be brief"}],
            "messages": [{
                "role": "user",
                "content": [{"type": "text", "text": "Hi"}]
            }],
            "max_tokens": 32,
            "stream": true,
            "thinking": {"type": "enabled", "budget_tokens": 1024},
            "metadata": {"user_id": "u-1"},
            "temperature": 0.4
        })))
        .unwrap()
}

/// The first event brings `message_start` with it.
fn begin(request: &ParsedAnthropicMessageRequest, state: &mut AnthropicMessagesStreamState) {
    let events = render(request, state, OutputEvent::Usage(Usage::default()));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["type"], "message_start");
}

fn render(
    request: &ParsedAnthropicMessageRequest,
    state: &mut AnthropicMessagesStreamState,
    event: OutputEvent,
) -> Vec<JsonValue> {
    adaptor()
        .render_stream_event(request, state, event)
        .unwrap()
        .into_iter()
        .map(|event| match event.data {
            WireEventData::Json(data) => {
                assert_eq!(event.name.as_deref(), data["type"].as_str());
                data
            }
            other => panic!("expected JSON: {other:?}"),
        })
        .collect()
}

#[test]
fn parse_preserves_raw_request() {
    let request = sample_request();
    assert_eq!(request.model, "claude-3-5-sonnet");
    assert_eq!(request.max_tokens, 32);
    assert_eq!(request.stream, Some(true));
    assert_eq!(request.raw.value()["metadata"]["user_id"], "u-1");
    assert_eq!(request.raw.value()["temperature"], 0.4);
}

#[test]
fn projection_sets_messages_system_tokens_and_thinking() {
    let execution = adaptor()
        .to_execution_request(&sample_request())
        .expect("request projects");
    assert_eq!(execution.canonical.model.name, "claude-3-5-sonnet");
    assert_eq!(execution.canonical.sampling.max_output_tokens, Some(32));
    assert!(execution.canonical.reasoning.is_some());
    let Input::Items(items) = execution.canonical.input else {
        panic!("expected raw input items");
    };
    assert_eq!(items.len(), 2);
}

#[test]
fn render_response_accepts_raw_blocks() {
    let result = ExecutionResult {
        output: vec![OutputItem::Raw(json!([
            {"type": "text", "text": "done"}
        ]))],
        usage: Some(Usage {
            input_tokens: Some(3),
            output_tokens: Some(2),
            total_tokens: Some(5),
            ..Default::default()
        }),
        stop_reason: StopReason::EndOfText,
        stop_sequence: None,
        provenance: Some(Provenance {
            commitment: Some("aa".repeat(32)),
            provider: Some("secp256k1:02".into()),
            transcript: Some("c2lnbmVk".into()),
            transcript_digest: None,
        }),
        error: None,
    };
    let response = adaptor()
        .render_response(
            &sample_request(),
            result,
            RenderContext::new("msg-test", "msg-test", 0),
        )
        .unwrap();
    assert_eq!(response.status, 200);
    let WireBody::Json(body) = response.body else {
        panic!("expected json body");
    };
    assert_eq!(body["type"], "message");
    assert_eq!(body["content"][0]["text"], "done");
    assert_eq!(body["usage"]["input_tokens"], 3);
    assert!(body["usage"].get("cache_read_input_tokens").is_none());
    assert!(body["usage"].get("cache_creation_input_tokens").is_none());
    assert_eq!(
        body["hellas"],
        json!({"commitment": "aa".repeat(32), "provider": "secp256k1:02", "transcript": "c2lnbmVk"})
    );
}

#[test]
fn parse_project_render_uses_projected_request() {
    let request = sample_request();
    adaptor().to_execution_request(&request).unwrap();

    let response = adaptor()
        .render_response(
            &request,
            ExecutionResult {
                output: vec![OutputItem::Text {
                    text: "done".to_string(),
                    channel: TextChannel::Output,
                }],
                usage: None,
                stop_reason: StopReason::EndOfText,
                stop_sequence: None,
                provenance: None,
                error: None,
            },
            RenderContext::new("msg-test", "msg-test", 0),
        )
        .unwrap();
    let WireBody::Json(body) = response.body else {
        panic!("expected json body");
    };
    assert_eq!(body["model"], request.model);
    assert_eq!(body["content"][0]["text"], "done");
}

#[test]
fn unsigned_reasoning_renders_as_a_thinking_block() {
    let request = sample_request();
    let response = adaptor()
        .render_response(
            &request,
            ExecutionResult {
                output: vec![
                    OutputItem::Text {
                        text: "The user wants OK.".to_string(),
                        channel: TextChannel::Reasoning,
                    },
                    OutputItem::Text {
                        text: "OK".to_string(),
                        channel: TextChannel::Output,
                    },
                ],
                usage: None,
                stop_reason: StopReason::EndOfText,
                stop_sequence: None,
                provenance: None,
                error: None,
            },
            RenderContext::new("msg-test", "msg-test", 0),
        )
        .unwrap();
    let WireBody::Json(body) = response.body else {
        panic!("expected json body");
    };
    assert_eq!(
        body["content"],
        json!([
            {"type": "thinking", "thinking": "The user wants OK."},
            {"type": "text", "text": "OK"},
        ])
    );
}

#[test]
fn stream_finish_renders_delta_and_stop() {
    let request = sample_request();
    let mut state =
        adaptor().initial_state(&request, RenderContext::new("msg-test", "msg-test", 0));
    begin(&request, &mut state);
    let events = adaptor()
        .render_stream_event(
            &request,
            &mut state,
            OutputEvent::Finished {
                stop_reason: StopReason::MaxOutputTokens,
                usage: Some(Usage {
                    input_tokens: Some(1),
                    output_tokens: Some(2),
                    total_tokens: Some(3),
                    cached_input_tokens: Some(0),
                    ..Default::default()
                }),
            },
        )
        .unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].name.as_deref(), Some("message_delta"));
    let WireEventData::Json(delta) = &events[0].data else {
        panic!("expected message_delta")
    };
    assert_eq!(delta["usage"]["cache_read_input_tokens"], 0);
    assert!(delta["usage"].get("cache_creation_input_tokens").is_none());
    assert_eq!(events[1].name.as_deref(), Some("message_stop"));
}

#[test]
fn stream_text_delta_opens_and_finish_closes_content_block() {
    let request = sample_request();
    let mut state =
        adaptor().initial_state(&request, RenderContext::new("msg-test", "msg-test", 0));
    begin(&request, &mut state);

    let text = adaptor()
        .render_stream_event(
            &request,
            &mut state,
            OutputEvent::TextDelta {
                index: 0,
                delta: "hello".to_string(),
                channel: TextChannel::Output,
            },
        )
        .unwrap();
    let finish = adaptor()
        .render_stream_event(
            &request,
            &mut state,
            OutputEvent::Finished {
                stop_reason: StopReason::EndOfText,
                usage: None,
            },
        )
        .unwrap();

    assert_eq!(text[0].name.as_deref(), Some("content_block_start"));
    assert_eq!(text[1].name.as_deref(), Some("content_block_delta"));
    let WireEventData::Json(start_json) = &text[0].data else {
        panic!("expected content block start json");
    };
    assert_eq!(start_json["index"], 0);
    assert_eq!(start_json["content_block"]["type"], "text");
    let WireEventData::Json(delta_json) = &text[1].data else {
        panic!("expected content block delta json");
    };
    assert_eq!(delta_json["index"], 0);
    assert_eq!(delta_json["delta"]["text"], "hello");

    assert_eq!(finish[0].name.as_deref(), Some("content_block_stop"));
    assert_eq!(finish[1].name.as_deref(), Some("message_delta"));
    assert_eq!(finish[2].name.as_deref(), Some("message_stop"));
}

#[test]
fn stream_tool_call_events_render_anthropic_blocks() {
    let request = sample_request();
    let mut state =
        adaptor().initial_state(&request, RenderContext::new("msg-test", "msg-test", 0));
    begin(&request, &mut state);

    let start = adaptor()
        .render_stream_event(
            &request,
            &mut state,
            OutputEvent::ToolCallStart(crate::ToolCallStart {
                index: 0,
                id: Some("toolu_1".to_string()),
                name: "lookup".to_string(),
            }),
        )
        .unwrap();
    let args = adaptor()
        .render_stream_event(
            &request,
            &mut state,
            OutputEvent::ToolCallArgumentsDelta(crate::ToolCallArgumentsDelta {
                index: 0,
                delta: "{\"query\":\"tea\"}".to_string(),
            }),
        )
        .unwrap();
    let end = adaptor()
        .render_stream_event(
            &request,
            &mut state,
            OutputEvent::ToolCallEnd(crate::ToolCallEnd {
                index: 0,
                arguments: json!({"query": "tea"}),
                namespace: None,
                incomplete: false,
            }),
        )
        .unwrap();
    let finish = adaptor()
        .render_stream_event(
            &request,
            &mut state,
            OutputEvent::Finished {
                stop_reason: StopReason::ToolCall,
                usage: Some(Usage {
                    input_tokens: Some(4),
                    output_tokens: Some(2),
                    total_tokens: Some(6),
                    ..Default::default()
                }),
            },
        )
        .unwrap();

    assert_eq!(start[0].name.as_deref(), Some("content_block_start"));
    let WireEventData::Json(start_json) = &start[0].data else {
        panic!("expected tool start json");
    };
    assert_eq!(start_json["content_block"]["type"], "tool_use");
    assert_eq!(start_json["content_block"]["id"], "toolu_1");
    assert_eq!(start_json["content_block"]["name"], "lookup");

    assert_eq!(args[0].name.as_deref(), Some("content_block_delta"));
    let WireEventData::Json(args_json) = &args[0].data else {
        panic!("expected tool arguments json");
    };
    assert_eq!(args_json["delta"]["type"], "input_json_delta");
    assert_eq!(args_json["delta"]["partial_json"], "{\"query\":\"tea\"}");

    assert_eq!(end[0].name.as_deref(), Some("content_block_stop"));
    let WireEventData::Json(finish_json) = &finish[0].data else {
        panic!("expected finish json");
    };
    assert_eq!(finish_json["delta"]["stop_reason"], "tool_use");
    assert_eq!(finish[1].name.as_deref(), Some("message_stop"));
}

#[test]
fn tools_and_tool_history_reach_canonical_execution() {
    let request = adaptor()
        .parse(raw(json!({
            "model": "claude-3-5-sonnet",
            "max_tokens": 64,
            "tools": [{
                "name": "bash",
                "description": "Run a command",
                "input_schema": {
                    "type": "object",
                    "properties": {"command": {"type": "string"}},
                    "required": ["command"]
                }
            }],
            "tool_choice": {"type": "any"},
            "messages": [
                {"role": "user", "content": "Check disk usage"},
                {"role": "assistant", "content": [
                    {"type": "text", "text": "Running."},
                    {"type": "tool_use", "id": "toolu_1", "name": "bash",
                     "input": {"command": "df -h"}}
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_1",
                     "content": "/: 40% used"}
                ]}
            ]
        })))
        .unwrap();
    let canonical = adaptor().to_execution_request(&request).unwrap().canonical;
    assert_eq!(canonical.tools.len(), 1);
    assert_eq!(canonical.tools[0].name, "bash");
    assert_eq!(canonical.tools[0].kind, ToolKind::Function);
    assert_eq!(
        canonical.tools[0].parameters["required"],
        json!(["command"])
    );
    assert_eq!(canonical.tool_choice, ToolChoice::Required);
    assert_eq!(
        canonical.input,
        Input::Items(vec![
            InputItem::Message(Message::text("user", "Check disk usage")),
            InputItem::Message(Message {
                role: "assistant".into(),
                content: vec![ContentPart::Text {
                    text: "Running.".into(),
                    cache: None,
                }],
                name: None,
                tool_calls: vec![HistoricalToolCall {
                    id: "toolu_1".into(),
                    name: "bash".into(),
                    arguments: json!({"command": "df -h"}),
                }],
            }),
            InputItem::ToolResult {
                call_id: "toolu_1".into(),
                output: vec![ContentPart::Text {
                    text: "/: 40% used".into(),
                    cache: None,
                }],
                is_error: None,
            },
        ])
    );

    let response = adaptor()
        .render_response(
            &request,
            ExecutionResult {
                output: vec![OutputItem::ToolCall {
                    id: "toolu_2".into(),
                    name: "bash".into(),
                    arguments: json!({"command": "ls"}),
                    namespace: None,
                    incomplete: false,
                }],
                usage: None,
                stop_reason: StopReason::ToolCall,
                stop_sequence: None,
                provenance: None,
                error: None,
            },
            RenderContext::new("msg-test", "msg-test", 0),
        )
        .unwrap();
    let WireBody::Json(body) = response.body else {
        panic!("expected json body");
    };
    assert_eq!(body["stop_reason"], "tool_use");
    assert_eq!(
        body["content"][0],
        json!({"type": "tool_use", "id": "toolu_2", "name": "bash", "input": {"command": "ls"}})
    );

    let follow_up = adaptor()
        .parse(raw(json!({
            "model": "claude-3-5-sonnet",
            "max_tokens": 64,
            "messages": [
                {"role": "user", "content": "Check disk usage"},
                {"role": "assistant", "content": body["content"].clone()},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_2", "content": "bin"}
                ]}
            ]
        })))
        .unwrap();
    let canonical = adaptor()
        .to_execution_request(&follow_up)
        .unwrap()
        .canonical;
    assert!(matches!(
        canonical.input,
        Input::Items(items) if items.iter().any(|item| {
            matches!(item, InputItem::Message(message) if message.tool_calls.iter().any(|call| call.id == "toolu_2"))
        })
    ));
}

#[test]
fn text_blocks_preserve_one_message() {
    let parsed = adaptor()
        .parse(raw(json!({
            "model": "m", "max_tokens": 8,
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": "hello"},
                {"type": "text", "text": " world"}
            ]}]
        })))
        .unwrap();
    let canonical = adaptor().to_execution_request(&parsed).unwrap().canonical;
    let Input::Items(items) = canonical.input else {
        panic!("message items")
    };
    assert_eq!(items.len(), 1, "content blocks must not create chat turns");
}

#[test]
fn sampling_controls_reach_canonical_validation() {
    let parsed = adaptor()
        .parse(raw(json!({
            "model": "m", "max_tokens": 8,
            "messages": [{"role": "user", "content": "hello"}],
            "temperature": 0.4, "top_p": 0.8, "stop_sequences": ["END"]
        })))
        .unwrap();
    let canonical = adaptor().to_execution_request(&parsed).unwrap().canonical;
    assert_eq!(canonical.sampling.temperature, Some(0.4));
    assert_eq!(canonical.sampling.top_p, Some(0.8));
    assert_eq!(canonical.sampling.stop, ["END"]);
}

#[test]
fn tool_results_keep_references_order_and_following_user_text() {
    let parsed = adaptor().parse(raw(json!({
        "model": "m", "max_tokens": 8,
        "messages": [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "a", "content": [{"type":"text","text":"one"}]},
            {"type": "tool_result", "tool_use_id": "b"},
            {"type": "text", "text": "now "}, {"type": "text", "text": "continue"}
        ]}]
    }))).unwrap();
    let Input::Items(items) = adaptor()
        .to_execution_request(&parsed)
        .unwrap()
        .canonical
        .input
    else {
        panic!()
    };
    assert_eq!(items.len(), 3);
    assert!(
        matches!(&items[0], InputItem::ToolResult { call_id, output, .. } if call_id == "a" && output.len() == 1)
    );
    assert!(
        matches!(&items[1], InputItem::ToolResult { call_id, output, .. } if call_id == "b" && output.is_empty())
    );
    assert!(matches!(&items[2], InputItem::Message(message) if message.content.len() == 2));
}

#[test]
fn unsupported_history_semantics_are_rejected_during_parse() {
    for (role, content) in [
        (
            "user",
            json!([{"type":"text","text":"before"},{"type":"tool_result","tool_use_id":"a","content":"ok"}]),
        ),
        (
            "user",
            json!([{"type":"tool_result","tool_use_id":"a","content":[{"type":"image","text":"not text"}]}]),
        ),
        (
            "user",
            json!([{"type":"tool_use","id":"a","name":"f","input":{}}]),
        ),
    ] {
        assert!(
            adaptor()
                .parse(raw(
                    json!({"model":"m","max_tokens":8,"messages":[{"role":role,"content":content}]})
                ))
                .is_err(),
            "accepted {content}"
        );
    }
}

#[test]
fn execution_options_are_validated_but_metadata_is_preserved() {
    for (key, value) in [
        ("temperature", json!(1.1)),
        ("top_p", json!(-0.1)),
        ("stop_sequences", json!([5])),
        ("top_k", json!(4)),
        ("output_config", json!({"format":{"type":"json_schema"}})),
    ] {
        let mut body =
            json!({"model":"m","max_tokens":8,"messages":[{"role":"user","content":"hello"}]});
        body[key] = value;
        assert!(adaptor().parse(raw(body)).is_err(), "accepted {key}");
    }
    let parsed = adaptor().parse(raw(json!({"model":"m","max_tokens":8,
        "messages":[{"role":"user","content":[{"type":"text","text":"hello","citations":[],"cache_control":{"type":"ephemeral"}}]}],
        "thinking":{"type":"disabled"}, "metadata":{"user_id":"test"}}))).unwrap();
    assert!(
        adaptor()
            .to_execution_request(&parsed)
            .unwrap()
            .canonical
            .reasoning
            .is_none()
    );
    assert_eq!(parsed.raw.value()["metadata"]["user_id"], "test");
}

/// Claude Code 2.1.316's first request of a session, as it was sent with
/// only long texts shortened.
const CLAUDE_CODE: &str = include_str!("../../tests/fixtures/agents/claude-code-messages.json");

fn text_of(content: &[ContentPart]) -> String {
    content
        .iter()
        .map(|part| match part {
            ContentPart::Text { text, .. } => text.as_str(),
            other => panic!("non-text part {other:?}"),
        })
        .collect()
}

#[test]
fn claude_code_requests_preserve_message_order_and_offered_tools() {
    let request: JsonValue = serde_json::from_str(CLAUDE_CODE).unwrap();
    let parsed = adaptor().parse(raw(request.clone())).unwrap();
    let canonical = adaptor().to_execution_request(&parsed).unwrap().canonical;
    assert_eq!(canonical.sampling.max_output_tokens, Some(128_000));
    // Adaptive thinking leaves the choice to the model.
    assert!(canonical.reasoning.is_none());
    // The deferred placeholder is never shown to the model.
    let offered = request["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|tool| tool.get("defer_loading").is_none())
        .map(|tool| tool["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        offered.len() + 1,
        request["tools"].as_array().unwrap().len()
    );
    assert_eq!(
        canonical
            .tools
            .iter()
            .map(|tool| tool.name.as_str())
            .collect::<Vec<_>>(),
        offered
    );
    let Input::Items(items) = &canonical.input else {
        panic!("expected input items");
    };
    let [
        InputItem::Message(system),
        InputItem::Message(user),
        InputItem::Message(later),
    ] = &items[..]
    else {
        panic!("expected the original message order: {items:?}");
    };
    assert_eq!(
        (
            system.role.as_str(),
            user.role.as_str(),
            later.role.as_str()
        ),
        ("system", "user", "system")
    );
    let blocks = |value: &JsonValue| {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|block| block["text"].as_str().unwrap())
            .collect::<String>()
    };
    assert_eq!(text_of(&system.content), blocks(&request["system"]));
    assert_eq!(
        text_of(&later.content),
        blocks(&request["messages"][1]["content"])
    );
}

/// Controls that only steer thinking or effort are accepted; those that would
/// change the prompt or the output's form are refused.
#[test]
fn agent_controls_are_honoured_accepted_or_refused() {
    let parse = |key: &str, value: JsonValue| {
        let mut body =
            json!({"model":"m","max_tokens":8,"messages":[{"role":"user","content":"hello"}]});
        body[key] = value;
        adaptor()
            .parse(raw(body))
            .map(|parsed| adaptor().to_execution_request(&parsed).unwrap().canonical)
    };
    for (key, value) in [
        ("output_config", json!({"effort": "high"})),
        (
            "context_management",
            json!({"edits": [{"type": "clear_thinking_20251015", "keep": "all"}]}),
        ),
        (
            "thinking",
            json!({"type": "adaptive", "display": "updates"}),
        ),
    ] {
        let canonical = parse(key, value).unwrap_or_else(|error| panic!("{key}: {error}"));
        assert!(canonical.reasoning.is_none(), "{key}");
    }
    assert!(
        parse(
            "thinking",
            json!({"type": "enabled", "budget_tokens": 1024})
        )
        .unwrap()
        .reasoning
        .is_some()
    );
    for (key, value) in [
        ("output_config", json!({"format": {"type": "json_schema"}})),
        ("output_config", json!({"effort": 3})),
        (
            "context_management",
            json!({"edits": [{"type": "clear_tool_uses_20250919"}]}),
        ),
        ("thinking", json!({"type": "sometimes"})),
    ] {
        assert!(parse(key, value.clone()).is_err(), "accepted {key} {value}");
    }
}

/// A failure after the stream began carries the error type the same failure
/// has before it: a deterministic output failure is no server error.
#[test]
fn stream_errors_carry_the_type_of_their_status() {
    let request = sample_request();
    let mut state = adaptor().initial_state(&request, RenderContext::new("msg_1", "m", 0));
    let events = adaptor()
        .render_stream_event(
            &request,
            &mut state,
            OutputEvent::Error {
                message: "unusable model output".into(),
                code: adaptor().error_code(422),
            },
        )
        .unwrap();
    let WireEventData::Json(error) = &events.last().unwrap().data else {
        panic!("expected a JSON error event");
    };
    assert_eq!(error["error"]["type"], "invalid_request_error");
    let WireBody::Json(body) = render_error(422, "unusable model output".into()).body else {
        panic!("expected a JSON body");
    };
    assert_eq!(body["error"]["type"], "invalid_request_error");
    assert_eq!(adaptor().error_code(500).as_deref(), Some("api_error"));
}

/// A failed tool call's result reaches the model as its message, as an
/// OpenAI tool message would: Claude Code reports a failed write this way.
#[test]
fn error_tool_results_reach_the_model_as_their_message() {
    use crate::seller::{Dialect, Seller, refuse_silent_failures};
    for content in [
        None,
        Some(json!("")),
        Some(json!([])),
        Some(json!("EACCES: permission denied")),
    ] {
        let mut result = json!({"type":"tool_result","tool_use_id":"a","is_error":true});
        if let Some(content) = &content {
            result["content"] = content.clone();
        }
        let parsed = adaptor()
        .parse(raw(json!({"model":"m","max_tokens":8,"messages":[
            {"role":"user","content":"write it"},
            {"role":"assistant","content":[{"type":"tool_use","id":"a","name":"Write","input":{}}]},
            {"role":"user","content":[result]}
        ]})))
        .unwrap();
        let Input::Items(items) = adaptor()
            .to_execution_request(&parsed)
            .unwrap()
            .canonical
            .input
        else {
            panic!("expected input items");
        };
        let Some(InputItem::ToolResult {
            call_id,
            output,
            is_error,
        }) = items.last()
        else {
            panic!("expected a tool result: {items:?}");
        };
        assert_eq!(call_id, "a");
        assert_eq!(*is_error, Some(true));
        assert_eq!(
            text_of(output),
            content.as_ref().and_then(JsonValue::as_str).unwrap_or("")
        );
        let canonical = adaptor().to_execution_request(&parsed).unwrap().canonical;
        let told = content == Some(json!("EACCES: permission denied"));
        assert_eq!(refuse_silent_failures(&canonical).is_ok(), told);
        for dialect in [
            Dialect::OpenaiChat,
            Dialect::OpenaiResponses,
            Dialect::AnthropicMessages,
        ] {
            let quirks = Default::default();
            let encoded =
                Seller { dialect, quirks }.encode(&canonical, Some(Dialect::AnthropicMessages));
            // Only Messages can say that a tool failed without saying why.
            assert_eq!(
                encoded.is_ok(),
                told || dialect == Dialect::AnthropicMessages
            );
            if let Ok(encoded) = encoded {
                let body = json!(encoded.body).to_string();
                assert_eq!(body.contains("EACCES"), told, "{body}");
            }
        }
    }
}

#[test]
fn tool_search_loads_only_referenced_definitions() {
    let mut request = json!({"model":"m", "max_tokens":8, "system":[], "tools":[
        {"name":"ToolSearch","input_schema":{"type":"object"}},
        {"name":"read","description":"Read a file", "input_schema":{"type":"object"},"defer_loading":true},
        {"name":"unused","input_schema":{"type":"object"},"defer_loading":true}
    ], "messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"search", "content":[
        {"type":"text","text":"Found: "}, {"type":"tool_reference","tool_name":"read"}, {"type":"tool_reference","tool_name":"read"}
    ]}]}]});
    let canonical = adaptor()
        .to_execution_request(&adaptor().parse(raw(request.clone())).unwrap())
        .unwrap()
        .canonical;
    assert_eq!(
        canonical
            .tools
            .iter()
            .map(|tool| tool.name.as_str())
            .collect::<Vec<_>>(),
        ["ToolSearch", "read"]
    );
    assert_eq!(
        canonical.tools[1].description.as_deref(),
        Some("Read a file")
    );
    assert_eq!(canonical.tools[1].parameters, json!({"type":"object"}));
    let Input::Items(items) = canonical.input else {
        panic!();
    };
    let [InputItem::ToolResult { output, .. }] = &items[..] else {
        panic!("{items:?}");
    };
    assert_eq!(text_of(output), "Found: Loaded tool: read\n");
    // A failed lookup loads nothing, even one that holds only the reference.
    let mut failed = request.clone();
    let result = &mut failed["messages"][0]["content"][0];
    result["is_error"] = json!(true);
    result["content"].as_array_mut().unwrap().truncate(2);
    result["content"].as_array_mut().unwrap().remove(0);
    let canonical = adaptor()
        .to_execution_request(&adaptor().parse(raw(failed)).unwrap())
        .unwrap()
        .canonical;
    let offered: Vec<_> = canonical.tools.iter().map(|tool| &tool.name).collect();
    assert_eq!(offered, ["ToolSearch"]);
    let Input::Items(items) = &canonical.input else {
        panic!();
    };
    let [
        InputItem::ToolResult {
            output,
            is_error: Some(true),
            ..
        },
    ] = &items[..]
    else {
        panic!("{items:?}");
    };
    assert_eq!(text_of(output), "Failed to load tool: read\n");
    for invalid in [json!("missing"), json!(null), json!(3)] {
        request["messages"][0]["content"][0]["content"][1]["tool_name"] = invalid;
        assert!(adaptor().parse(raw(request.clone())).is_err());
    }
}

/// Claude Code's `system` entry at `messages[1]`: a seller whose vendor
/// declares `hoist-system` must re-encode the request and gets the entry at
/// the end of the `system` blocks; any other keeps it in its place.
#[test]
fn claude_codes_inner_system_entry_is_hoisted_only_under_the_quirk() {
    use crate::seller::{Dialect, Quirk, Seller};
    let request: JsonValue = serde_json::from_str(CLAUDE_CODE).unwrap();
    let parsed = adaptor().parse(raw(request.clone())).unwrap();
    let canonical = adaptor().to_execution_request(&parsed).unwrap().canonical;
    let seller = |quirks: &[Quirk]| Seller {
        dialect: Dialect::AnthropicMessages,
        quirks: quirks.iter().copied().collect(),
    };
    assert!(!seller(&[]).requires_rewrite(&canonical));
    assert!(seller(&[Quirk::HoistSystem]).requires_rewrite(&canonical));
    let encode = |quirks: &[Quirk]| {
        seller(quirks)
            .encode(&canonical, Some(Dialect::AnthropicMessages))
            .unwrap()
            .body
    };
    let blocks = |value: &JsonValue| value.as_array().unwrap().clone();
    let hoisted = encode(&[Quirk::HoistSystem]);
    let roles: Vec<_> = blocks(&hoisted["messages"])
        .iter()
        .map(|m| m["role"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(roles, ["user"]);
    let system = blocks(&hoisted["system"]);
    assert_eq!(system.len(), blocks(&request["system"]).len() + 1);
    assert_eq!(
        system.last().unwrap()["text"],
        request["messages"][1]["content"][0]["text"]
    );
    let kept = encode(&[]);
    assert_eq!(kept["messages"][1]["role"], "system");
    assert_eq!(
        blocks(&kept["system"]).len(),
        blocks(&request["system"]).len()
    );
}

#[test]
fn messages_cache_counts_must_have_a_representable_input_total() {
    use crate::seller::{Decoder, Dialect};
    for usage in [
        json!({"cache_read_input_tokens": 2}),
        json!({"input_tokens": u64::MAX, "cache_creation_input_tokens": 1}),
        json!({"input_tokens": u64::MAX, "output_tokens": 1}),
    ] {
        let mut decoder = Decoder::for_dialect(Dialect::AnthropicMessages);
        let delta =
            json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":usage});
        decoder
            .push(format!("data: {delta}\n\ndata: {{\"type\":\"message_stop\"}}\n\n").as_bytes())
            .unwrap();
        assert!(decoder.finish().is_err());
    }
}

#[test]
fn integrity_hoisting_preserves_an_empty_failed_tool_result() {
    use crate::seller::{Dialect, Quirk, Seller};
    let parsed = adaptor()
        .parse(raw(json!({
            "model": "m", "max_tokens": 8,
            "messages": [
                {"role": "user", "content": "write it"},
                {"role": "system", "content": "keep the existing format"},
                {"role": "assistant", "content": [
                    {"type": "tool_use", "id": "a", "name": "Write", "input": {}}
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "a", "content": "", "is_error": true}
                ]}
            ]
        })))
        .unwrap();
    let canonical = adaptor().to_execution_request(&parsed).unwrap().canonical;
    let seller = Seller {
        dialect: Dialect::AnthropicMessages,
        quirks: [Quirk::HoistSystem].into(),
    };
    assert!(seller.requires_rewrite(&canonical));
    let encoded = seller
        .encode(&canonical, Some(Dialect::AnthropicMessages))
        .unwrap();
    let messages = encoded.body["messages"].as_array().unwrap();
    let result = &messages.last().unwrap()["content"][0];
    assert_eq!(result["tool_use_id"], "a");
    assert_eq!(result["is_error"], true);
}

#[test]
fn integrity_failed_write_is_distinct_from_success() {
    let project = |failed: bool| {
        let parsed = adaptor().parse(raw(json!({"model":"m","max_tokens":8,"messages":[
            {"role":"user","content":"write it"},
            {"role":"assistant","content":[{"type":"tool_use","id":"a","name":"Write","input":{}}]},
            {"role":"user","content":[{"type":"tool_result","tool_use_id":"a","is_error":failed,"content":""}]}
        ]}))).unwrap();
        adaptor()
            .to_execution_request(&parsed)
            .unwrap()
            .canonical
            .input
    };
    assert_ne!(project(false), project(true));
}

/// Two calls whose pieces alternate, with text among them: each block is
/// whole before the next begins, and nothing is lost or reordered within one.
#[test]
fn interleaved_calls_and_text_render_as_whole_blocks() {
    let request = sample_request();
    let mut state = adaptor().initial_state(&request, RenderContext::new("m", "m", 0));
    let start = |index: usize| {
        OutputEvent::ToolCallStart(crate::ToolCallStart {
            index,
            id: Some(format!("id{index}")),
            name: format!("f{index}"),
        })
    };
    let piece = |index: usize, delta: &str| {
        OutputEvent::ToolCallArgumentsDelta(crate::ToolCallArgumentsDelta {
            index,
            delta: delta.into(),
        })
    };
    let end = |index: usize| {
        OutputEvent::ToolCallEnd(crate::ToolCallEnd {
            index,
            arguments: json!({}),
            namespace: None,
            incomplete: false,
        })
    };
    let text = OutputEvent::TextDelta {
        index: 0,
        delta: "note".into(),
        channel: TextChannel::Output,
    };
    let finished = OutputEvent::Finished {
        stop_reason: StopReason::ToolCall,
        usage: None,
    };
    let mut events = Vec::new();
    for event in [
        start(0),
        start(1),
        piece(1, "{\"b\":"),
        text,
        piece(0, "{\"a\":"),
        start(2),
        piece(1, "2}"),
        piece(0, "1}"),
        piece(2, "{}"),
        end(2),
        end(1),
        end(0),
        finished,
    ] {
        events.extend(render(&request, &mut state, event));
    }
    let mut blocks: Vec<(String, String)> = Vec::new();
    let mut open = None;
    for event in &events {
        match event["type"].as_str().unwrap() {
            "content_block_start" => {
                assert_eq!(open, None, "{events:?}");
                assert_eq!(event["index"], blocks.len());
                open = Some(event["index"].clone());
                let block = &event["content_block"];
                let name = block["name"].as_str().unwrap_or("text");
                blocks.push((name.into(), String::new()));
            }
            "content_block_delta" => {
                assert_eq!(open.as_ref(), Some(&event["index"]));
                let delta = &event["delta"];
                let piece = delta["partial_json"].as_str().or(delta["text"].as_str());
                blocks.last_mut().unwrap().1.push_str(piece.unwrap());
            }
            "content_block_stop" => assert_eq!(open.take().as_ref(), Some(&event["index"])),
            _ => assert_eq!(open, None),
        }
    }
    let expected = [
        ("f0", "{\"a\":1}"),
        ("f1", "{\"b\":2}"),
        ("text", "note"),
        ("f2", "{}"),
    ];
    let blocks: Vec<_> = blocks
        .iter()
        .map(|(n, t)| (n.as_str(), t.as_str()))
        .collect();
    assert_eq!(blocks, expected);
    assert_eq!(events.last().unwrap()["type"], "message_stop");
    // The answer comes back in the next request, to a seller of any protocol.
    let content: Vec<_> = blocks
        .iter()
        .map(|(name, text)| match *name {
            "text" => json!({"type": "text", "text": text}),
            name => json!({"type": "tool_use", "id": name.replace('f', "id"), "name": name,
                "input": serde_json::from_str::<JsonValue>(text).unwrap()}),
        })
        .collect();
    let results: Vec<_> = ["id0", "id1", "id2"]
        .iter()
        .map(|id| json!({"type": "tool_result", "tool_use_id": id, "content": "ok"}))
        .collect();
    let encode = |dialect, content: &[JsonValue]| {
        use crate::seller::Dialect;
        let turns = json!({"model": "m", "max_tokens": 8, "messages": [
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": content},
            {"role": "user", "content": results},
        ]});
        let parsed = adaptor().parse(raw(turns)).unwrap();
        let canonical = adaptor().to_execution_request(&parsed).unwrap().canonical;
        let seller = crate::seller::Seller {
            dialect,
            quirks: Default::default(),
        };
        let encoded = seller.encode(&canonical, Some(Dialect::AnthropicMessages));
        JsonValue::Object(encoded.unwrap().body)
    };
    use crate::seller::Dialect;
    let messages = encode(Dialect::AnthropicMessages, &content);
    assert_eq!(messages["messages"][1]["content"], json!(content));
    assert_eq!(messages["messages"][2]["content"], json!(results));
    assert_eq!(messages["messages"].as_array().unwrap().len(), 3);
    let responses = encode(Dialect::OpenaiResponses, &content);
    let items: Vec<_> = responses["input"].as_array().unwrap()[1..5]
        .iter()
        .map(|item| {
            let text = item["content"][0]["text"].as_str();
            item["name"].as_str().or(text).unwrap()
        })
        .collect();
    assert_eq!(items, ["f0", "f1", "note", "f2"]);
    // Chat holds a turn in one message, with its results right after it.
    let chat = encode(Dialect::OpenaiChat, &content);
    let turn = &chat["messages"][1];
    assert_eq!(turn["content"], "note");
    let calls = turn["tool_calls"].as_array().unwrap().iter();
    let names: Vec<_> = calls.map(|call| &call["function"]["name"]).collect();
    assert_eq!(names, ["f0", "f1", "f2"]);
    let roles: Vec<_> = chat["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| &m["role"])
        .collect();
    assert_eq!(roles, ["user", "assistant", "tool", "tool", "tool"]);

    // Thinking keeps its place too, and in Chat joins its turn.
    let mut thought = content.clone();
    let thinking = |text: &str| json!({"type": "thinking", "thinking": text, "signature": "s"});
    thought.insert(3, thinking("mid"));
    thought.insert(0, json!({"type": "text", "text": "first"}));
    thought.push(thinking("last"));
    let messages = encode(Dialect::AnthropicMessages, &thought);
    assert_eq!(messages["messages"][1]["content"], json!(thought));
    let chat = encode(Dialect::OpenaiChat, &thought);
    let turn = &chat["messages"][1];
    let text = |text: &str| json!({"type": "text", "text": text});
    assert_eq!(turn["content"], json!([text("first"), text("note")]));
    assert_eq!(turn["reasoning_content"], "midlast");
    assert_eq!(chat["messages"].as_array().unwrap().len(), 5);
}

/// Calls that end in the reverse of their order: each waits for its turn, and
/// a batch of any size takes one pass, streamed or collected.
#[test]
fn a_large_batch_of_calls_that_end_in_reverse_renders_in_order() {
    const CALLS: usize = 20_000;
    let mut events: Vec<OutputEvent> = (0..CALLS)
        .map(|index| {
            OutputEvent::ToolCallStart(crate::ToolCallStart {
                index,
                id: Some(format!("id{index}")),
                name: "f".into(),
            })
        })
        .collect();
    for index in (0..CALLS).rev() {
        let arguments = json!({"i": index});
        events.push(OutputEvent::ToolCallArgumentsDelta(
            crate::ToolCallArgumentsDelta {
                index,
                delta: arguments.to_string(),
            },
        ));
        events.push(OutputEvent::ToolCallEnd(crate::ToolCallEnd {
            index,
            arguments,
            namespace: None,
            incomplete: false,
        }));
    }
    events.push(OutputEvent::Finished {
        stop_reason: StopReason::ToolCall,
        usage: None,
    });
    let request = sample_request();
    let mut state = adaptor().initial_state(&request, RenderContext::new("m", "m", 0));
    let mut next = 0;
    for event in events.clone() {
        for event in render(&request, &mut state, event) {
            match event["type"].as_str().unwrap() {
                "content_block_start" => assert_eq!(event["index"], next),
                "content_block_delta" => {
                    let input = event["delta"]["partial_json"].as_str().unwrap();
                    assert_eq!(input, json!({"i": next}).to_string());
                    next += 1;
                }
                _ => {}
            }
        }
    }
    assert_eq!(next, CALLS);
    let stream = futures_util::stream::iter(events.into_iter().map(|event| Ok(event.into())));
    let collected = crate::BackendStream::new(stream, None).collect();
    let output = futures_executor::block_on(collected).unwrap().output;
    assert_eq!(output.len(), CALLS);
    for (index, item) in output.iter().enumerate() {
        let OutputItem::ToolCall { arguments, .. } = item else {
            panic!("{item:?}");
        };
        assert_eq!(arguments["i"], index);
    }
}

/// An event of a call that has ended, or never began, is an error, and so is
/// a call that begins twice, whether or not another is open.
#[test]
fn a_call_that_waits_is_still_checked() {
    let request = sample_request();
    let start = |index| {
        OutputEvent::ToolCallStart(crate::ToolCallStart {
            index,
            id: Some("id".into()),
            name: "f".into(),
        })
    };
    let piece = |index| {
        OutputEvent::ToolCallArgumentsDelta(crate::ToolCallArgumentsDelta {
            index,
            delta: "{}".into(),
        })
    };
    let end = |index| {
        OutputEvent::ToolCallEnd(crate::ToolCallEnd {
            index,
            arguments: json!({}),
            namespace: None,
            incomplete: false,
        })
    };
    for events in [
        vec![start(0), piece(1)],
        vec![start(0), end(1)],
        vec![start(0), start(0)],
        vec![start(0), start(1), start(1)],
        vec![start(0), end(0), piece(0)],
        vec![start(0), start(1), end(1), piece(1), end(0)],
    ] {
        let mut state = adaptor().initial_state(&request, RenderContext::new("m", "m", 0));
        let rendered: AdaptorResult<Vec<_>> = events
            .iter()
            .map(|event| adaptor().render_stream_event(&request, &mut state, event.clone()))
            .collect();
        assert!(rendered.is_err(), "{events:?}");
    }
}

fn decode(events: &[JsonValue]) -> AdaptorResult<Vec<OutputEvent>> {
    use crate::seller::{Decoder, Dialect};
    let mut decoder = Decoder::for_dialect(Dialect::AnthropicMessages);
    let wire: String = events
        .iter()
        .map(|event| format!("data: {event}\n\n"))
        .collect();
    let mut decoded = decoder.push(wire.as_bytes())?;
    decoded.extend(decoder.finish()?);
    decoder.failure().map_or(Ok(decoded), Err)
}

#[test]
fn a_messages_stream_must_end_its_blocks_and_its_message() {
    let start = json!({"type": "content_block_start", "index": 0,
                       "content_block": {"type": "text", "text": "hi"}});
    let block = json!({"type": "content_block_stop", "index": 0});
    let delta = json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                       "usage": {"output_tokens": 1}});
    let stop = json!({"type": "message_stop"});
    let ping = json!({"type": "ping"});
    let whole = [&start, &block, &delta, &stop, &ping].map(Clone::clone);
    decode(&whole).unwrap();
    for (label, events) in [
        ("no message_stop", vec![&start, &block, &delta]),
        ("an open block", vec![&start, &delta, &stop]),
        ("no stop reason", vec![&start, &block, &stop]),
        (
            "more after the end",
            vec![&start, &block, &delta, &stop, &start],
        ),
    ] {
        let events: Vec<_> = events.into_iter().cloned().collect();
        assert!(decode(&events).is_err(), "{label}");
    }
}

fn block_start(index: u64, block: JsonValue) -> JsonValue {
    json!({"type": "content_block_start", "index": index, "content_block": block})
}

fn block_delta(index: u64, kind: &str, field: &str, value: JsonValue) -> JsonValue {
    json!({"type": "content_block_delta", "index": index, "delta": {"type": kind, field: value}})
}

fn block_stop(index: u64) -> JsonValue {
    json!({"type": "content_block_stop", "index": index})
}

/// `events` as a whole message that stops for `reason`.
fn stopped(events: &[JsonValue], reason: &str) -> Vec<JsonValue> {
    let mut events = events.to_vec();
    events.push(
        json!({"type": "message_delta", "delta": {"stop_reason": reason},
                       "usage": {"output_tokens": 1}}),
    );
    events.push(json!({"type": "message_stop"}));
    events
}

/// One block is open at a time, and its deltas are its own. An event of a kind
/// this decoder does not know changes nothing.
#[test]
fn a_messages_block_takes_only_its_own_events() {
    let text = |index| block_start(index, json!({"type": "text", "text": ""}));
    let tool = json!({"type": "tool_use", "id": "a", "name": "f", "input": {}});
    let said = |index| block_delta(index, "text_delta", "text", json!("x"));
    let cited = |index| block_delta(index, "citations_delta", "citation", json!({}));
    let mut nameless = said(0);
    nameless.as_object_mut().unwrap().remove("index");
    let extended = [
        json!({"type": "ping"}),
        text(0),
        json!({"type": "ping"}),
        block_delta(0, "sparkle_delta", "sparkle", json!(1)),
        json!({"type": "a_new_event", "index": 9}),
        said(0),
        block_stop(0),
        text(2),
        said(2),
        block_stop(2),
    ];
    let decoded = decode(&stopped(&extended, "end_turn")).unwrap();
    assert_eq!(decoded.len(), 3, "{decoded:?}");
    for (label, events) in [
        ("a delta of no block", vec![said(0)]),
        (
            "another block's delta",
            vec![text(0), said(1), block_stop(0)],
        ),
        (
            "a delta after its block",
            vec![text(0), block_stop(0), said(0)],
        ),
        (
            "a delta without an index",
            vec![text(0), nameless, block_stop(0)],
        ),
        (
            "an unknown delta of no block",
            vec![block_delta(0, "sparkle_delta", "sparkle", json!(1))],
        ),
        ("a stop of no block", vec![block_stop(0)]),
        (
            "another block's stop",
            vec![text(0), block_stop(1), block_stop(0)],
        ),
        ("a second stop", vec![text(0), block_stop(0), block_stop(0)]),
        ("a second start", vec![text(0), text(0), block_stop(0)]),
        (
            "an index used again",
            vec![text(0), block_stop(0), text(0), block_stop(0)],
        ),
        (
            "blocks that overlap",
            vec![
                text(0),
                said(0),
                cited(0),
                text(1),
                said(1),
                block_stop(0),
                block_stop(1),
            ],
        ),
        (
            "text in a tool block",
            vec![block_start(0, tool.clone()), said(0), block_stop(0)],
        ),
        (
            "input in a text block",
            vec![
                text(0),
                block_delta(0, "input_json_delta", "partial_json", json!("{}")),
                block_stop(0),
            ],
        ),
    ] {
        assert!(decode(&stopped(&events, "end_turn")).is_err(), "{label}");
    }
    let mut late = stopped(&[], "end_turn");
    late.insert(1, text(0));
    late.insert(2, block_stop(0));
    assert!(decode(&late).is_err(), "a block after the stop reason");
    let mut changed = stopped(&[], "end_turn");
    changed.splice(1..1, stopped(&[], "max_tokens").drain(..1));
    assert!(decode(&changed).is_err(), "a second stop reason");
    let mut repeated = stopped(&[], "end_turn");
    repeated.insert(1, repeated[0].clone());
    assert_eq!(decode(&repeated).unwrap().len(), 1);
}

/// A finished call has one JSON object as its input. An empty one is an input
/// only if the response went on after it.
#[test]
fn a_messages_call_ends_with_one_whole_input_or_is_cut() {
    let call = |index: u64, input: JsonValue, deltas: &[&str]| {
        let block = json!({"type": "tool_use", "id": "a", "name": "f", "input": input});
        let mut events = vec![block_start(index, block)];
        events.extend(
            deltas
                .iter()
                .map(|delta| block_delta(index, "input_json_delta", "partial_json", json!(delta))),
        );
        events.push(block_stop(index));
        events
    };
    // The arguments and completeness of each call, and the pieces' text.
    let ended = |events: &[JsonValue], reason: &str| {
        let decoded = decode(&stopped(events, reason)).ok()?;
        let mut pieces = String::new();
        let mut ends = Vec::new();
        for event in decoded {
            match event {
                OutputEvent::ToolCallArgumentsDelta(delta) => pieces.push_str(&delta.delta),
                OutputEvent::ToolCallEnd(end) => ends.push((end.arguments, !end.incomplete)),
                _ => {}
            }
        }
        Some((ends, pieces))
    };
    let whole = |input: JsonValue, pieces: &str| Some((vec![(input, true)], pieces.to_owned()));
    for (input, deltas, expected) in [
        (json!({}), &[][..], whole(json!({}), "{}")),
        (
            json!({}),
            &["{\"x\"", ":1}"],
            whole(json!({"x": 1}), "{\"x\":1}"),
        ),
        (json!({"x": 1}), &[], whole(json!({"x": 1}), "{\"x\":1}")),
        (
            json!({"x": 1}),
            &["{ \"x\"", ": 1 }"],
            whole(json!({"x": 1}), "{ \"x\": 1 }"),
        ),
        (json!({"x": 1}), &["{\"x\":2}"], None),
        (json!({"x": 1}), &["{}"], None),
        (json!({}), &["{\"x\":"], None),
        (json!({}), &["[1]"], None),
        (json!({}), &["3"], None),
        (json!("text"), &[], None),
        (JsonValue::Null, &[], None),
    ] {
        let events = call(0, input.clone(), deltas);
        assert_eq!(ended(&events, "tool_use"), expected, "{input} {deltas:?}");
    }
    let mut events = call(0, json!({}), &["{}"]);
    events[1]["delta"]["partial_json"] = json!({"x": 1});
    assert_eq!(ended(&events, "tool_use"), None);
    for reason in ["max_tokens", "refusal"] {
        for deltas in [&[][..], &["{\"x\":"], &["3"]] {
            let (ends, _) = ended(&call(0, json!({}), deltas), reason).unwrap();
            assert!(!ends[0].1, "{reason} {deltas:?}: {ends:?}");
        }
        let (ends, _) = ended(&call(0, json!({}), &["{\"x\":1}"]), reason).unwrap();
        assert_eq!(ends, [(json!({"x": 1}), true)], "{reason}");
        // The response went on after the first call, so that one was whole.
        let two = [call(0, json!({}), &[]), call(1, json!({}), &[])].concat();
        let (ends, pieces) = ended(&two, reason).unwrap();
        assert_eq!((ends[0].clone(), ends[1].1), ((json!({}), true), false));
        assert_eq!(pieces, "{}", "{reason}");
    }
    // Malformed input that the response went on after is not a cut either.
    let two = [call(0, json!({}), &["{\"x\":"]), call(1, json!({}), &[])].concat();
    assert_eq!(ended(&two, "max_tokens"), None);
}

/// A citation belongs to its block's text, even when it arrives first.
#[test]
fn citations_stay_with_the_text_they_describe() {
    let cite = |title: &str| {
        json!({"type": "char_location", "document_index": 0, "document_title": title,
               "cited_text": "x", "start_char_index": 0, "end_char_index": 1})
    };
    let block = |index: usize, text: &str, title: &str| {
        [
            json!({"type": "content_block_start", "index": index,
                   "content_block": {"type": "text", "text": "", "citations": []}}),
            json!({"type": "content_block_delta", "index": index,
                   "delta": {"type": "citations_delta", "citation": cite(title)}}),
            json!({"type": "content_block_delta", "index": index,
                   "delta": {"type": "text_delta", "text": text}}),
            json!({"type": "content_block_stop", "index": index}),
        ]
    };
    let mut wire = block(0, "one", "A").to_vec();
    wire.extend(block(1, "two", "B"));
    wire.push(
        json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                     "usage": {"output_tokens": 1}}),
    );
    wire.push(json!({"type": "message_stop"}));
    let decoded = decode(&wire).unwrap();

    let request = sample_request();
    let mut state = adaptor().initial_state(&request, RenderContext::new("m", "m", 0));
    let mut cited: Vec<(JsonValue, JsonValue)> = Vec::new();
    for event in decoded.clone() {
        for event in render(&request, &mut state, event) {
            if event["delta"]["type"] == "citations_delta" {
                let title = event["delta"]["citation"]["document_title"].clone();
                cited.push((event["index"].clone(), title));
            }
        }
    }
    assert_eq!(cited, [(json!(0), json!("A")), (json!(1), json!("B"))]);

    let stream = || {
        let events = decoded.clone().into_iter().map(|event| Ok(event.into()));
        crate::BackendStream::new(futures_util::stream::iter(events), None)
    };
    let context = || RenderContext::new("m", "m", 0);
    let result = futures_executor::block_on(stream().collect()).unwrap();
    let WireBody::Json(body) = adaptor()
        .render_response(&request, result.clone(), context())
        .unwrap()
        .body
    else {
        panic!("expected JSON")
    };
    assert_eq!(
        body["content"],
        json!([{"type": "text", "text": "one", "citations": [cite("A")]},
               {"type": "text", "text": "two", "citations": [cite("B")]}])
    );

    // Responses has no such annotation, so its client gets the text alone.
    let responses = crate::openai::responses::OpenAiResponsesAdaptor;
    let request = responses
        .parse(raw(json!({"model": "m", "input": "hi"})))
        .unwrap();
    let WireBody::Json(body) = responses
        .render_response(&request, result, context())
        .unwrap()
        .body
    else {
        panic!("expected JSON")
    };
    assert_eq!(body["output"][1]["content"][0]["text"], "two");
    assert_eq!(body["output"][1]["content"][0]["annotations"], json!([]));
}
