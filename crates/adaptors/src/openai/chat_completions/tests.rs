use super::*;
use crate::{Provenance, ResponseFormat, StopReason, WireEventData};

fn adaptor() -> OpenAiChatCompletionsAdaptor {
    OpenAiChatCompletionsAdaptor
}

fn raw(value: JsonValue) -> RawRequest {
    RawRequest::from_value(value).unwrap()
}

fn sample_request() -> ParsedChatCompletionRequest {
    adaptor()
        .parse(raw(json!({
            "model": "gpt-4.1-mini",
            "messages": [
                {"role": "system", "content": "Be precise."},
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Add two numbers"}
                    ]
                }
            ],
            "tools": [{
                "type": "function",
                "function": {
                    "name": "add",
                    "description": "add two numbers",
                    "parameters": {"type": "object"}
                }
            }],
            "tool_choice": {"type": "function", "function": {"name": "add"}},
            "max_tokens": 32,
            "reasoning_effort": "low",
            "response_format": {"type": "json_object"},
            "temperature": 0.3,
            "top_p": 0.8,
            "top_logprobs": 2,
            "parallel_tool_calls": true,
            "stop": ["END"],
            "stream": true,
            "stream_options": {"include_usage": true},
            "metadata": {"trace": "abc"},
            "seed": 7
        })))
        .unwrap()
}

#[test]
fn tool_history_requires_content_except_for_assistant_calls() {
    for message in [
        json!({"role": "assistant"}),
        json!({"role": "assistant", "tool_calls": []}),
        json!({"role": "assistant", "tool_calls": null}),
        json!({"role": "user"}),
        json!({"role": "user", "tool_calls": [{"function": {"name": "f", "arguments": "{}"}}]}),
        json!({"role": "tool", "tool_call_id": "a"}),
        json!({"role": "system"}),
        json!({"role": "developer"}),
    ] {
        assert!(
            adaptor()
                .parse(raw(json!({"model": "m", "messages": [message]})))
                .is_err(),
            "{message}"
        );
    }
}

#[test]
fn parse_preserves_stream_options_and_raw_request() {
    let request = sample_request();
    assert_eq!(request.model, "gpt-4.1-mini");
    assert_eq!(request.messages.len(), 2);
    assert_eq!(request.tools.len(), 1);
    assert_eq!(request.reasoning_effort, Some(crate::ReasoningEffort::Low));
    assert_eq!(request.stream, Some(true));
    assert!(request.include_usage);
    assert_eq!(request.raw.value()["metadata"]["trace"], "abc");
    assert_eq!(request.raw.value()["seed"], 7);
}

#[test]
fn projection_sets_chat_execution_fields() {
    let execution = adaptor()
        .to_execution_request(&sample_request())
        .expect("chat request projects");
    assert_eq!(execution.canonical.model.name, "gpt-4.1-mini");
    assert_eq!(execution.canonical.sampling.max_output_tokens, Some(32));
    assert_eq!(execution.canonical.tools[0].name, "add");
    assert!(matches!(
        execution.canonical.tool_choice,
        ToolChoice::Tool { .. }
    ));
    assert!(matches!(
        execution.canonical.response_format,
        Some(ResponseFormat::JsonObject)
    ));
    assert!(execution.canonical.reasoning.is_some());
    assert!(matches!(execution.canonical.input, Input::Items(_)));
}

#[test]
fn max_completion_tokens_projects_as_output_limit() {
    let request = adaptor()
        .parse(raw(json!({
            "model": "gpt-4.1-mini",
            "messages": [{"role": "user", "content": "hi"}],
            "max_completion_tokens": 12
        })))
        .unwrap();
    let execution = adaptor().to_execution_request(&request).unwrap();
    assert_eq!(execution.canonical.sampling.max_output_tokens, Some(12));
}

#[test]
fn render_response_accepts_raw_assistant_message() {
    let result = ExecutionResult {
        output: vec![OutputItem::Raw(json!({
            "role": "assistant",
            "content": "done"
        }))],
        usage: Some(Usage {
            input_tokens: Some(3),
            output_tokens: Some(2),
            total_tokens: Some(5),
            cached_input_tokens: None,
        }),
        stop_reason: StopReason::EndOfText,
        provenance: Some(Provenance {
            commitment: Some("aa".repeat(32)),
            provider: Some("secp256k1:02".into()),
            transcript: Some("c2lnbmVk".into()),
        }),
        error: None,
    };
    let response = adaptor()
        .render_response(
            &sample_request(),
            result,
            RenderContext::new("chatcmpl-test", "msg-test", 123),
        )
        .unwrap();
    assert_eq!(response.status, 200);
    let crate::WireBody::Json(body) = response.body else {
        panic!("expected json body");
    };
    assert_eq!(body["object"], "chat.completion");
    assert_eq!(body["choices"][0]["message"]["content"], "done");
    assert_eq!(body["usage"]["prompt_tokens"], 3);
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
                provenance: None,
                error: None,
            },
            RenderContext::new("chatcmpl-test", "msg-test", 123),
        )
        .unwrap();
    let crate::WireBody::Json(body) = response.body else {
        panic!("expected json body");
    };
    assert_eq!(body["model"], request.model);
    assert_eq!(body["choices"][0]["message"]["content"], "done");
}

#[test]
fn stream_event_renders_usage_and_done() {
    let request = sample_request();
    let mut state = adaptor().initial_state(
        &request,
        RenderContext::new("chatcmpl-test", "msg-test", 123),
    );
    let start = adaptor()
        .render_stream_start(&request, &mut state)
        .expect("start renders");
    assert_eq!(start.len(), 1);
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
                    cached_input_tokens: None,
                }),
            },
        )
        .expect("finish renders");
    assert_eq!(events.len(), 3);
    match &events[0].data {
        WireEventData::Json(value) => {
            assert_eq!(value["choices"][0]["finish_reason"], "length");
        }
        _ => panic!("expected json event"),
    }
    match &events[1].data {
        WireEventData::Json(value) => {
            assert_eq!(value["usage"]["total_tokens"], 3);
        }
        _ => panic!("expected json event"),
    }
    assert_eq!(events[2].data, WireEventData::Text("[DONE]".to_string()));
}

#[test]
fn stream_tool_call_events_render_openai_chunks() {
    let request = sample_request();
    let mut state = adaptor().initial_state(
        &request,
        RenderContext::new("chatcmpl-test", "msg-test", 123),
    );
    let start = adaptor()
        .render_stream_event(
            &request,
            &mut state,
            OutputEvent::ToolCallStart(crate::ToolCallStart {
                index: 0,
                id: Some("call_1".to_string()),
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
                usage: None,
            },
        )
        .unwrap();

    let WireEventData::Json(start_json) = &start[0].data else {
        panic!("expected tool start json");
    };
    assert_eq!(
        start_json["choices"][0]["delta"]["tool_calls"][0]["id"],
        "call_1"
    );
    assert_eq!(
        start_json["choices"][0]["delta"]["tool_calls"][0]["function"]["name"],
        "lookup"
    );
    assert_eq!(
        start_json["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"],
        ""
    );

    let WireEventData::Json(args_json) = &args[0].data else {
        panic!("expected tool arguments json");
    };
    assert_eq!(
        args_json["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"],
        "{\"query\":\"tea\"}"
    );

    assert!(end.is_empty());
    let WireEventData::Json(finish_json) = &finish[0].data else {
        panic!("expected finish json");
    };
    assert_eq!(finish_json["choices"][0]["finish_reason"], "tool_calls");
    assert_eq!(
        finish.last().unwrap().data,
        WireEventData::Text("[DONE]".to_string())
    );
}

#[test]
fn logprobs_are_requested_and_rendered() {
    let request = adaptor()
        .parse(raw(json!({
            "model": "m",
            "messages": [{"role": "user", "content": "hi"}],
            "logprobs": true,
            "top_logprobs": 1,
            "reasoning_effort": "minimal"
        })))
        .unwrap();
    let canonical = adaptor().to_execution_request(&request).unwrap().canonical;
    assert!(canonical.sampling.logprobs);
    assert_eq!(
        canonical.reasoning.unwrap().effort,
        Some(crate::ReasoningEffort::Minimal)
    );
    let tokens = vec![crate::TokenLogprob {
        token: "ok".into(),
        logprob: -0.5,
        bytes: None,
        top_logprobs: Vec::new(),
    }];
    let expected =
        json!({"content": [{"token": "ok", "logprob": -0.5, "bytes": null, "top_logprobs": []}]});

    let mut state =
        adaptor().initial_state(&request, RenderContext::new("chatcmpl-test", "msg-test", 1));
    adaptor().render_stream_start(&request, &mut state).unwrap();
    let chunk = adaptor()
        .render_stream_event(&request, &mut state, OutputEvent::Logprobs(tokens.clone()))
        .unwrap();
    let WireEventData::Json(chunk) = &chunk[0].data else {
        panic!("expected json event");
    };
    assert_eq!(chunk["choices"][0]["logprobs"], expected);

    let response = adaptor()
        .render_response(
            &request,
            ExecutionResult {
                output: vec![
                    OutputItem::Text {
                        text: "ok".into(),
                        channel: TextChannel::Output,
                    },
                    OutputItem::Logprobs(tokens),
                ],
                usage: None,
                stop_reason: StopReason::EndOfText,
                provenance: None,
                error: None,
            },
            RenderContext::new("chatcmpl-test", "msg-test", 1),
        )
        .unwrap();
    let crate::WireBody::Json(body) = response.body else {
        panic!("expected json body");
    };
    assert_eq!(body["choices"][0]["logprobs"], expected);

    let maximal = json!({"model": "m", "messages": [], "reasoning_effort": "maximal"});
    assert!(adaptor().parse(raw(maximal)).is_err());
}

#[test]
fn chat_audio_options_are_explicit() {
    let parse = |mut fields: JsonValue| {
        fields["model"] = json!("m");
        fields["messages"] = json!([{"role":"user", "content":"hi"}]);
        adaptor().parse(raw(fields))
    };
    assert!(
        parse(json!({"modalities":["text"]}))
            .unwrap()
            .audio
            .is_none()
    );
    let audio = json!({"voice":"alloy","format":"pcm16"});
    for fields in [
        json!({"audio":audio}),
        json!({"modalities":["text","audio"]}),
        json!({"modalities":["audio","audio"],"audio":audio}),
        json!({"modalities":["text","video"]}),
        json!({"modalities":["text","audio"],"audio":{"format":"wav"}}),
        json!({"modalities":["text","audio"],"audio":{"voice":" ", "format":"wav"}}),
        json!({"modalities":["text","audio"],"audio":{"voice":"a","format":"mp3"}}),
        json!({"modalities":["text","audio"],"audio":{"voice":"a","format":"wav","speed":2}}),
        json!({"modalities":["text","audio"],"audio":{"voice":"a","format":"wav"},"stream":true}),
    ] {
        assert!(parse(fields.clone()).is_err(), "{fields}");
    }
    let error = adaptor()
        .parse(raw(json!({
            "model":"m","messages":[{"role":"user","content":[
                {"type":"input_audio","input_audio":{"format":"mp3","data":"YQ=="}}
            ]}]
        })))
        .unwrap_err();
    assert!(matches!(error, AdaptorError::Unsupported(_)));
}

#[test]
fn audio_transcript_deltas_are_separate_from_text() {
    use crate::{AudioDelta, BackendStream};
    use hellas_rpc::{JsonBytes, output::PCM16_24KHZ};

    let request = adaptor()
        .parse(raw(json!({
            "model":"m", "messages":[], "modalities":["text","audio"],
            "audio":{"voice":"a","format":"pcm16"}
        })))
        .unwrap();
    let context = RenderContext::new("id", "msg", 1);
    let mut state = adaptor().initial_state(&request, context.clone());
    let delta = |text: &str| {
        OutputEvent::AudioDelta(AudioDelta {
            data: JsonBytes(vec![1, 0]),
            format: PCM16_24KHZ.into(),
            transcript_delta: Some(text.into()),
        })
    };
    let frame = adaptor()
        .render_stream_event(&request, &mut state, delta("one"))
        .unwrap();
    let WireEventData::Json(value) = &frame[0].data else {
        panic!()
    };
    assert_eq!(value["choices"][0]["delta"]["audio"]["transcript"], "one");
    let events = [
        delta("one"),
        delta(" two"),
        OutputEvent::Finished {
            stop_reason: StopReason::EndOfText,
            usage: None,
        },
    ];
    let stream = BackendStream::new(
        futures_util::stream::iter(events.map(|e| Ok(e.into()))),
        None,
    );
    let result = futures_executor::block_on(stream.collect()).unwrap();
    let response = adaptor()
        .render_response(&request, result, context)
        .unwrap();
    let crate::WireBody::Json(body) = response.body else {
        panic!()
    };
    let message = &body["choices"][0]["message"];
    assert_eq!(message["content"], JsonValue::Null);
    assert_eq!(message["audio"]["transcript"], "one two");
}
