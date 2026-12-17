use super::*;
use hellas_adaptors::{
    BackendFuture, BackendRequest, BackendStream, ContentPart, ExecutionBackend, Input, InputItem,
    RenderContext, openai::chat_completions::OpenAiChatCompletionsAdaptor,
};
use hellas_rpc::{
    JsonBytes,
    protocol::invocation::{
        Artifact,
        compute::StopReason,
        output::{ArtifactChunk, InvocationOutput, Outcome},
    },
};
use serde_json::{Value, json};
use std::sync::Arc;

struct Stub;

impl ExecutionBackend for Stub {
    fn supports_chat_audio(&self, model: &str) -> bool {
        model == "voice"
    }

    fn stream<'a>(&'a self, request: BackendRequest) -> BackendFuture<'a, BackendStream> {
        Box::pin(async move {
            let mut canonical = request.execution.canonical;
            assert_eq!(canonical.audio.as_ref().unwrap().voice, "alloy");
            if request.raw.value()["messages"][0]["content"].is_array() {
                let Input::Items(items) = &mut canonical.input else {
                    panic!()
                };
                let InputItem::Message(message) = &mut items[0] else {
                    panic!()
                };
                assert_eq!(
                    message.content.remove(1),
                    ContentPart::Audio {
                        sample_rate: 24000,
                        samples: vec![1, -2],
                    }
                );
            }
            let presentation = Arc::new(presentation());
            let turn = presentation.prepare(&canonical).unwrap().turn;
            let prepared = PreparedGeneration {
                chat: Some(turn),
                prepared: Box::pin(futures::stream::iter(
                    chunks()
                        .into_iter()
                        .map(|event| Ok(crate::WorkEvent::Output(event))),
                )),
                presentation,
                prompt_tokens: 2,
            };
            Ok(BackendStream::new(text_events(prepared, None), None))
        })
    }
}

// Add one tool-call token to the fixture's four-token vocabulary. The extra
// GGUF string occupies 64 bytes including its length, preserving alignment.
fn presentation() -> hellas_presentation::TextPresentation {
    let mut model = include_bytes!("../../../../client/src/model/package/mini-qwen3.gguf").to_vec();
    let after = |key: &[u8]| model.windows(key.len()).position(|s| s == key).unwrap() + key.len();
    let count = after(b"tokenizer.ggml.tokens") + 8;
    let end = after(b"<|endoftext|>");
    let token = br#"<tool_call>{"name":"weather","arguments":{}}</tool_call>"#;
    model[count..count + 8].copy_from_slice(&5u64.to_le_bytes());
    model.splice(
        end..end,
        (token.len() as u64)
            .to_le_bytes()
            .into_iter()
            .chain(token.iter().copied()),
    );
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), model).unwrap();
    hellas_presentation::TextPresentation::from_gguf(file.path()).unwrap()
}

fn chunks() -> Vec<ComputeEvent> {
    let tokens: Vec<_> = [0u64, 1, 4]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect();
    let pcm = [1, 0, 254, 255];
    let chunk = |name: &str, format: &str, offset, bytes: &[u8]| {
        ComputeEvent::Output(ArtifactChunk {
            name: name.into(),
            format: format.into(),
            offset,
            bytes: JsonBytes(bytes.to_vec()),
        })
    };
    vec![
        chunk("emitted", "catena.u64le.v1", 0, &tokens[..8]),
        chunk("speech", PCM16_24KHZ, 0, &pcm[..2]),
        chunk("emitted", "catena.u64le.v1", 8, &tokens[8..16]),
        chunk("speech", PCM16_24KHZ, 2, &pcm[2..]),
        chunk("emitted", "catena.u64le.v1", 16, &tokens[16..]),
        ComputeEvent::Done {
            provider: hellas_auth::PublicKey::Secp256k1([0x02; 33]),
            output: InvocationOutput {
                outcome: Outcome::Succeeded,
                artifacts: vec![
                    Artifact::new("emitted", "catena.u64le.v1", tokens),
                    Artifact::new("speech", PCM16_24KHZ, pcm.to_vec()),
                ],
                metadata: JsonBytes(
                    hellas_rpc::canonical_dag_cbor(&RunMetadata {
                        steps: 3,
                        stop: Some(StopReason::MaxSteps),
                    })
                    .unwrap(),
                ),
            },
        },
    ]
}

fn request(stream: bool, format: &str) -> Value {
    json!({
        "model": "voice", "stream": stream, "stream_options": {"include_usage": true},
        "modalities": ["text", "audio"], "audio": {"voice":"alloy", "format":format},
        "messages": [{"role":"user","content":"hi"}],
        "tools": [{"type":"function","function":{"name":"weather","parameters":{"type":"object"}}}]
    })
}

async fn serve(body: Value, status: u16) -> String {
    let response = crate::dispatch::serve(
        OpenAiChatCompletionsAdaptor,
        "Chat Completions",
        RenderContext::new("test", "msg", 1),
        Stub,
        body,
    )
    .await;
    let code = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert_eq!(code, status, "{text}");
    text
}

#[tokio::test]
async fn sse_follows_chunk_order_through_the_tool_call() {
    let text = serve(request(true, "pcm16"), 200).await;
    let frames = text.strip_suffix("data: [DONE]\n\n").unwrap();
    let frames: Vec<Value> = frames
        .split_terminator("\n\n")
        .map(|line| serde_json::from_str(line.strip_prefix("data: ").unwrap()).unwrap())
        .collect();
    let choice = |i: usize| &frames[i]["choices"][0];
    assert_eq!(choice(0)["delta"]["role"], "assistant");
    assert_eq!(choice(1)["delta"], json!({"content":"h"}));
    assert_eq!(
        choice(2)["delta"],
        json!({"audio":{"id":"audio_test","data":"AQA=","transcript":""}})
    );
    assert_eq!(choice(3)["delta"], json!({"content":"i"}));
    assert_eq!(
        choice(4)["delta"],
        json!({"audio":{"id":"audio_test","data":"/v8=","transcript":""}})
    );
    assert_eq!(
        choice(5)["delta"]["tool_calls"][0]["function"]["name"],
        "weather"
    );
    assert_eq!(
        choice(6)["delta"]["tool_calls"][0]["function"]["arguments"],
        "{}"
    );
    assert_eq!(choice(7)["finish_reason"], "tool_calls");
    assert_eq!(
        frames[8]["usage"],
        json!({"prompt_tokens":2,"completion_tokens":3,"total_tokens":5})
    );
}

#[tokio::test]
async fn chat_audio_round_trips_as_one_wav() {
    let wav: Value = serde_json::from_str(&serve(request(false, "wav"), 200).await).unwrap();
    let message = &wav["choices"][0]["message"];
    assert_eq!(message["content"], "hi");
    assert_eq!(message["audio"]["id"], "audio_test");
    assert_eq!(message["tool_calls"][0]["function"]["name"], "weather");
    let mut next = request(false, "pcm16");
    next["messages"][0]["content"] = json!([
        {"type":"text", "text":"hi"},
        {"type":"input_audio","input_audio":{"format":"wav","data":message["audio"]["data"]}},
    ]);
    let text_only = json!({"model":"text","messages":next["messages"]});
    let pcm: Value = serde_json::from_str(&serve(next, 200).await).unwrap();
    assert_eq!(pcm["choices"][0]["message"]["audio"]["data"], "AQD+/w==");
    assert!(
        serve(text_only, 400)
            .await
            .contains("chat audio is not supported")
    );
}

#[tokio::test]
async fn refuses_invalid_or_undeclared_chat_audio_before_streaming() {
    let mut body = request(true, "pcm16");
    body["model"] = json!("text");
    assert!(
        serve(body, 400)
            .await
            .contains("chat audio is not supported")
    );
    for data in ["%", "AAAA"] {
        let mut body = request(true, "pcm16");
        body["messages"][0]["content"] = json!([
            {"type":"input_audio","input_audio":{"format":"wav","data":data}},
        ]);
        assert!(serve(body, 400).await.contains("input_audio"));
    }
}
