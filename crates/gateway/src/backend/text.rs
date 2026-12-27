//! Decode the native text artifact and project its tokens to wire events.
use super::super::state::PreparedGeneration;
use super::provenance::{completed_provenance, stop_reason_from_runtime, usage};
use async_stream::try_stream;
use futures::StreamExt;
use hellas_adaptors::{BackendError, BackendEvent, OutputEvent};
use hellas_presentation::TextOutputDecoder;
use hellas_rpc::{
    compute_event::ComputeEvent, protocol::invocation::compute::RunMetadata,
    provenance::ExecutionProvenance,
};

fn invalid(error: impl std::fmt::Display) -> BackendError {
    BackendError::failed(format!("Inference error: {error}"))
}
fn output_error(error: impl std::fmt::Display) -> BackendError {
    BackendError::Output(error.to_string())
}

pub(super) fn text_events(
    PreparedGeneration {
        mut chat,
        mut prepared,
        prompt_tokens,
        presentation,
    }: PreparedGeneration,
    accepted: Option<ExecutionProvenance>,
) -> impl futures::Stream<Item = Result<BackendEvent, BackendError>> + Send {
    try_stream! {
        let mut signed = None;
        let mut decoder = TextOutputDecoder::new(&presentation);
        let mut pending = Vec::new();
        let mut received = 0u64;
        while let Some(event) = prepared.next().await {
            let event = match event.map_err(BackendError::from)? {
                crate::WorkEvent::Output(event) => event,
                crate::WorkEvent::Transcript(transcript) => {
                    signed = Some(transcript);
                    continue;
                }
                crate::WorkEvent::Accepted(_) => continue,
            };
            match event {
                ComputeEvent::Output(chunk) => {
                    if chunk.name != "emitted" || chunk.format != "catena.u64le.v1" {
                        Err(invalid("text job returned an unexpected output"))?;
                    }
                    let (offset, bytes) = (chunk.offset, chunk.bytes);
                    if offset != received { Err(invalid("noncontiguous emitted token bytes"))?; }
                    received = received.checked_add(bytes.as_bytes().len() as u64)
                        .ok_or_else(|| invalid("emitted token length overflow"))?;
                    pending.extend_from_slice(bytes.as_bytes());
                    let (whole, _) = pending.as_chunks::<8>();
                    let tokens = whole.iter().map(|bytes| u32::try_from(u64::from_le_bytes(*bytes)))
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(invalid)?;
                    pending.drain(..tokens.len() * 8);
                    let delta = decoder.push(&tokens).map_err(output_error)?;
                    if !delta.is_empty() {
                        for event in chat.feed(&delta).map_err(output_error)? { yield event.into(); }
                    }
                }
                ComputeEvent::Done { output, .. } => {
                    if !output.is_success() {
                        Err(invalid(format!("text job failed on the provider: {:?}", output.outcome)))?;
                    }
                    let metadata: RunMetadata = hellas_rpc::protocol::value::decode_canonical_dag_cbor(output.metadata.as_bytes())
                        .map_err(invalid)?;
                    let emitted = output.artifacts.iter().find(|artifact| artifact.name == "emitted")
                        .ok_or_else(|| invalid("text output has no emitted tokens"))?;
                    if !pending.is_empty() || emitted.format != "catena.u64le.v1"
                        || received != emitted.bytes.as_bytes().len() as u64
                        || metadata.steps.checked_mul(8) != Some(received) {
                        Err(invalid("incomplete text token stream"))?;
                    }
                    let output_tokens = metadata.steps;
                    let stop_reason = metadata.stop.ok_or_else(|| invalid("text output has no stop reason"))?;
                    let text_artifact = emitted.content_id().map_err(invalid)?.digest();
                    let delta = decoder.finish().map_err(invalid)?;
                    if !delta.is_empty() {
                        for event in chat.feed(&delta).map_err(output_error)? { yield event.into(); }
                    }
                    info!(%text_artifact, provenance = ?accepted, output_tokens, ?stop_reason, "gateway stream ready");
                    if let Some(transcript) = signed {
                        yield BackendEvent::Provenance(completed_provenance(accepted.as_ref(), &transcript));
                    }
                    let stop = stop_reason_from_runtime(stop_reason);
                    for event in chat.finish(stop).map_err(output_error)? { yield event.into(); }
                    yield OutputEvent::Finished {
                        // Only a turn the model ended itself ended for its calls.
                        stop_reason: match stop {
                            hellas_adaptors::StopReason::EndOfText if chat.called() => {
                                hellas_adaptors::StopReason::ToolCall
                            }
                            stop => stop,
                        },
                        usage: Some(usage(prompt_tokens, output_tokens)),
                    }.into();
                    return;
                }
            }
        }
        Err(BackendError::failed("execution stream ended without terminal outcome"))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ComputeEvent;
    use hellas_rpc::JsonBytes;
    use hellas_rpc::protocol::invocation::{
        Artifact,
        compute::StopReason,
        output::{ArtifactChunk, InvocationOutput, Outcome},
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn split_compute_values_decode_to_text_and_usage() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../client/src/model/package/mini-qwen3.gguf");
        let bytes: Vec<_> = [0u64, 1].into_iter().flat_map(u64::to_le_bytes).collect();
        let mut events = Vec::new();
        for (offset, bytes) in [(0, &bytes[..3]), (3, &bytes[3..9]), (9, &bytes[9..])] {
            events.push(Ok(ComputeEvent::Output(ArtifactChunk {
                name: "emitted".into(),
                format: "catena.u64le.v1".into(),
                offset,
                bytes: JsonBytes(bytes.to_vec()),
            })));
        }
        let emitted = Artifact::new("emitted", "catena.u64le.v1", bytes);
        events.push(Ok(ComputeEvent::Done {
            provider: hellas_auth::ProducerSigningKey::from_secret_bytes([7; 32])
                .unwrap()
                .public_key(),
            output: InvocationOutput {
                outcome: Outcome::Succeeded,
                artifacts: vec![emitted],
                metadata: JsonBytes(
                    hellas_rpc::canonical_dag_cbor(&RunMetadata {
                        steps: 2,
                        stop: Some(StopReason::MaxSteps),
                    })
                    .unwrap(),
                ),
            },
        }));
        let stream = text_events(
            PreparedGeneration {
                chat: hellas_presentation::chat::ChatTurn::plain(),
                prepared: Box::pin(
                    futures::stream::iter(events).map(|event| event.map(crate::WorkEvent::Output)),
                ),
                prompt_tokens: 1,
                presentation: Arc::new(
                    hellas_presentation::TextPresentation::from_gguf(&path).unwrap(),
                ),
            },
            None,
        );
        tokio::pin!(stream);
        let mut text = String::new();
        let mut completed = false;
        while let Some(event) = stream.next().await {
            match event.unwrap() {
                BackendEvent::Output(OutputEvent::TextDelta { delta, .. }) => text.push_str(&delta),
                BackendEvent::Output(OutputEvent::Finished { stop_reason, usage }) => {
                    assert_eq!(usage.unwrap().output_tokens, Some(2));
                    assert_eq!(stop_reason, hellas_adaptors::StopReason::MaxOutputTokens);
                    completed = true;
                }
                event => panic!("unexpected event {event:?}"),
            }
        }
        assert_eq!(text, "hi");
        assert!(completed);
    }

    /// Token bytes are checked before any reach the tokenizer.
    #[tokio::test]
    async fn malformed_token_bytes_are_not_decoded() {
        let presentation = Arc::new(
            hellas_presentation::TextPresentation::from_gguf(
                &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../client/src/model/package/mini-qwen3.gguf"),
            )
            .unwrap(),
        );
        let beyond = (u64::from(u32::MAX) + 1).to_le_bytes();
        for (offset, bytes, expected) in [
            (0, &beyond[..], "number too large"),
            (8, &[0; 8][..], "noncontiguous"),
            (0, &[0; 7][..], "incomplete text token stream"),
        ] {
            let events = [
                ComputeEvent::Output(ArtifactChunk {
                    name: "emitted".into(),
                    format: "catena.u64le.v1".into(),
                    offset,
                    bytes: JsonBytes(bytes.to_vec()),
                }),
                ComputeEvent::Done {
                    provider: hellas_auth::PublicKey::Secp256k1([0x02; 33]),
                    output: InvocationOutput {
                        outcome: Outcome::Succeeded,
                        artifacts: vec![Artifact::new(
                            "emitted",
                            "catena.u64le.v1",
                            bytes.to_vec(),
                        )],
                        metadata: JsonBytes(
                            hellas_rpc::canonical_dag_cbor(&RunMetadata {
                                steps: 1,
                                stop: Some(StopReason::MaxSteps),
                            })
                            .unwrap(),
                        ),
                    },
                },
            ];
            let events = text_events(
                PreparedGeneration {
                    chat: hellas_presentation::chat::ChatTurn::plain(),
                    prepared: Box::pin(futures::stream::iter(
                        events.map(|event| Ok(crate::WorkEvent::Output(event))),
                    )),
                    prompt_tokens: 1,
                    presentation: presentation.clone(),
                },
                None,
            )
            .collect::<Vec<_>>()
            .await;
            let error = events.last().unwrap().as_ref().unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    /// Output that breaks the turn's tool contract is the model's, and the
    /// same request repeats it: it is reported as unusable, not as a failure
    /// a retry could cure.
    #[tokio::test]
    async fn output_breaking_the_tool_contract_is_unusable() {
        use hellas_adaptors::{
            RawRequest, WireAdaptor, openai::chat_completions::OpenAiChatCompletionsAdaptor,
        };
        let presentation = std::sync::Arc::new(
            hellas_presentation::TextPresentation::from_gguf(
                &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../client/src/model/package/mini-qwen3.gguf"),
            )
            .unwrap(),
        );
        let adaptor = OpenAiChatCompletionsAdaptor;
        let parsed = adaptor
            .parse(
                RawRequest::from_value(serde_json::json!({
                    "model": "m", "messages": [{"role": "user", "content": "hi"}],
                    "tools": [{"type": "function", "function": {"name": "f", "parameters": {"type": "object"}}}],
                    "tool_choice": "required"
                }))
                .unwrap(),
            )
            .unwrap();
        let canonical = adaptor.to_execution_request(&parsed).unwrap().canonical;
        let chat = presentation.prepare(&canonical).unwrap().turn;
        let prepared = PreparedGeneration {
            chat,
            prepared: Box::pin(futures::stream::iter([Ok(crate::WorkEvent::Output(
                ComputeEvent::Done {
                    output: InvocationOutput {
                        outcome: Outcome::Succeeded,
                        artifacts: vec![Artifact::new("emitted", "catena.u64le.v1", Vec::new())],
                        metadata: hellas_rpc::JsonBytes(
                            hellas_rpc::canonical_dag_cbor(&RunMetadata {
                                steps: 0,
                                stop: Some(StopReason::Matched(3)),
                            })
                            .unwrap(),
                        ),
                    },
                    provider: hellas_auth::PublicKey::Secp256k1([0x02; 33]),
                },
            ))])),
            prompt_tokens: 1,
            presentation,
        };
        let events = text_events(prepared, None).collect::<Vec<_>>().await;
        let error = events.last().unwrap().as_ref().unwrap_err();
        assert!(matches!(error, BackendError::Output(_)), "{error}");
    }

    #[tokio::test]
    async fn qa_an_earlier_tool_call_does_not_hide_max_steps_on_later_text() {
        use hellas_adaptors::{
            RawRequest, WireAdaptor, openai::chat_completions::OpenAiChatCompletionsAdaptor,
        };
        let presentation = Arc::new(
            hellas_presentation::TextPresentation::from_gguf(
                &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../client/src/model/package/mini-qwen3.gguf"),
            )
            .unwrap(),
        );
        let adaptor = OpenAiChatCompletionsAdaptor;
        let parsed = adaptor.parse(RawRequest::from_value(serde_json::json!({
            "model":"m","messages":[{"role":"user","content":"hi"}],
            "tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}]
        })).unwrap()).unwrap();
        let canonical = adaptor.to_execution_request(&parsed).unwrap().canonical;
        let mut chat = presentation.prepare(&canonical).unwrap().turn;
        // Seed the parser at a completed call. The miniature tokenizer can now emit "hi".
        chat.feed(r#"<tool_call>{"name":"f","arguments":{}}</tool_call>"#)
            .unwrap();
        assert!(chat.called());
        let bytes: Vec<_> = [0u64, 1].into_iter().flat_map(u64::to_le_bytes).collect();
        let events = [
            ComputeEvent::Output(ArtifactChunk {
                name: "emitted".into(),
                format: "catena.u64le.v1".into(),
                offset: 0,
                bytes: JsonBytes(bytes.clone()),
            }),
            ComputeEvent::Done {
                output: InvocationOutput {
                    outcome: Outcome::Succeeded,
                    artifacts: vec![Artifact::new("emitted", "catena.u64le.v1", bytes)],
                    metadata: JsonBytes(
                        hellas_rpc::canonical_dag_cbor(&RunMetadata {
                            steps: 2,
                            stop: Some(StopReason::MaxSteps),
                        })
                        .unwrap(),
                    ),
                },
                provider: hellas_auth::PublicKey::Secp256k1([0x02; 33]),
            },
        ];
        let events = text_events(
            PreparedGeneration {
                chat,
                prompt_tokens: 1,
                presentation,
                prepared: Box::pin(futures::stream::iter(
                    events.map(|e| Ok(crate::WorkEvent::Output(e))),
                )),
            },
            None,
        )
        .collect::<Vec<_>>()
        .await;
        let terminal = events.last().unwrap().as_ref().unwrap();
        assert!(
            matches!(
                terminal,
                BackendEvent::Output(OutputEvent::Finished {
                    stop_reason: hellas_adaptors::StopReason::MaxOutputTokens,
                    ..
                })
            ),
            "{events:?}"
        );
    }
}
