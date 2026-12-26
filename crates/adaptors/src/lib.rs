//! Adaptors between LLM provider wire formats and the canonical
//! execution vocabulary.
//!
//! # Ownership boundary with `hellas-rpc`
//!
//! This crate owns **provider-shape conversion**: parsing OpenAI /
//! Anthropic request and response JSON, SSE framing, and rendering
//! between those formats and the canonical [`OutputEvent`] vocabulary.
//!
//! It does **not** own **transcript payload encoding**. The signed
//! dag-cbor codecs that turn `OutputEvent`s into the bytes a producer
//! commits to live in `hellas_rpc::{evaluate, fetch}` — because those
//! bytes are signed, their shape is protocol surface, not a provider
//! detail. This crate re-exports the vocabulary it renders (from
//! `hellas_rpc::output`) and nothing more; it never re-exports or
//! reimplements the codecs. The dependency flows one way — adaptors →
//! rpc — so rpc stays free of any provider knowledge.
//!
//! Rule of thumb: if the bytes get signed, the codec belongs in rpc; if
//! the bytes match a vendor's HTTP API, the conversion belongs here.

pub mod adaptor;
pub mod anthropic;
pub mod backend;
pub mod error;
pub mod execution;
mod json;
pub mod openai;
pub mod request;
pub mod seller;
pub mod wire;

pub use adaptor::WireAdaptor;
pub use backend::{
    BackendError, BackendEvent, BackendEventStream, BackendFuture, BackendRequest, BackendResult,
    BackendStream, ExecutionBackend, PaymentRequired,
};
pub use error::{AdaptorError, AdaptorResult};
pub use execution::{
    CacheBreakpoint, CanonicalExecution, ContentPart, ExecutionErrorInfo, ExecutionRequest,
    ExecutionResult, HistoricalToolCall, Input, InputItem, Message, ModelRef, OutputItem,
    Provenance, ReasoningEffort, ReasoningOptions, ReasoningSummary, ResponseFormat,
    SamplingOptions, ToolChoice, ToolKind, ToolNamespace, ToolSpec,
};
// The streaming vocabulary the adaptors produce and consume is protocol
// surface owned by hellas-rpc (it is committed inside signed fetch
// transcripts); re-exported here because it appears throughout this
// crate's own API.
pub use hellas_rpc::output::{
    AdaptorEvent, OutputEvent, ProviderItem, ReasoningItem, StopReason, StructuredDelta,
    TextChannel, TokenLogprob, ToolCallArgumentsDelta, ToolCallEnd, ToolCallStart, Usage,
};
pub use request::RawRequest;
pub use wire::{
    MAX_SSE_RESPONSE_BYTES, RenderContext, SseDecoder, WireBody, WireEventData, WireHeaders,
    WireResponse, WireStreamEvent,
};

#[cfg(test)]
mod dialect_qa_controls {
    use super::*;
    use serde_json::json;

    #[test]
    fn qa_chat_multiple_choices_are_not_silently_truncated() {
        let mut decoder = seller::Decoder::for_dialect(seller::Dialect::OpenaiChat);
        let chunk = json!({"choices": [
            {"index":0,"delta":{"content":"one"},"finish_reason":"stop"},
            {"index":1,"delta":{"content":"two"},"finish_reason":"stop"}
        ]});
        let stream = format!("data: {chunk}\n\ndata: [DONE]\n\n");
        let Ok(mut events) = decoder.push(stream.as_bytes()) else {
            return;
        };
        let Ok(end) = decoder.finish() else { return };
        events.extend(end);
        let texts: Vec<_> = events
            .into_iter()
            .filter_map(|event| match event {
                OutputEvent::TextDelta { index, delta, .. } => Some((index, delta)),
                _ => None,
            })
            .collect();
        assert_eq!(texts, vec![(0, "one".into()), (1, "two".into())]);
    }

    #[test]
    fn qa_legacy_completions_project_generation_controls() {
        let adaptor = openai::completions::OpenAiCompletionsAdaptor;
        let raw = RawRequest::from_value(json!({
            "model":"m","prompt":"hi","stop":["END"],"temperature":0.5,"top_p":0.75
        }))
        .unwrap();
        let parsed = adaptor.parse(raw).unwrap();
        let sampling = adaptor
            .to_execution_request(&parsed)
            .unwrap()
            .canonical
            .sampling;
        assert_eq!(
            (sampling.stop, sampling.temperature, sampling.top_p),
            (vec!["END".to_string()], Some(0.5), Some(0.75))
        );
    }
}

#[cfg(test)]
mod dialect_qa_messages {
    use super::*;
    use serde_json::{Value, json};

    fn render_messages(dialect: seller::Dialect, wire: &str) -> Vec<Value> {
        let adaptor = anthropic::AnthropicMessagesAdaptor;
        let parsed = adaptor.parse(RawRequest::from_value(json!({
            "model":"m","messages":[{"role":"user","content":"hi"}],"max_tokens":16,"stream":true
        })).unwrap()).unwrap();
        let mut state = adaptor.initial_state(&parsed, RenderContext::new("r", "m", 0));
        adaptor.render_stream_start(&parsed, &mut state).unwrap();
        let mut decoder = seller::Decoder::for_dialect(dialect);
        let mut events = decoder.push(wire.as_bytes()).unwrap();
        events.extend(decoder.finish().unwrap());
        let mut result = Vec::new();
        for event in events {
            for frame in adaptor
                .render_stream_event(&parsed, &mut state, event)
                .unwrap()
            {
                if let WireEventData::Json(json) = frame.data {
                    result.push(json);
                }
            }
        }
        result
    }

    #[test]
    fn qa_messages_stream_accepts_two_chat_tool_calls() {
        let calls = ["a", "b"]
            .into_iter()
            .enumerate()
            .map(|(index, id)| {
                json!({
                    "index":index,"type":"function","id":id,"function":{"name":id,"arguments":"{}"}
                })
            })
            .collect::<Vec<_>>();
        let chunk = json!({"choices":[{"index":0,"delta":{"tool_calls":calls},"finish_reason":"tool_calls"}]});
        let wire = format!("data: {chunk}\n\ndata: [DONE]\n\n");
        let frames = render_messages(seller::Dialect::OpenaiChat, &wire);
        assert_eq!(
            frames
                .iter()
                .filter(|f| f["type"] == "content_block_stop")
                .count(),
            2
        );
        assert_eq!(frames.last().unwrap()["type"], "message_stop");
    }

    #[test]
    fn qa_messages_preserves_matched_stop_sequence() {
        let delta = json!({"type":"message_delta","delta":{"stop_reason":"stop_sequence","stop_sequence":"END"},"usage":{"output_tokens":1}});
        let stop = json!({"type":"message_stop"});
        let wire = format!("data: {delta}\n\ndata: {stop}\n\n");
        let frames = render_messages(seller::Dialect::AnthropicMessages, &wire);
        let rendered = frames
            .iter()
            .find(|f| f["type"] == "message_delta")
            .unwrap();
        assert_eq!(rendered["delta"], delta["delta"]);
    }
}

#[cfg(test)]
mod dialect_qa_translation {
    use super::*;
    use seller::{Dialect, Seller};
    use serde_json::{Value, json};

    fn translate<A: WireAdaptor>(
        adaptor: A,
        source: Dialect,
        target: Dialect,
        request: Value,
    ) -> AdaptorResult<Value> {
        let parsed = adaptor.parse(RawRequest::from_value(request)?)?;
        let execution = adaptor.to_execution_request(&parsed)?;
        let seller = Seller {
            dialect: target,
            quirks: Default::default(),
        };
        Ok(Value::Object(
            seller.encode(&execution.canonical, Some(source))?.body,
        ))
    }

    fn chat_to_responses(request: Value) -> AdaptorResult<Value> {
        translate(
            openai::chat_completions::OpenAiChatCompletionsAdaptor,
            Dialect::OpenaiChat,
            Dialect::OpenaiResponses,
            request,
        )
    }

    #[test]
    fn qa_chat_multiple_choices_are_not_silently_reduced_by_translation() {
        let result = chat_to_responses(json!({
            "model":"m","messages":[{"role":"user","content":"hi"}],"n":2
        }));
        assert!(result.is_err(), "unsupported n=2 became {result:?}");
    }

    #[test]
    fn qa_chat_file_payload_reaches_responses() {
        let encoded = chat_to_responses(json!({
            "model":"m","messages":[{"role":"user","content":[
                {"type":"file","file":{"filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0="}}
            ]}]
        })).unwrap();
        assert_eq!(
            encoded["input"][0]["content"][0],
            json!({
                "type":"input_file","filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0="
            })
        );
    }

    #[test]
    fn qa_chat_strict_function_contract_reaches_responses() {
        let encoded = chat_to_responses(json!({
            "model":"m","messages":[{"role":"user","content":"hi"}],
            "tools":[{"type":"function","function":{
                "name":"read","strict":true,
                "parameters":{"type":"object","properties":{},"additionalProperties":false}
            }}]
        }))
        .unwrap();
        assert_eq!(encoded["tools"][0]["strict"], true);
    }

    #[test]
    fn qa_unqualified_tool_choice_does_not_switch_to_a_namespace() {
        let request = json!({
            "model":"m","input":"hi","tool_choice":{"type":"function","name":"read"},
            "tools":[{"type":"function","name":"read"},
                     {"type":"namespace","name":"files","tools":[{"type":"function","name":"read"}]}]
        });
        if let Ok(encoded) = translate(
            openai::responses::OpenAiResponsesAdaptor,
            Dialect::OpenaiResponses,
            Dialect::OpenaiChat,
            request,
        ) {
            assert_eq!(encoded["tool_choice"]["function"]["name"], "read");
        }
    }
}
