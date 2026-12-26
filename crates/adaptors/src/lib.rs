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
