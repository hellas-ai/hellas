use std::future::Future;
use std::pin::Pin;

use futures_core::Stream;
use futures_util::StreamExt;
use serde_json::Value as JsonValue;
use thiserror::Error;

use crate::execution::merge_provenance;
use crate::{
    ExecutionErrorInfo, ExecutionRequest, ExecutionResult, OutputEvent, OutputItem, Provenance,
    RawRequest, StructuredDelta, TextChannel, ToolCallStart,
};

pub type BackendResult<T> = Result<T, BackendError>;
pub type BackendFuture<'a, T> = Pin<Box<dyn Future<Output = BackendResult<T>> + Send + 'a>>;
pub type BackendEventStream = Pin<Box<dyn Stream<Item = BackendResult<BackendEvent>> + Send>>;

/// One event of a backend's stream: signed output, or provenance the
/// gateway vouches for, which responses rendered after it carry.
#[derive(Clone, Debug, PartialEq)]
pub enum BackendEvent {
    Output(OutputEvent),
    Provenance(Provenance),
}

impl From<OutputEvent> for BackendEvent {
    fn from(event: OutputEvent) -> Self {
        Self::Output(event)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct BackendRequest {
    pub execution: ExecutionRequest,
    pub raw: RawRequest,
}

impl BackendRequest {
    pub fn new(execution: ExecutionRequest, raw: RawRequest) -> Self {
        Self { execution, raw }
    }
}

pub trait ExecutionBackend {
    fn stream<'a>(&'a self, request: BackendRequest) -> BackendFuture<'a, BackendStream>;
}

pub struct BackendStream {
    pub events: BackendEventStream,
    /// Provenance known before the first event, for response headers.
    pub initial_provenance: Option<Provenance>,
}

impl BackendStream {
    pub fn new(
        events: impl Stream<Item = BackendResult<BackendEvent>> + Send + 'static,
        initial_provenance: Option<Provenance>,
    ) -> Self {
        Self {
            events: Box::pin(events),
            initial_provenance,
        }
    }

    pub async fn collect(mut self) -> BackendResult<ExecutionResult> {
        let mut output = CollectedOutput::default();
        let mut usage = None;
        let mut stop_sequence = None;
        let mut provenance = self.initial_provenance.take();

        while let Some(event) = self.events.next().await {
            let event = match event? {
                BackendEvent::Output(event) => event,
                BackendEvent::Provenance(next) => {
                    merge_provenance(&mut provenance, next);
                    continue;
                }
            };
            match event {
                OutputEvent::TextDelta {
                    index,
                    delta,
                    channel,
                } => output.push_text(index, channel, delta),
                OutputEvent::ToolCallStart(start) => output.start_tool_call(start),
                OutputEvent::ToolCallArgumentsDelta(delta) => {
                    output
                        .tool_mut(delta.index)
                        .arguments_delta
                        .push_str(&delta.delta);
                }
                OutputEvent::ToolCallEnd(end) => {
                    let tool = output.tool_mut(end.index);
                    tool.arguments = Some(end.arguments);
                    tool.namespace = end.namespace;
                    tool.incomplete = end.incomplete;
                }
                OutputEvent::StructuredOutputDelta(StructuredDelta::Text(text)) => {
                    output.push_text(0, TextChannel::Output, text)
                }
                OutputEvent::StructuredOutputDelta(StructuredDelta::Json(value)) => {
                    output.push(OutputItem::StructuredJson(value))
                }
                OutputEvent::ProviderItem(crate::ProviderItem::Done(item)) => {
                    output.push(OutputItem::Raw(item))
                }
                OutputEvent::ProviderItem(_) => {}
                OutputEvent::TextAnnotation(annotation) => {
                    output.push(OutputItem::Annotation(annotation))
                }
                OutputEvent::ReasoningItem(item) => output.push(OutputItem::Reasoning(item)),
                OutputEvent::Logprobs(tokens) => output.push_logprobs(tokens),
                OutputEvent::Adaptor(_) => {
                    return Err(BackendError::failed(
                        "adaptor-specific streams cannot be collected as generic output",
                    ));
                }
                OutputEvent::Usage(next) => usage = Some(next),
                OutputEvent::StopSequence(text) => stop_sequence = Some(text),
                OutputEvent::Provenance(next) => merge_provenance(&mut provenance, next.into()),
                OutputEvent::Error { message, code } => {
                    return Ok(ExecutionResult {
                        output: output.finish(),
                        usage,
                        stop_reason: crate::StopReason::Cancelled,
                        stop_sequence,
                        provenance,
                        error: Some(ExecutionErrorInfo { message, code }),
                    });
                }
                OutputEvent::Finished {
                    stop_reason,
                    usage: final_usage,
                } => {
                    return Ok(ExecutionResult {
                        output: output.finish(),
                        usage: final_usage.or(usage),
                        stop_reason,
                        stop_sequence,
                        provenance,
                        error: None,
                    });
                }
            }
        }

        Err(BackendError::failed(
            "backend stream ended without terminal event",
        ))
    }
}

/// The output in the order the stream began each part of it.
#[derive(Default)]
struct CollectedOutput(Vec<Collected>);

enum Collected {
    Text {
        index: usize,
        channel: TextChannel,
        text: String,
    },
    Tool(CollectedToolCall),
    Item(OutputItem),
}

impl CollectedOutput {
    fn push(&mut self, item: OutputItem) {
        self.0.push(Collected::Item(item));
    }

    /// Text continues the text before it, whatever describes that in between.
    fn push_text(&mut self, index: usize, channel: TextChannel, delta: String) {
        let last = self.0.iter_mut().rev().find(|item| {
            !matches!(
                item,
                Collected::Item(OutputItem::Annotation(_) | OutputItem::Logprobs(_))
            )
        });
        match last {
            Some(Collected::Text {
                index: i,
                channel: c,
                text,
            }) if (*i, &*c) == (index, &channel) => text.push_str(&delta),
            _ => self.0.push(Collected::Text {
                index,
                channel,
                text: delta,
            }),
        }
    }

    fn push_logprobs(&mut self, tokens: Vec<crate::TokenLogprob>) {
        match self.0.last_mut() {
            Some(Collected::Item(OutputItem::Logprobs(before))) => before.extend(tokens),
            _ => self.push(OutputItem::Logprobs(tokens)),
        }
    }

    fn start_tool_call(&mut self, start: ToolCallStart) {
        let tool = self.tool_mut(start.index);
        tool.id = start.id;
        tool.name = start.name;
    }

    fn finish(self) -> Vec<OutputItem> {
        self.0
            .into_iter()
            .map(|item| match item {
                Collected::Item(item) => item,
                Collected::Text { channel, text, .. } => OutputItem::Text { text, channel },
                Collected::Tool(tool) => OutputItem::ToolCall {
                    id: tool.id.unwrap_or_default(),
                    name: tool.name,
                    namespace: tool.namespace,
                    incomplete: tool.incomplete,
                    arguments: tool.arguments.unwrap_or_else(|| {
                        serde_json::from_str(&tool.arguments_delta)
                            .unwrap_or(JsonValue::String(tool.arguments_delta))
                    }),
                },
            })
            .collect()
    }

    fn tool_mut(&mut self, index: usize) -> &mut CollectedToolCall {
        let position = self
            .0
            .iter()
            .position(|item| matches!(item, Collected::Tool(tool) if tool.index == index))
            .unwrap_or_else(|| {
                self.0.push(Collected::Tool(CollectedToolCall {
                    index,
                    ..Default::default()
                }));
                self.0.len() - 1
            });
        match &mut self.0[position] {
            Collected::Tool(tool) => tool,
            _ => unreachable!("found by its tool index"),
        }
    }
}

#[derive(Default)]
struct CollectedToolCall {
    index: usize,
    id: Option<String>,
    name: String,
    arguments_delta: String,
    arguments: Option<JsonValue>,
    namespace: Option<String>,
    incomplete: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;
    use serde_json::json;

    #[test]
    fn collect_reconstructs_terminal_execution_result() {
        let stream = BackendStream::new(
            stream::iter([
                Ok(OutputEvent::TextDelta {
                    index: 0,
                    delta: "hel".to_string(),
                    channel: TextChannel::Output,
                }),
                Ok(OutputEvent::TextDelta {
                    index: 0,
                    delta: "lo".to_string(),
                    channel: TextChannel::Output,
                }),
                Ok(OutputEvent::ToolCallStart(ToolCallStart {
                    index: 1,
                    id: Some("call_1".to_string()),
                    name: "lookup".to_string(),
                })),
                Ok(OutputEvent::ToolCallArgumentsDelta(
                    crate::ToolCallArgumentsDelta {
                        index: 1,
                        delta: r#"{"query":"tea"}"#.to_string(),
                    },
                )),
                Ok(OutputEvent::ToolCallEnd(crate::ToolCallEnd {
                    index: 1,
                    arguments: json!({"query": "tea"}),
                    namespace: None,
                    incomplete: false,
                })),
                Ok(OutputEvent::Provenance(hellas_rpc::output::Provenance {
                    call_commitment: Some("signed".to_string()),
                })),
            ])
            .map(|event| event.map(BackendEvent::from))
            .chain(stream::iter([
                Ok(BackendEvent::Provenance(Provenance {
                    transcript: Some("dHJhbnNjcmlwdA==".to_string()),
                    ..Provenance::default()
                })),
                Ok(OutputEvent::Finished {
                    stop_reason: crate::StopReason::EndOfText,
                    usage: Some(crate::Usage {
                        input_tokens: Some(3),
                        output_tokens: Some(2),
                        total_tokens: Some(5),
                        ..Default::default()
                    }),
                }
                .into()),
            ])),
            Some(Provenance {
                commitment: Some("call".to_string()),
                provider: Some("secp256k1:02".to_string()),
                transcript: None,
                transcript_digest: None,
            }),
        );

        let result = futures_executor::block_on(stream.collect()).unwrap();

        assert_eq!(result.stop_reason, crate::StopReason::EndOfText);
        // Each later source replaces only the fields it names.
        assert_eq!(
            result.provenance,
            Some(Provenance {
                commitment: Some("signed".to_string()),
                provider: Some("secp256k1:02".to_string()),
                transcript: Some("dHJhbnNjcmlwdA==".to_string()),
                transcript_digest: None,
            })
        );
        assert_eq!(
            result.output,
            vec![
                OutputItem::Text {
                    text: "hello".to_string(),
                    channel: TextChannel::Output,
                },
                OutputItem::ToolCall {
                    id: "call_1".to_string(),
                    name: "lookup".to_string(),
                    namespace: None,
                    incomplete: false,
                    arguments: json!({"query": "tea"}),
                },
            ]
        );
        assert_eq!(
            result.usage,
            Some(crate::Usage {
                input_tokens: Some(3),
                output_tokens: Some(2),
                total_tokens: Some(5),
                ..Default::default()
            })
        );
    }

    #[test]
    fn collect_returns_failed_result_on_error_event() {
        let stream = BackendStream::new(
            stream::iter([
                Ok(OutputEvent::TextDelta {
                    index: 0,
                    delta: "partial".to_string(),
                    channel: TextChannel::Output,
                }),
                Ok(OutputEvent::Error {
                    message: "provider failed".to_string(),
                    code: Some("upstream_error".to_string()),
                }),
            ])
            .map(|event| event.map(BackendEvent::from)),
            Some(Provenance {
                commitment: Some("call".to_string()),
                ..Provenance::default()
            }),
        );

        let result = futures_executor::block_on(stream.collect()).unwrap();

        assert_eq!(result.stop_reason, crate::StopReason::Cancelled);
        assert_eq!(
            result.error,
            Some(ExecutionErrorInfo {
                message: "provider failed".to_string(),
                code: Some("upstream_error".to_string()),
            })
        );
        assert_eq!(
            result.output,
            vec![OutputItem::Text {
                text: "partial".to_string(),
                channel: TextChannel::Output,
            }]
        );
        assert_eq!(
            result.provenance,
            Some(Provenance {
                commitment: Some("call".to_string()),
                ..Provenance::default()
            })
        );
    }
}

#[derive(Clone, Copy, Debug, Error)]
pub enum PaymentRequired {
    #[error("paid channel has insufficient available capacity for this job")]
    ChannelCapacity,
    #[error("buyer has insufficient available funds to open a paid channel")]
    BuyerFunds,
}

#[derive(Debug, Error)]
pub enum BackendError {
    #[error(transparent)]
    PaymentRequired(#[from] PaymentRequired),
    #[error("backend rejected request: {0}")]
    Rejected(String),
    #[error("backend access denied: {0}")]
    Denied(String),
    #[error("backend allowance exhausted: {0}")]
    Quota(String),
    #[error("backend busy: {0}")]
    Busy(String),
    #[error("backend conflict: {0}")]
    Conflict(String),
    #[error("backend timed out: {0}")]
    Timeout(String),
    #[error("the peer does not support this method because it runs an incompatible Hellas release")]
    IncompatiblePeer,
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    #[error("backend failed: {0}")]
    Failed(String),
    /// The model's output cannot be rendered as the request asks, such as an
    /// undecodable tool call. Execution is deterministic, so the same request
    /// fails the same way again.
    #[error("unusable model output: {0}")]
    Output(String),
    /// The response reached the response cap the caller signed. Its
    /// delivered prefix is the paid output; retrying pays again.
    #[error("{0}")]
    Cut(String),
}

impl BackendError {
    pub fn rejected(message: impl Into<String>) -> Self {
        Self::Rejected(message.into())
    }

    pub fn failed(message: impl Into<String>) -> Self {
        Self::Failed(message.into())
    }
}
