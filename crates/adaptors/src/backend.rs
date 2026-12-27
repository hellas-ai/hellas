use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

use futures_core::Stream;
use futures_util::StreamExt;
use serde_json::Value as JsonValue;
use thiserror::Error;

use crate::execution::merge_provenance;
use crate::{
    ExecutionErrorInfo, ExecutionRequest, ExecutionResult, OutputEvent, OutputItem, Provenance,
    RawRequest, ReasoningItem, StructuredDelta, TextChannel, ToolCallStart,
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
                    output.push(OutputItem::ProviderItem(item))
                }
                OutputEvent::ProviderItem(_) => {}
                OutputEvent::TextPart { index, part } => output.cursor = (index, part),
                OutputEvent::TextAnnotation(annotation) => {
                    output.answer().annotations.push(annotation)
                }
                OutputEvent::ReasoningItem(item) => output.reasoning(item),
                OutputEvent::Logprobs(tokens) => output.logprobs(tokens),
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
struct CollectedOutput {
    items: Vec<Collected>,
    /// Where each tool call is, by its index.
    tools: HashMap<usize, usize>,
    /// The item and part that text and what describes it belong to.
    cursor: (usize, usize),
    /// Where the answer text of each part is.
    answers: HashMap<(usize, usize), usize>,
    /// Where the last reasoning text of each item is.
    reasonings: HashMap<usize, usize>,
    /// Log probabilities of answer text still to come.
    pending: Vec<crate::TokenLogprob>,
}

enum Collected {
    Text(CollectedText),
    Tool(CollectedToolCall),
    Item(OutputItem),
}

impl CollectedOutput {
    fn push(&mut self, item: OutputItem) {
        self.items.push(Collected::Item(item));
    }

    /// Text continues the text just before it if that is of the same part.
    fn push_text(&mut self, index: usize, channel: TextChannel, delta: String) {
        if self.cursor.0 != index {
            self.cursor = (index, 0);
        }
        let logprobs = match channel {
            TextChannel::Output => std::mem::take(&mut self.pending),
            _ => Vec::new(),
        };
        let text = match self.items.last_mut() {
            Some(Collected::Text(text)) if text.part == self.cursor && text.channel == channel => {
                text
            }
            _ => self.begin_text(channel),
        };
        text.text.push_str(&delta);
        text.logprobs.extend(logprobs);
    }

    fn begin_text(&mut self, channel: TextChannel) -> &mut CollectedText {
        match channel {
            TextChannel::Output => {
                self.answers.insert(self.cursor, self.items.len());
            }
            TextChannel::Reasoning => {
                self.reasonings.insert(self.cursor.0, self.items.len());
            }
            TextChannel::Refusal => {}
        }
        self.items.push(Collected::Text(CollectedText {
            part: self.cursor,
            channel,
            text: String::new(),
            logprobs: Vec::new(),
            annotations: Vec::new(),
            item: None,
        }));
        match self.items.last_mut() {
            Some(Collected::Text(text)) => text,
            _ => unreachable!("just pushed"),
        }
    }

    /// A Responses reasoning item goes with its own text, which other output
    /// may have followed by now.
    fn reasoning(&mut self, item: ReasoningItem) {
        if let ReasoningItem::Responses(_) = &item
            && let Some(position) = self.reasonings.get(&self.cursor.0)
            && let Collected::Text(text) = &mut self.items[*position]
            && text.item.is_none()
        {
            text.item = Some(item);
        } else {
            self.push(OutputItem::Reasoning(item));
        }
    }

    /// The answer text of the current part.
    fn answer(&mut self) -> &mut CollectedText {
        let Some(position) = self.answers.get(&self.cursor).copied() else {
            return self.begin_text(TextChannel::Output);
        };
        match &mut self.items[position] {
            Collected::Text(text) => text,
            _ => unreachable!("found as a text"),
        }
    }

    fn logprobs(&mut self, tokens: Vec<crate::TokenLogprob>) {
        match self.answers.contains_key(&self.cursor) {
            true => self.answer().logprobs.extend(tokens),
            false => self.pending.extend(tokens),
        }
    }

    fn start_tool_call(&mut self, start: ToolCallStart) {
        let tool = self.tool_mut(start.index);
        tool.id = start.id;
        tool.name = start.name;
    }

    fn finish(self) -> Vec<OutputItem> {
        let mut output = Vec::new();
        // The item of the text just before, and whether that is reasoning.
        let mut before = None;
        for item in self.items {
            let item = match item {
                Collected::Item(item) => item,
                Collected::Text(text) => {
                    let of = (text.part.0, text.channel == TextChannel::Reasoning);
                    if before.replace(of) == Some(of) {
                        output.push(OutputItem::SameItem);
                    }
                    output.push(OutputItem::Text {
                        text: text.text,
                        channel: text.channel,
                    });
                    output.extend(text.annotations.into_iter().map(OutputItem::Annotation));
                    if !text.logprobs.is_empty() {
                        output.push(OutputItem::Logprobs(text.logprobs));
                    }
                    if let Some(item) = text.item {
                        output.push(OutputItem::Reasoning(item));
                        before = None;
                    }
                    continue;
                }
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
            };
            before = None;
            output.push(item);
        }
        output
    }

    fn tool_mut(&mut self, index: usize) -> &mut CollectedToolCall {
        let items = &mut self.items;
        let position = *self.tools.entry(index).or_insert_with(|| {
            items.push(Collected::Tool(CollectedToolCall::default()));
            items.len() - 1
        });
        match &mut self.items[position] {
            Collected::Tool(tool) => tool,
            _ => unreachable!("found by its tool index"),
        }
    }
}

/// The text of one part, and what describes it.
struct CollectedText {
    part: (usize, usize),
    channel: TextChannel,
    text: String,
    logprobs: Vec<crate::TokenLogprob>,
    annotations: Vec<JsonValue>,
    /// The whole reasoning item that this text ends.
    item: Option<ReasoningItem>,
}

#[derive(Default)]
struct CollectedToolCall {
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
