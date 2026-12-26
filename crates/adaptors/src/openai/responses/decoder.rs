//! The OpenAI Responses stream decoder: vendor SSE bytes in, standard output
//! events out. The buyer runs it on the seller's signed vendor bytes.

use crate::seller::{StreamDecoder, consistent_usage};
use crate::{
    AdaptorError, AdaptorResult, OutputEvent, ProviderItem, ReasoningItem, SseDecoder, StopReason,
    TextChannel, ToolCallArgumentsDelta, ToolCallEnd, ToolCallStart, Usage,
};
use serde::Deserialize;
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;

/// The Responses stream events the decoder reads: streamed text, function
/// calls, the `done` events that repeat them whole, text annotations and the
/// terminal. Any other output item, such as a built-in tool call, is carried
/// whole with its own events. Every other event type, and every field not
/// named here, is ignored, so the vendor can add events and fields without
/// breaking the stream.
#[derive(Deserialize)]
#[serde(tag = "type")]
enum StreamEvent {
    #[serde(rename = "response.output_text.delta")]
    TextDelta {
        output_index: usize,
        #[serde(default)]
        content_index: usize,
        delta: String,
        #[serde(default)]
        logprobs: Vec<JsonValue>,
    },
    #[serde(rename = "response.output_text.done")]
    TextDone {
        output_index: usize,
        #[serde(default)]
        content_index: usize,
        text: String,
    },
    #[serde(rename = "response.refusal.delta")]
    RefusalDelta {
        output_index: usize,
        #[serde(default)]
        content_index: usize,
        delta: String,
    },
    #[serde(rename = "response.refusal.done")]
    RefusalDone {
        output_index: usize,
        #[serde(default)]
        content_index: usize,
        refusal: String,
    },
    #[serde(rename = "response.reasoning_summary_text.delta")]
    ReasoningDelta {
        output_index: usize,
        #[serde(default)]
        summary_index: usize,
        delta: String,
    },
    #[serde(rename = "response.reasoning_summary_text.done")]
    ReasoningDone {
        output_index: usize,
        #[serde(default)]
        summary_index: usize,
        text: String,
    },
    #[serde(rename = "response.output_item.added")]
    ItemAdded {
        output_index: usize,
        item: JsonValue,
    },
    #[serde(rename = "response.function_call_arguments.delta")]
    ArgumentsDelta { output_index: usize, delta: String },
    #[serde(rename = "response.function_call_arguments.done")]
    ArgumentsDone {
        output_index: usize,
        arguments: String,
    },
    #[serde(rename = "response.output_item.done")]
    ItemDone {
        output_index: usize,
        item: JsonValue,
    },
    #[serde(rename = "response.output_text.annotation.added")]
    Annotation { annotation: JsonValue },
    #[serde(rename = "response.completed")]
    Completed { response: TerminalResponse },
    #[serde(rename = "response.incomplete")]
    Incomplete { response: TerminalResponse },
    #[serde(rename = "response.failed")]
    Failed {},
    #[serde(rename = "error")]
    Error {},
    #[serde(other)]
    Ignored,
}

#[derive(Deserialize)]
#[serde(tag = "type")]
enum OutputItem {
    #[serde(rename = "message")]
    Message {
        #[serde(default)]
        content: Vec<TextPart>,
    },
    #[serde(rename = "reasoning")]
    Reasoning {
        id: Option<String>,
        #[serde(default)]
        summary: Vec<TextPart>,
        encrypted_content: Option<String>,
    },
    #[serde(rename = "function_call")]
    FunctionCall {
        call_id: String,
        name: String,
        #[serde(default)]
        arguments: String,
        namespace: Option<String>,
        status: Option<String>,
    },
    #[serde(other)]
    Other,
}

/// A text part of a message (`output_text`, `refusal`) or of a reasoning
/// summary (`summary_text`). Other parts carry nothing the projection emits.
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TextPart {
    #[serde(rename = "output_text")]
    Output { text: String },
    #[serde(rename = "refusal")]
    Refusal { refusal: String },
    #[serde(rename = "summary_text")]
    Summary { text: String },
    #[serde(other)]
    Ignored,
}

#[derive(Deserialize)]
struct TerminalResponse {
    usage: Option<VendorUsage>,
    incomplete_details: Option<IncompleteDetails>,
    output: Option<Vec<JsonValue>>,
}

/// The vendor reports cached input inside `input_tokens`, with the cached
/// share as a detail.
#[derive(Deserialize)]
struct VendorUsage {
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    total_tokens: Option<u64>,
    input_tokens_details: Option<InputTokensDetails>,
}

#[derive(Deserialize)]
struct InputTokensDetails {
    cached_tokens: Option<u64>,
    cache_write_tokens: Option<u64>,
}

#[derive(Deserialize)]
struct IncompleteDetails {
    reason: Option<String>,
}

#[derive(Default)]
struct FunctionCall {
    index: usize,
    id: String,
    /// The arguments the deltas gave.
    streamed: String,
    /// How much of `streamed` the recipient has.
    sent: usize,
    /// The arguments their own `done` event gave.
    done: String,
    namespace: Option<String>,
    ended: bool,
    /// Ended, with all its arguments.
    complete: bool,
}

/// Which of an output item's texts a part belongs to.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Text {
    Output,
    Refusal,
    Summary,
}

impl Text {
    fn channel(self) -> TextChannel {
        match self {
            Text::Output => TextChannel::Output,
            Text::Refusal => TextChannel::Refusal,
            Text::Summary => TextChannel::Reasoning,
        }
    }
}

/// Decodes an OpenAI Responses event stream into the standard output events.
/// It is strict about how the stream ends (a completed terminal, or an
/// incomplete terminal for the output cap, either with usage) and lenient
/// about everything else.
#[derive(Default)]
pub(crate) struct ResponsesDecoder {
    sse: SseDecoder,
    /// The text delivered of each output item, by its part's index.
    text: BTreeMap<(usize, Text), BTreeMap<usize, String>>,
    /// Function calls by output index.
    calls: BTreeMap<usize, FunctionCall>,
    /// Output items carried whole: id and item type.
    carried: BTreeMap<String, String>,
    /// Whether the stream itself delivered any output.
    delivered: bool,
    terminal: Option<OutputEvent>,
}

impl StreamDecoder for ResponsesDecoder {
    fn sse(&mut self) -> &mut SseDecoder {
        &mut self.sse
    }

    fn frame(
        &mut self,
        frame: Option<JsonValue>,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        let Some(value) = frame else { return Ok(()) };
        let event = StreamEvent::deserialize(&value)
            .map_err(|_| AdaptorError::invalid_response("malformed Responses stream event"))?;
        if self.terminal.is_some() && !matches!(event, StreamEvent::Ignored) {
            return Err(AdaptorError::invalid_response(
                "Responses stream continued after its terminal",
            ));
        }
        let before = events.len();
        self.event(event, value, events)?;
        self.delivered |= events.len() > before;
        Ok(())
    }

    fn end(&mut self, events: &mut Vec<OutputEvent>) -> AdaptorResult<()> {
        events.push(self.terminal.take().ok_or_else(|| {
            AdaptorError::invalid_response("Responses stream ended without a terminal")
        })?);
        Ok(())
    }
}

impl ResponsesDecoder {
    fn event(
        &mut self,
        event: StreamEvent,
        value: JsonValue,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        match event {
            StreamEvent::TextDelta {
                output_index,
                content_index,
                delta,
                logprobs,
            } => {
                self.deliver(output_index, Text::Output, content_index, delta, events);
                if !logprobs.is_empty() {
                    events.push(OutputEvent::Logprobs(super::super::parse_logprobs(
                        &logprobs,
                    )));
                }
            }
            StreamEvent::RefusalDelta {
                output_index,
                content_index,
                delta,
            } => self.deliver(output_index, Text::Refusal, content_index, delta, events),
            StreamEvent::ReasoningDelta {
                output_index,
                summary_index,
                delta,
            } => self.deliver(output_index, Text::Summary, summary_index, delta, events),
            StreamEvent::TextDone {
                output_index,
                content_index,
                text,
            } => self.part_done(output_index, Text::Output, content_index, &text, events),
            StreamEvent::RefusalDone {
                output_index,
                content_index,
                refusal,
            } => self.part_done(output_index, Text::Refusal, content_index, &refusal, events),
            StreamEvent::ReasoningDone {
                output_index,
                summary_index,
                text,
            } => self.part_done(output_index, Text::Summary, summary_index, &text, events),
            StreamEvent::ItemAdded { output_index, item } => match parse_item(&item)? {
                OutputItem::FunctionCall {
                    call_id,
                    name,
                    namespace,
                    ..
                } => self.start_call(output_index, call_id, name, namespace, events),
                // The recipient's item gets the id its own `done` will name.
                OutputItem::Reasoning { id: Some(_), .. } => {
                    events.push(OutputEvent::ProviderItem(ProviderItem::Added(item)));
                }
                OutputItem::Reasoning { .. } | OutputItem::Message { .. } => {}
                OutputItem::Other => self.carry(item, ProviderItem::Added, events),
            },
            StreamEvent::ArgumentsDelta {
                output_index,
                delta,
            } => {
                let call = self.calls.get_mut(&output_index).ok_or_else(|| {
                    AdaptorError::invalid_response("function arguments for an unknown call")
                })?;
                call.streamed.push_str(&delta);
                // `{}` alone may be a placeholder for arguments that only a
                // `done` event gives, so it waits for what follows it.
                if call.streamed != "{}" {
                    let unsent = call.streamed[call.sent..].to_owned();
                    call.send(&unsent, events);
                }
            }
            StreamEvent::ArgumentsDone {
                output_index,
                arguments,
            } => {
                if let Some(call) = self.calls.get_mut(&output_index) {
                    call.done = arguments;
                }
            }
            StreamEvent::ItemDone { output_index, item } => {
                self.item_done(output_index, item, events)?
            }
            StreamEvent::Annotation { annotation } => {
                events.push(OutputEvent::TextAnnotation(annotation))
            }
            StreamEvent::Completed { response } => self.finish_with(response, None, events)?,
            StreamEvent::Incomplete { response } => {
                let reason = response
                    .incomplete_details
                    .as_ref()
                    .and_then(|details| details.reason.as_deref());
                // The vendor reports usage for an incomplete response, and what
                // it processed is charged whatever the reason.
                let stop_reason = match reason {
                    Some("max_output_tokens") => StopReason::MaxOutputTokens,
                    Some("content_filter") => StopReason::ContentFilter,
                    _ => {
                        return Err(AdaptorError::invalid_response(
                            "Responses stream is incomplete for an unknown reason",
                        ));
                    }
                };
                self.finish_with(response, Some(stop_reason), events)?
            }
            StreamEvent::Failed {} | StreamEvent::Error {} => {
                return Err(AdaptorError::invalid_response("upstream Responses failure"));
            }
            StreamEvent::Ignored if self.carries(&value) => {
                let mut event = value;
                if let Some(object) = event.as_object_mut() {
                    object.remove("sequence_number");
                }
                events.push(OutputEvent::ProviderItem(ProviderItem::Event(event)));
            }
            StreamEvent::Ignored => {
                tracing::debug!(
                    event_type = value.get("type").and_then(JsonValue::as_str),
                    "ignoring unknown Responses stream event"
                );
            }
        }
        Ok(())
    }

    /// Whether `event` is a carried item's own (`response.<item type>.*`).
    fn carries(&self, event: &JsonValue) -> bool {
        event["item_id"]
            .as_str()
            .and_then(|id| self.carried.get(id))
            .zip(event["type"].as_str())
            .and_then(|(kind, event)| {
                event
                    .strip_prefix("response.")?
                    .strip_prefix(kind.as_str())?
                    .strip_prefix('.')
            })
            .is_some_and(|phase| {
                !phase.is_empty()
                    && phase
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'.')
            })
    }

    /// An output item the projection does not decompose, as the provider sent it.
    fn carry(
        &mut self,
        item: JsonValue,
        phase: fn(JsonValue) -> ProviderItem,
        events: &mut Vec<OutputEvent>,
    ) {
        // The item type names the recipient's events, so it is bounded like them.
        let Some(kind) = item["type"].as_str().filter(|kind| {
            (1..=64).contains(&kind.len())
                && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        }) else {
            return;
        };
        if let Some(id) = item["id"].as_str() {
            self.carried.insert(id.to_owned(), kind.to_owned());
        }
        events.push(OutputEvent::ProviderItem(phase(item)));
    }

    fn deliver(
        &mut self,
        item: usize,
        text: Text,
        part: usize,
        delta: String,
        events: &mut Vec<OutputEvent>,
    ) {
        if delta.is_empty() {
            return;
        }
        let delivered = self.text.entry((item, text)).or_default();
        delivered.entry(part).or_default().push_str(&delta);
        events.push(OutputEvent::TextDelta {
            index: item,
            delta,
            channel: text.channel(),
        });
    }

    /// A part's whole text, of which the deltas may have given all or some.
    fn part_done(
        &mut self,
        item: usize,
        text: Text,
        part: usize,
        whole: &str,
        events: &mut Vec<OutputEvent>,
    ) {
        let sent = self.text.get(&(item, text)).and_then(|t| t.get(&part));
        let rest = undelivered(sent.map_or("", String::as_str), whole);
        self.deliver(item, text, part, rest, events);
    }

    fn start_call(
        &mut self,
        output_index: usize,
        id: String,
        name: String,
        namespace: Option<String>,
        events: &mut Vec<OutputEvent>,
    ) {
        let index = self.calls.len();
        let call = self.calls.entry(output_index).or_insert_with(|| {
            events.push(OutputEvent::ToolCallStart(ToolCallStart {
                index,
                id: Some(id.clone()),
                name,
            }));
            FunctionCall {
                index,
                id,
                ..Default::default()
            }
        });
        // A vendor may name the namespace when it adds the item, or only when
        // the item is done.
        if let Some(namespace) = namespace.filter(|namespace| !namespace.is_empty()) {
            call.namespace = Some(namespace);
        }
    }

    fn item_done(
        &mut self,
        output_index: usize,
        raw: JsonValue,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        let (parts, replayable) = match parse_item(&raw)? {
            OutputItem::Message { content } => (content, false),
            OutputItem::Reasoning {
                summary,
                encrypted_content,
                ..
            } => (summary, encrypted_content.is_some()),
            OutputItem::FunctionCall {
                call_id,
                name,
                arguments,
                namespace,
                status,
            } => {
                self.start_call(output_index, call_id, name, namespace, events);
                let call = self
                    .calls
                    .get_mut(&output_index)
                    .expect("start_call registered the call");
                return call.end(&arguments, status.as_deref() == Some("incomplete"), events);
            }
            OutputItem::Other => {
                self.carry(raw, ProviderItem::Done, events);
                return Ok(());
            }
        };
        for text in [Text::Output, Text::Refusal, Text::Summary] {
            let whole: String = parts
                .iter()
                .filter_map(|part| match (part, text) {
                    (TextPart::Output { text }, Text::Output)
                    | (TextPart::Refusal { refusal: text }, Text::Refusal)
                    | (TextPart::Summary { text }, Text::Summary) => Some(text.as_str()),
                    _ => None,
                })
                .collect();
            let sent: String = self
                .text
                .get(&(output_index, text))
                .into_iter()
                .flat_map(BTreeMap::values)
                .map(String::as_str)
                .collect();
            let rest = undelivered(&sent, &whole);
            self.deliver(output_index, text, parts.len(), rest, events);
        }
        // An item the client can send back on a later turn goes to it whole.
        if replayable {
            events.push(OutputEvent::ReasoningItem(ReasoningItem::Responses(raw)));
        }
        Ok(())
    }

    /// The terminal, `cut` for the reason it is incomplete, if it is.
    fn finish_with(
        &mut self,
        response: TerminalResponse,
        cut: Option<StopReason>,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        let usage = response
            .usage
            .filter(|usage| usage.output_tokens.is_some())
            .map(|usage| {
                let details = usage.input_tokens_details;
                consistent_usage(Usage {
                    input_tokens: usage.input_tokens,
                    output_tokens: usage.output_tokens,
                    total_tokens: usage.total_tokens,
                    cached_input_tokens: details.as_ref().and_then(|d| d.cached_tokens),
                    cache_write_input_tokens: details.and_then(|d| d.cache_write_tokens),
                })
            })
            .ok_or_else(|| {
                AdaptorError::invalid_response("Responses terminal has no output token usage")
            })?;
        // The terminal repeats the output, which matters only for a stream
        // that delivered none and for a call no other event ended.
        for (index, item) in response.output.unwrap_or_default().into_iter().enumerate() {
            let open = self
                .calls
                .get(&index)
                .is_some_and(|call| !call.ended && item["call_id"] == call.id.as_str());
            if open || !self.delivered {
                self.item_done(index, item, events)?;
            }
        }
        for call in self.calls.values_mut() {
            call.end("", cut.is_some(), events)?;
        }
        let refused = self.text.keys().any(|(_, text)| *text == Text::Refusal);
        let called = self.calls.values().any(|call| call.complete);
        self.terminal = Some(OutputEvent::Finished {
            stop_reason: match cut {
                Some(stop) => stop,
                None if called => StopReason::ToolCall,
                None if refused => StopReason::ContentFilter,
                None => StopReason::EndOfText,
            },
            usage: Some(usage),
        });
        Ok(())
    }
}

impl FunctionCall {
    fn send(&mut self, delta: &str, events: &mut Vec<OutputEvent>) {
        if !delta.is_empty() {
            self.sent += delta.len();
            events.push(OutputEvent::ToolCallArgumentsDelta(
                ToolCallArgumentsDelta {
                    index: self.index,
                    delta: delta.into(),
                },
            ));
        }
    }

    /// End the call with the arguments the vendor gave in its item, in their
    /// own event or as deltas. Some vendors leave one of them empty or `{}`.
    fn end(
        &mut self,
        item: &str,
        incomplete: bool,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        if std::mem::replace(&mut self.ended, true) {
            return Ok(());
        }
        let given = [item, &self.done, &self.streamed];
        let whole = given
            .into_iter()
            .find(|text| !matches!(*text, "" | "{}"))
            .or_else(|| given.into_iter().find(|text| !text.is_empty()))
            .unwrap_or(if incomplete { "" } else { "{}" })
            .to_owned();
        let sent = self.streamed[..self.sent].to_owned();
        let arguments = if let Some(rest) = whole.strip_prefix(&sent) {
            self.send(rest, events);
            whole
        } else if parse_arguments(&whole) == parse_arguments(&sent)
            || incomplete && sent.starts_with(&whole)
        {
            sent
        } else {
            return Err(AdaptorError::invalid_response(
                "function arguments differ from those already streamed",
            ));
        };
        self.complete = !incomplete;
        events.push(OutputEvent::ToolCallEnd(ToolCallEnd {
            index: self.index,
            arguments: parse_arguments(&arguments),
            namespace: self.namespace.clone(),
            incomplete,
        }));
        Ok(())
    }
}

fn parse_item(item: &JsonValue) -> AdaptorResult<OutputItem> {
    OutputItem::deserialize(item)
        .map_err(|_| AdaptorError::invalid_response("malformed Responses output item"))
}

/// The part of `whole` after what was `sent`. The recipient keeps text it
/// already has, so a vendor that restates it differently is not repeated.
fn undelivered(sent: &str, whole: &str) -> String {
    whole.strip_prefix(sent).map_or_else(
        || {
            if !whole.is_empty() {
                tracing::warn!("Responses text differs from the text already streamed");
            }
            String::new()
        },
        str::to_owned,
    )
}

fn parse_arguments(arguments: &str) -> JsonValue {
    serde_json::from_str(arguments).unwrap_or_else(|_| JsonValue::String(arguments.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEST_MODEL: &str = "gpt-5.5-codex";

    fn message_item(id: &str, status: &str, text: Option<&str>) -> JsonValue {
        let content = text
            .map(|text| {
                vec![json!({
                    "type": "output_text",
                    "text": text,
                    "annotations": [],
                })]
            })
            .unwrap_or_default();
        json!({
            "type": "message",
            "id": id,
            "status": status,
            "role": "assistant",
            "content": content,
        })
    }

    fn base_events() -> Vec<JsonValue> {
        vec![
            json!({
                "type": "response.created",
                "response": {
                    "id": "resp_1",
                    "object": "response",
                    "status": "in_progress",
                    "model": TEST_MODEL,
                    "output": [],
                },
            }),
            json!({
                "type": "response.output_item.added",
                "output_index": 0,
                "item": message_item("msg_1", "in_progress", None),
            }),
            json!({
                "type": "response.content_part.added",
                "item_id": "msg_1",
                "output_index": 0,
                "content_index": 0,
                "part": {"type": "output_text", "text": "", "annotations": []},
            }),
            json!({
                "type": "response.output_text.delta",
                "item_id": "msg_1",
                "output_index": 0,
                "content_index": 0,
                "delta": "hel",
            }),
            json!({
                "type": "response.output_text.delta",
                "item_id": "msg_1",
                "output_index": 0,
                "content_index": 0,
                "delta": "lo",
            }),
            json!({
                "type": "response.output_text.done",
                "item_id": "msg_1",
                "output_index": 0,
                "content_index": 0,
                "text": "hello",
            }),
            json!({
                "type": "response.content_part.done",
                "item_id": "msg_1",
                "output_index": 0,
                "content_index": 0,
                "part": {"type": "output_text", "text": "hello", "annotations": []},
            }),
            json!({
                "type": "response.output_item.done",
                "output_index": 0,
                "item": message_item("msg_1", "completed", Some("hello")),
            }),
            json!({
                "type": "response.completed",
                "response": {
                    "id": "resp_1",
                    "object": "response",
                    "status": "completed",
                    "model": TEST_MODEL,
                    "output": [message_item("msg_1", "completed", Some("hello"))],
                    "usage": {
                        "input_tokens": 1,
                        "output_tokens": 2,
                        "total_tokens": 3,
                    },
                },
            }),
        ]
    }

    fn sse(events: &[JsonValue]) -> Vec<u8> {
        let mut bytes = String::new();
        for event in events {
            let event_type = event["type"].as_str().expect("test event type");
            bytes.push_str("event: ");
            bytes.push_str(event_type);
            bytes.push('\n');
            bytes.push_str("data: ");
            bytes.push_str(&serde_json::to_string(event).unwrap());
            bytes.push_str("\n\n");
        }
        bytes.into_bytes()
    }

    fn project_all(chunks: &[&[u8]]) -> Result<Vec<OutputEvent>, AdaptorError> {
        let mut decoder = ResponsesDecoder::default();
        let mut projected = Vec::new();
        for chunk in chunks {
            projected.extend(decoder.push(chunk)?);
        }
        projected.extend(decoder.finish()?);
        Ok(projected)
    }

    fn project_events(events: &[JsonValue]) -> Result<Vec<OutputEvent>, AdaptorError> {
        project_all(&[&sse(events)])
    }

    fn incomplete(mut events: Vec<JsonValue>, reason: &str) -> Vec<JsonValue> {
        let terminal = events.last_mut().unwrap();
        terminal["type"] = json!("response.incomplete");
        terminal["response"]["status"] = json!("incomplete");
        terminal["response"]["incomplete_details"] = json!({"reason": reason});
        events
    }

    fn assert_bounded_projector_failure(error: AdaptorError) -> String {
        const PREFIX: &str = "invalid wire response: ";
        let rendered = error.to_string();
        let diagnostic = rendered
            .strip_prefix(PREFIX)
            .unwrap_or_else(|| panic!("unexpected Fetch adaptor error: {rendered}"));
        assert!(
            diagnostic.len() <= 512,
            "{}-byte diagnostic exceeded the {}-byte limit: {diagnostic}",
            diagnostic.len(),
            512,
        );
        rendered
    }

    #[test]
    fn projection_is_independent_of_sse_chunk_boundaries() {
        let bytes = sse(&base_events());
        let split = [&bytes[..17], &bytes[17..103], &bytes[103..]];

        let projected = project_all(&[&bytes]).unwrap();

        assert_eq!(projected, project_all(&split).unwrap());
        assert_eq!(projected.len(), 3);
        assert!(matches!(projected[0], OutputEvent::TextDelta { .. }));
        assert!(matches!(projected[1], OutputEvent::TextDelta { .. }));
        assert!(matches!(projected[2], OutputEvent::Finished { .. }));
    }

    #[test]
    fn projection_ignores_what_the_result_does_not_depend_on() {
        let expected = project_events(&base_events()).unwrap();
        let unknown_event = {
            let mut events = base_events();
            events.insert(
                1,
                json!({"type": "response.metadata", "metadata": {"x": 1}}),
            );
            events
        };
        let unknown_field = {
            let mut events = base_events();
            for event in &mut events {
                event["safety_buffering"] = json!(false);
            }
            events[0]["response"]["input_transformations"] = json!([]);
            events[8]["response"]["usage"]["output_tokens_details"] =
                json!({"reasoning_tokens": 0});
            events
        };
        let missing_optional_field = {
            let mut events = base_events();
            for event in &mut events {
                let event = event.as_object_mut().unwrap();
                event.remove("item_id");
                event.remove("content_index");
            }
            for index in [0, 8] {
                let response = events[index]["response"].as_object_mut().unwrap();
                for field in ["id", "object", "model", "output"] {
                    response.remove(field);
                }
            }
            events[1]["item"].as_object_mut().unwrap().remove("id");
            events[7]["item"].as_object_mut().unwrap().remove("id");
            events
        };
        for (label, events) in [
            ("unknown event", unknown_event),
            ("unknown field", unknown_field),
            ("missing optional field", missing_optional_field),
        ] {
            let projected =
                project_events(&events).unwrap_or_else(|error| panic!("{label}: {error}"));
            assert_eq!(projected, expected, "{label}");
        }
    }

    #[test]
    fn projection_fails_unless_the_stream_reaches_a_terminal_with_usage() {
        // Vendor failure text never reaches the diagnostic.
        let hostile = format!("secret\n{}", "🧨".repeat(1_024));
        let no_terminal = {
            let mut events = base_events();
            events.pop();
            events
        };
        let failed = {
            let mut events = base_events();
            let terminal = events.last_mut().unwrap();
            terminal["type"] = json!("response.failed");
            terminal["response"]["error"] = json!({"message": hostile});
            events
        };
        let error = {
            let mut events = base_events();
            *events.last_mut().unwrap() = json!({"type": "error", "message": hostile});
            events
        };
        let missing_usage = {
            let mut events = base_events();
            events[8]["response"]
                .as_object_mut()
                .unwrap()
                .remove("usage");
            events
        };
        let missing_output_tokens = {
            let mut events = base_events();
            events[8]["response"]["usage"]
                .as_object_mut()
                .unwrap()
                .remove("output_tokens");
            events
        };
        let continued = {
            let mut events = base_events();
            events.push(events[8].clone());
            events
        };
        for (label, events, expected) in [
            ("no terminal", no_terminal, "ended without a terminal"),
            ("failed terminal", failed, "upstream Responses failure"),
            ("error event", error, "upstream Responses failure"),
            (
                "incomplete for an unknown reason",
                incomplete(base_events(), &hostile),
                "unknown reason",
            ),
            ("missing usage", missing_usage, "no output token usage"),
            (
                "missing output tokens",
                missing_output_tokens,
                "no output token usage",
            ),
            (
                "terminal repeated",
                continued,
                "continued after its terminal",
            ),
        ] {
            let error = assert_bounded_projector_failure(project_events(&events).unwrap_err());
            assert!(error.contains(expected), "{label}: {error}");
            assert!(!error.contains("secret"), "{label}: {error}");
        }
    }

    #[test]
    fn a_content_filtered_response_keeps_its_usage() {
        let projected = project_events(&incomplete(base_events(), "content_filter")).unwrap();
        assert!(matches!(
            projected.last(),
            Some(OutputEvent::Finished {
                stop_reason: StopReason::ContentFilter,
                usage: Some(Usage {
                    input_tokens: Some(1),
                    ..
                }),
            })
        ));
    }

    #[test]
    fn incomplete_at_the_output_cap_keeps_usage_over_the_requested_bound() {
        let mut events = incomplete(base_events(), "max_output_tokens");
        events[8]["response"]["usage"]["output_tokens"] = json!(9);
        let projected = project_events(&events).unwrap();
        let Some(OutputEvent::Finished { stop_reason, usage }) = projected.last() else {
            panic!("terminal");
        };
        assert_eq!(*stop_reason, StopReason::MaxOutputTokens);
        assert_eq!(usage.unwrap().output_tokens, Some(9));
    }

    #[test]
    fn reasoning_and_function_calls_are_projected() {
        let reasoning = |text: &str| {
            json!({"type": "reasoning", "id": "reason_1", "status": "completed",
                "summary": [{"type": "summary_text", "text": text}]})
        };
        let function = |arguments: &str| {
            json!({"type": "function_call", "id": "item_call_1", "call_id": "call_1",
                "name": "lookup", "arguments": arguments, "status": "completed"})
        };
        let events = vec![
            json!({"type":"response.created","response":{"id":"resp_1","status":"in_progress","model":TEST_MODEL,"output":[]}}),
            json!({"type":"response.output_item.added","output_index":0,"item":reasoning("")}),
            json!({"type":"response.reasoning_summary_text.delta","item_id":"reason_1","output_index":0,"summary_index":0,"delta":"think"}),
            json!({"type":"response.output_item.done","output_index":0,"item":reasoning("think")}),
            json!({"type":"response.output_item.added","output_index":1,"item":function("")}),
            json!({"type":"response.function_call_arguments.delta","item_id":"item_call_1","output_index":1,"delta":"{\"x\":"}),
            json!({"type":"response.function_call_arguments.delta","item_id":"item_call_1","output_index":1,"delta":"1}"}),
            json!({"type":"response.function_call_arguments.done","item_id":"item_call_1","output_index":1,"arguments":"{\"x\":1}"}),
            json!({"type":"response.output_item.done","output_index":1,"item":function("{\"x\":1}")}),
            json!({"type":"response.completed","response":{"id":"resp_1","status":"completed","usage":{"input_tokens":1,"output_tokens":2,"total_tokens":3}}}),
        ];

        let projected = project_events(&events).unwrap();
        assert_eq!(
            projected[..projected.len() - 1],
            vec![
                OutputEvent::ProviderItem(ProviderItem::Added(reasoning(""))),
                OutputEvent::TextDelta {
                    index: 0,
                    delta: "think".into(),
                    channel: TextChannel::Reasoning,
                },
                OutputEvent::ToolCallStart(ToolCallStart {
                    index: 0,
                    id: Some("call_1".into()),
                    name: "lookup".into(),
                }),
                OutputEvent::ToolCallArgumentsDelta(ToolCallArgumentsDelta {
                    index: 0,
                    delta: "{\"x\":".into(),
                }),
                OutputEvent::ToolCallArgumentsDelta(ToolCallArgumentsDelta {
                    index: 0,
                    delta: "1}".into(),
                }),
                OutputEvent::ToolCallEnd(ToolCallEnd {
                    index: 0,
                    arguments: json!({"x": 1}),
                    namespace: None,
                    incomplete: false,
                }),
            ]
        );
    }

    /// Vendors differ in which event carries a call's arguments and namespace,
    /// and leave the others out, empty or `{}`.
    #[test]
    fn a_call_gets_its_arguments_and_namespace_from_whichever_event_has_them() {
        const FULL: &str = r#"{"ok":true}"#;
        let call = |arguments: &str, namespace: Option<&str>| {
            let mut item = json!({"type": "function_call", "call_id": "c", "name": "spawn",
                                  "arguments": arguments});
            if let Some(namespace) = namespace {
                item["namespace"] = json!(namespace);
            }
            item
        };
        let ns = Some("collaboration");
        for (label, deltas, done, item, added_ns, done_ns, expected) in [
            ("placeholder", &["{}"][..], Some(FULL), "", ns, None, FULL),
            ("no delta", &[], Some(FULL), "", None, ns, FULL),
            ("item only", &[], None, FULL, ns, ns, FULL),
            (
                "item placeholder",
                &["{\"ok\":", "true}"],
                None,
                "{}",
                ns,
                None,
                FULL,
            ),
            (
                "late suffix",
                &["{\"ok\":"],
                Some(FULL),
                FULL,
                ns,
                None,
                FULL,
            ),
            ("split braces", &["{", "}"], None, "", ns, None, "{}"),
            (
                "restated",
                &[FULL],
                None,
                "{ \"ok\": true }",
                ns,
                None,
                FULL,
            ),
            ("nothing", &[], None, "", ns, None, "{}"),
        ] {
            let mut events = vec![
                json!({"type": "response.output_item.added", "output_index": 0,
                                         "item": call("", added_ns)}),
            ];
            events.extend(deltas.iter().map(|delta| {
                json!({"type": "response.function_call_arguments.delta", "output_index": 0,
                       "delta": delta})
            }));
            events.extend(done.map(|arguments| {
                json!({"type": "response.function_call_arguments.done", "output_index": 0,
                       "arguments": arguments})
            }));
            events.push(
                json!({"type": "response.output_item.done", "output_index": 0,
                               "item": call(item, done_ns)}),
            );
            events.push(json!({"type": "response.completed",
                               "response": {"usage": {"output_tokens": 1}}}));
            let projected = project_events(&events).unwrap();
            let sent: String = projected
                .iter()
                .filter_map(|event| match event {
                    OutputEvent::ToolCallArgumentsDelta(delta) => Some(delta.delta.as_str()),
                    _ => None,
                })
                .collect();
            assert_eq!(sent, expected, "{label}");
            let ends: Vec<_> = projected
                .iter()
                .filter_map(|event| match event {
                    OutputEvent::ToolCallEnd(end) => Some(end.clone()),
                    _ => None,
                })
                .collect();
            let end = ToolCallEnd {
                index: 0,
                arguments: parse_arguments(expected),
                namespace: ns.map(str::to_owned),
                incomplete: false,
            };
            assert_eq!(ends, [end], "{label}");
        }

        let contradicted = [
            json!({"type": "response.output_item.added", "output_index": 0, "item": call("", None)}),
            json!({"type": "response.function_call_arguments.delta", "output_index": 0,
                   "delta": "{\"a\":1}"}),
            json!({"type": "response.output_item.done", "output_index": 0, "item": call(FULL, None)}),
        ];
        let error = project_events(&contradicted).unwrap_err().to_string();
        assert!(error.contains("already streamed"), "{error}");
    }

    /// The terminal is the last chance to learn of output no event delivered.
    #[test]
    fn output_only_the_terminal_holds_is_delivered_once() {
        let call = json!({"type": "function_call", "call_id": "c", "name": "f",
                          "arguments": "{\"x\":1}"});
        let output = json!([message_item("m", "completed", Some("hi")), call]);
        let terminal = json!({"type": "response.completed", "response": {
            "output": output, "usage": {"output_tokens": 1}}});
        let added = json!({"type": "response.output_item.added", "output_index": 1,
                           "item": {"type": "function_call", "call_id": "c", "name": "f"}});
        let text = json!({"type": "response.output_text.delta", "output_index": 0, "delta": "hi"});
        let whole = project_events(std::slice::from_ref(&terminal)).unwrap();
        let ended = project_events(&[text, added, terminal]).unwrap();
        assert_eq!(whole, ended);
        assert!(matches!(
            &whole[..],
            [
                OutputEvent::TextDelta { .. },
                OutputEvent::ToolCallStart(_),
                OutputEvent::ToolCallArgumentsDelta(_),
                OutputEvent::ToolCallEnd(ToolCallEnd {
                    incomplete: false,
                    ..
                }),
                OutputEvent::Finished {
                    stop_reason: StopReason::ToolCall,
                    ..
                },
            ]
        ));

        // An output cap leaves a call that no event ended unfinished.
        let mut events =
            vec![json!({"type": "response.output_item.added", "output_index": 0, "item": call})];
        events.extend(incomplete(base_events(), "max_output_tokens").pop());
        events[1]["response"]
            .as_object_mut()
            .unwrap()
            .remove("output");
        let cut = project_events(&events).unwrap();
        assert!(matches!(
            &cut[..],
            [
                OutputEvent::ToolCallStart(_),
                OutputEvent::ToolCallEnd(ToolCallEnd {
                    incomplete: true,
                    ..
                }),
                OutputEvent::Finished {
                    stop_reason: StopReason::MaxOutputTokens,
                    ..
                },
            ]
        ));
    }

    #[test]
    fn function_call_namespace_and_status_reach_the_recipient() {
        use crate::{RawRequest, RenderContext, WireAdaptor, WireEventData};

        let item = json!({
            "type":"function_call", "call_id":"call_1", "name":"spawn_agent",
            "namespace":"collaboration", "arguments":"",
        });
        // A vendor may name the namespace only when the item completes.
        for (namespace_when_added, status) in [(true, "completed"), (false, "incomplete")] {
            let mut added = item.clone();
            if !namespace_when_added {
                added.as_object_mut().unwrap().remove("namespace");
            }
            let mut done = item.clone();
            done["status"] = json!(status);
            let events = [
                json!({"type":"response.output_item.added","output_index":0,"item":added}),
                json!({"type":"response.function_call_arguments.delta","output_index":0,"delta":"{}"}),
                json!({"type":"response.output_item.done","output_index":0,"item":done}),
                json!({"type":"response.completed","response":{"usage":{"input_tokens":1,"output_tokens":2}}}),
            ];
            let adaptor = super::super::OpenAiResponsesAdaptor;
            let request = adaptor
                .parse(RawRequest::from_value(json!({"model":TEST_MODEL,"input":"hi"})).unwrap())
                .unwrap();
            let mut state = adaptor.initial_state(&request, RenderContext::new("r1", "m1", 0));
            adaptor.render_stream_start(&request, &mut state).unwrap();
            let projected = project_events(&events).unwrap();
            let mut sent = Vec::new();
            for event in projected.iter().cloned() {
                for rendered in adaptor
                    .render_stream_event(&request, &mut state, event)
                    .unwrap()
                {
                    if let WireEventData::Json(value) = rendered.data {
                        sent.push(value);
                    }
                }
            }
            let done = sent
                .iter()
                .find(|event| event["type"] == "response.output_item.done")
                .unwrap();
            let terminal = &sent.last().unwrap()["response"]["output"][0];
            let outputs = projected.into_iter();
            let stream = crate::BackendStream::new(
                futures_util::stream::iter(outputs.map(|event| Ok(event.into()))),
                None,
            );
            let result = futures_executor::block_on(stream.collect()).unwrap();
            let response = adaptor
                .render_response(&request, result, RenderContext::new("r1", "m1", 0))
                .unwrap();
            let crate::WireBody::Json(body) = response.body else {
                panic!("expected JSON")
            };
            assert_eq!(body["status"], "completed");
            for item in [&done["item"], terminal, &body["output"][0]] {
                assert_eq!(item["namespace"], "collaboration");
                assert_eq!(item["arguments"], "{}");
                assert_eq!(item["status"], status);
            }
        }
    }

    #[test]
    fn integrity_responses_refusal_is_not_an_empty_normal_stop() {
        let mut events = base_events();
        let part = json!({"type": "refusal", "refusal": "declined"});
        let mut item = message_item("msg_1", "completed", None);
        item["content"] = json!([part.clone()]);
        let mut terminal = events.pop().unwrap();
        terminal["response"]["output"] = json!([item.clone()]);
        events.truncate(2); // Keep response.created and the empty message start.
        events.extend([
            json!({"type": "response.content_part.added", "item_id": "msg_1",
                "output_index": 0, "content_index": 0,
                "part": {"type": "refusal", "refusal": ""}}),
            json!({"type": "response.refusal.delta", "item_id": "msg_1",
                "output_index": 0, "content_index": 0, "delta": "declined"}),
            json!({"type": "response.refusal.done", "item_id": "msg_1",
                "output_index": 0, "content_index": 0, "refusal": "declined"}),
            json!({"type": "response.content_part.done", "item_id": "msg_1",
                "output_index": 0, "content_index": 0, "part": part}),
            json!({"type": "response.output_item.done", "output_index": 0, "item": item}),
            terminal,
        ]);
        let projected = project_events(&events).unwrap();
        assert_eq!(
            projected
                .iter()
                .filter(|e| matches!(e, OutputEvent::Finished { .. }))
                .count(),
            1
        );
        assert!(matches!(
            projected.last(),
            Some(OutputEvent::Finished {
                stop_reason: StopReason::ContentFilter,
                usage: Some(Usage {
                    input_tokens: Some(1),
                    output_tokens: Some(2),
                    ..
                }),
            })
        ));
        assert!(!projected.iter().any(|event| matches!(
            event,
            OutputEvent::TextDelta { channel: TextChannel::Output, delta, .. } if !delta.is_empty()
        )));
    }
}

#[test]
fn integrity_responses_refusal_survives() {
    let mut decoder = ResponsesDecoder::default();
    let mut events = decoder.push(concat!(
        r#"data: {"type":"response.refusal.delta","output_index":0,"content_index":0,"delta":"declined"}"#,"\n\n",
        r#"data: {"type":"response.output_item.done","output_index":0,"item":{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"declined"}]}}"#,"\n\n",
        r#"data: {"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}"#,"\n\n"
    ).as_bytes()).unwrap();
    events.extend(decoder.finish().unwrap());
    assert!(
        events
            .iter()
            .any(|e| matches!(e, OutputEvent::TextDelta {delta,..} if delta=="declined")),
        "{events:?}"
    );
}
