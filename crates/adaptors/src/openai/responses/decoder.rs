//! The OpenAI Responses stream decoder: vendor SSE bytes in, standard output
//! events out. The buyer runs it on the seller's signed vendor bytes.

use crate::AdaptorError;
use crate::{
    OutputEvent, ProviderItem, ReasoningItem, SseDecoder, StopReason, TextChannel,
    ToolCallArgumentsDelta, ToolCallEnd, ToolCallStart, Usage, WireEventData, WireStreamEvent,
};
use serde::Deserialize;
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};

/// The Responses stream events the decoder reads: streamed text, function
/// calls, output items that carry text the stream did not deliver, text
/// annotations and the terminal. Any other output item, such as a built-in
/// tool call, is carried whole with its own events. Every other event type,
/// and every field not named here, is ignored, so the vendor can add events
/// and fields without breaking the stream.
#[derive(Deserialize)]
#[serde(tag = "type")]
enum StreamEvent {
    #[serde(rename = "response.output_text.delta")]
    TextDelta {
        output_index: usize,
        delta: String,
        #[serde(default)]
        logprobs: Vec<JsonValue>,
    },
    #[serde(rename = "response.reasoning_summary_text.delta")]
    ReasoningDelta { output_index: usize, delta: String },
    #[serde(rename = "response.output_item.added")]
    ItemAdded {
        output_index: usize,
        item: OutputItem,
    },
    #[serde(rename = "response.function_call_arguments.delta")]
    ArgumentsDelta { output_index: usize, delta: String },
    #[serde(rename = "response.output_item.done")]
    ItemDone {
        output_index: usize,
        item: OutputItem,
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
    Ignored,
}

/// A text part of a message (`output_text`) or of a reasoning summary
/// (`summary_text`). Other parts carry nothing the projection emits.
#[derive(Deserialize)]
#[serde(tag = "type")]
enum TextPart {
    #[serde(rename = "output_text")]
    Output { text: String },
    #[serde(rename = "summary_text")]
    Summary { text: String },
    #[serde(other)]
    Ignored,
}

#[derive(Deserialize)]
struct TerminalResponse {
    usage: Option<VendorUsage>,
    incomplete_details: Option<IncompleteDetails>,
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

struct FunctionCall {
    index: usize,
    arguments: String,
    streamed: bool,
    ended: bool,
}

/// Decodes an OpenAI Responses event stream into the standard output events.
/// It is strict about how the stream ends (a completed terminal, or an
/// incomplete terminal for the output cap, either with usage) and lenient
/// about everything else.
#[derive(Default)]
pub struct ResponsesDecoder {
    decoder: SseDecoder,
    /// Output items whose text arrived as deltas; their done item repeats it.
    streamed: BTreeSet<usize>,
    /// Function calls by output index.
    calls: BTreeMap<usize, FunctionCall>,
    /// Output items carried whole: id and item type.
    carried: BTreeMap<String, String>,
    terminal: Option<OutputEvent>,
}

impl ResponsesDecoder {
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<OutputEvent>, AdaptorError> {
        let frames = self
            .decoder
            .push(bytes)
            .map_err(|_| AdaptorError::invalid_response("invalid Responses SSE framing"))?;
        self.frames(frames)
    }

    /// The rest of the stream at EOF, the terminal last.
    pub fn finish(&mut self) -> Result<Vec<OutputEvent>, AdaptorError> {
        let frames = self
            .decoder
            .finish()
            .map_err(|_| AdaptorError::invalid_response("invalid Responses SSE framing"))?;
        let mut events = self.frames(frames)?;
        events.push(self.terminal.take().ok_or_else(|| {
            AdaptorError::invalid_response("Responses stream ended without a terminal")
        })?);
        Ok(events)
    }

    fn frames(&mut self, frames: Vec<WireStreamEvent>) -> Result<Vec<OutputEvent>, AdaptorError> {
        let mut events = Vec::new();
        for frame in frames {
            events.extend(self.frame(frame)?);
        }
        Ok(events)
    }

    fn frame(&mut self, frame: WireStreamEvent) -> Result<Vec<OutputEvent>, AdaptorError> {
        let value: JsonValue = match frame.data {
            WireEventData::Text(text) if text.trim() == "[DONE]" => return Ok(Vec::new()),
            WireEventData::Text(text) => serde_json::from_str(&text),
            WireEventData::Bytes(bytes) => serde_json::from_slice(&bytes),
            WireEventData::Json(value) => Ok(value),
        }
        .map_err(|_| AdaptorError::invalid_response("invalid Responses SSE JSON"))?;
        let event = StreamEvent::deserialize(&value)
            .map_err(|_| AdaptorError::invalid_response("malformed Responses stream event"))?;
        if self.terminal.is_some() && !matches!(event, StreamEvent::Ignored) {
            return Err(AdaptorError::invalid_response(
                "Responses stream continued after its terminal",
            ));
        }
        match event {
            StreamEvent::TextDelta {
                output_index,
                delta,
                logprobs,
            } => {
                let mut events = self.text(output_index, delta, TextChannel::Output);
                if !logprobs.is_empty() {
                    events.push(OutputEvent::Logprobs(super::super::parse_logprobs(
                        &logprobs,
                    )));
                }
                Ok(events)
            }
            StreamEvent::ReasoningDelta {
                output_index,
                delta,
            } => Ok(self.text(output_index, delta, TextChannel::Reasoning)),
            StreamEvent::ItemAdded {
                output_index,
                item: OutputItem::FunctionCall { call_id, name, .. },
            } => Ok(self.start_call(output_index, call_id, name)),
            StreamEvent::ItemAdded {
                item: OutputItem::Ignored,
                ..
            } => Ok(self.carry(&value, ProviderItem::Added)),
            StreamEvent::ItemAdded { .. } => Ok(Vec::new()),
            StreamEvent::ArgumentsDelta {
                output_index,
                delta,
            } => {
                let call = self.calls.get_mut(&output_index).ok_or_else(|| {
                    AdaptorError::invalid_response("function arguments for an unknown call")
                })?;
                call.streamed = true;
                call.arguments.push_str(&delta);
                Ok(vec![OutputEvent::ToolCallArgumentsDelta(
                    ToolCallArgumentsDelta {
                        index: call.index,
                        delta,
                    },
                )])
            }
            StreamEvent::ItemDone {
                item: OutputItem::Ignored,
                ..
            } => Ok(self.carry(&value, ProviderItem::Done)),
            StreamEvent::ItemDone { output_index, item } => {
                Ok(self.item_done(output_index, item, &value["item"]))
            }
            StreamEvent::Annotation { annotation } => {
                Ok(vec![OutputEvent::TextAnnotation(annotation)])
            }
            StreamEvent::Completed { response } => {
                let stop_reason = if self.calls.is_empty() {
                    StopReason::EndOfText
                } else {
                    StopReason::ToolCall
                };
                self.finish_with(response, stop_reason)
            }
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
                self.finish_with(response, stop_reason)
            }
            StreamEvent::Failed {} | StreamEvent::Error {} => {
                Err(AdaptorError::invalid_response("upstream Responses failure"))
            }
            // Only the item's own events (`response.<item type>.*`) are carried.
            StreamEvent::Ignored
                if value
                    .get("item_id")
                    .and_then(JsonValue::as_str)
                    .and_then(|id| self.carried.get(id))
                    .zip(value.get("type").and_then(JsonValue::as_str))
                    .is_some_and(|(kind, event)| {
                        event
                            .strip_prefix("response.")
                            .and_then(|rest| rest.strip_prefix(kind.as_str()))
                            .is_some_and(|rest| {
                                rest.strip_prefix('.').is_some_and(|phase| {
                                    !phase.is_empty()
                                        && phase.bytes().all(|b| {
                                            b.is_ascii_lowercase() || b == b'_' || b == b'.'
                                        })
                                })
                            })
                    }) =>
            {
                let mut event = value;
                if let Some(object) = event.as_object_mut() {
                    object.remove("sequence_number");
                }
                Ok(vec![OutputEvent::ProviderItem(ProviderItem::Event(event))])
            }
            StreamEvent::Ignored => {
                tracing::debug!(
                    event_type = value.get("type").and_then(JsonValue::as_str),
                    "ignoring unknown Responses stream event"
                );
                Ok(Vec::new())
            }
        }
    }

    /// An output item the projection does not decompose, as the provider sent it.
    fn carry(
        &mut self,
        value: &JsonValue,
        phase: fn(JsonValue) -> ProviderItem,
    ) -> Vec<OutputEvent> {
        let item = value.get("item").cloned().unwrap_or_default();
        // The item type names the recipient's events, so it is bounded like them.
        let Some(kind) = item.get("type").and_then(JsonValue::as_str).filter(|kind| {
            (1..=64).contains(&kind.len())
                && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        }) else {
            return Vec::new();
        };
        if let Some(id) = item.get("id").and_then(JsonValue::as_str) {
            self.carried.insert(id.to_owned(), kind.to_owned());
        }
        vec![OutputEvent::ProviderItem(phase(item))]
    }

    fn text(&mut self, index: usize, delta: String, channel: TextChannel) -> Vec<OutputEvent> {
        self.streamed.insert(index);
        vec![OutputEvent::TextDelta {
            index,
            delta,
            channel,
        }]
    }

    fn start_call(&mut self, output_index: usize, id: String, name: String) -> Vec<OutputEvent> {
        if self.calls.contains_key(&output_index) {
            return Vec::new();
        }
        let index = self.calls.len();
        self.calls.insert(
            output_index,
            FunctionCall {
                index,
                arguments: String::new(),
                streamed: false,
                ended: false,
            },
        );
        vec![OutputEvent::ToolCallStart(ToolCallStart {
            index,
            id: Some(id),
            name,
        })]
    }

    fn item_done(
        &mut self,
        output_index: usize,
        item: OutputItem,
        raw: &JsonValue,
    ) -> Vec<OutputEvent> {
        let (parts, channel, replayable) = match item {
            OutputItem::Message { content } => (content, TextChannel::Output, false),
            OutputItem::Reasoning {
                summary,
                encrypted_content,
            } => (summary, TextChannel::Reasoning, encrypted_content.is_some()),
            OutputItem::FunctionCall {
                call_id,
                name,
                arguments,
                namespace,
                status,
            } => {
                let mut output = self.start_call(output_index, call_id, name);
                let call = self
                    .calls
                    .get_mut(&output_index)
                    .expect("start_call registered the call");
                if call.ended {
                    return output;
                }
                if !call.streamed && !arguments.is_empty() {
                    call.arguments = arguments;
                    output.push(OutputEvent::ToolCallArgumentsDelta(
                        ToolCallArgumentsDelta {
                            index: call.index,
                            delta: call.arguments.clone(),
                        },
                    ));
                }
                call.ended = true;
                output.push(OutputEvent::ToolCallEnd(ToolCallEnd {
                    index: call.index,
                    arguments: decode_arguments(&call.arguments),
                    namespace: namespace.filter(|namespace| !namespace.is_empty()),
                    incomplete: status.as_deref() == Some("incomplete"),
                }));
                return output;
            }
            OutputItem::Ignored => return Vec::new(),
        };
        let mut events = Vec::new();
        if !self.streamed.contains(&output_index) {
            events.extend(parts.into_iter().filter_map(|part| match part {
                TextPart::Output { text } | TextPart::Summary { text } if !text.is_empty() => {
                    Some(OutputEvent::TextDelta {
                        index: output_index,
                        delta: text,
                        channel: channel.clone(),
                    })
                }
                _ => None,
            }));
        }
        // An item the client can send back on a later turn goes to it whole.
        if replayable {
            events.push(OutputEvent::ReasoningItem(ReasoningItem::Responses(
                raw.clone(),
            )));
        }
        events
    }

    fn finish_with(
        &mut self,
        response: TerminalResponse,
        stop_reason: StopReason,
    ) -> Result<Vec<OutputEvent>, AdaptorError> {
        let usage = response
            .usage
            .filter(|usage| usage.output_tokens.is_some())
            .map(|usage| Usage {
                input_tokens: usage.input_tokens,
                output_tokens: usage.output_tokens,
                total_tokens: usage.total_tokens,
                cached_input_tokens: usage
                    .input_tokens_details
                    .as_ref()
                    .and_then(|details| details.cached_tokens),
                cache_write_input_tokens: usage
                    .input_tokens_details
                    .and_then(|details| details.cache_write_tokens),
            })
            .ok_or_else(|| {
                AdaptorError::invalid_response("Responses terminal has no output token usage")
            })?;
        self.terminal = Some(OutputEvent::Finished {
            stop_reason,
            usage: Some(usage),
        });
        Ok(Vec::new())
    }
}

fn decode_arguments(arguments: &str) -> JsonValue {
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

    #[test]
    fn function_call_namespace_and_status_reach_the_recipient() {
        use crate::{RawRequest, RenderContext, WireAdaptor};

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
}
