//! The OpenAI Responses stream decoder: vendor SSE bytes in, standard output
//! events out. The buyer runs it on the seller's signed vendor bytes.

use crate::seller::{StreamDecoder, consistent_usage};
use crate::{
    AdaptorError, AdaptorResult, OutputEvent, ProviderItem, ReasoningItem, SseDecoder, StopReason,
    TextChannel, TokenLogprob, ToolCallArgumentsDelta, ToolCallEnd, ToolCallStart, Usage,
};
use serde::Deserialize;
use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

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
        content_index: Option<usize>,
        delta: String,
        logprobs: Option<Vec<JsonValue>>,
    },
    #[serde(rename = "response.output_text.done")]
    TextDone {
        output_index: usize,
        content_index: Option<usize>,
        text: String,
        logprobs: Option<Vec<JsonValue>>,
    },
    #[serde(rename = "response.refusal.delta")]
    RefusalDelta {
        output_index: usize,
        content_index: Option<usize>,
        delta: String,
    },
    #[serde(rename = "response.refusal.done")]
    RefusalDone {
        output_index: usize,
        content_index: Option<usize>,
        refusal: String,
    },
    #[serde(rename = "response.reasoning_summary_text.delta")]
    ReasoningDelta {
        output_index: usize,
        summary_index: Option<usize>,
        delta: String,
    },
    #[serde(rename = "response.reasoning_summary_text.done")]
    ReasoningDone {
        output_index: usize,
        summary_index: Option<usize>,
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
    Annotation {
        output_index: Option<usize>,
        content_index: Option<usize>,
        annotation: JsonValue,
    },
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
    Output {
        text: String,
        logprobs: Option<Vec<JsonValue>>,
        annotations: Option<Vec<JsonValue>>,
    },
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

/// A function call. What the vendor states of it more than once must agree,
/// whether or not the recipient already has it.
#[derive(Default)]
struct FunctionCall {
    index: usize,
    id: String,
    name: String,
    namespace: Option<String>,
    /// The arguments it began with, which the rest must agree with.
    first: String,
    /// The arguments the vendor's deltas gave.
    streamed: String,
    /// The arguments the recipient has.
    delivered: String,
    /// The arguments an event gave whole. `""` and `{}` say nothing here: some
    /// vendors send them in place of arguments another event has.
    whole: Option<String>,
    /// Whether an event gave `{}` as the arguments.
    empty: bool,
    /// Its item is done, so it takes no more deltas.
    closed: bool,
    ended: bool,
    /// Ended, with all its arguments.
    complete: bool,
}

const MESSAGE: &str = "message";
const REASONING: &str = "reasoning";
const FUNCTION_CALL: &str = "function_call";

/// An output item as far as the recipient has it.
#[derive(Default)]
struct Item {
    id: Option<String>,
    texts: BTreeMap<(Text, usize), Sent>,
    /// The last part that has text.
    reached: usize,
    /// Some event of its text did not say which part it was for.
    unindexed: bool,
    /// The recipient was told that it begins.
    added: bool,
    /// The recipient has it whole, to keep or to send back.
    whole: bool,
    /// Its `done` came.
    ended: bool,
}

/// What was delivered of one text part.
#[derive(Default)]
struct Sent {
    text: String,
    logprobs: usize,
    /// Text went out without all its log probabilities, so those of later
    /// text wait here for a list that has them all in order.
    unlogged: bool,
    late: Vec<TokenLogprob>,
    /// How often each annotation was delivered, and given in an event.
    annotations: HashMap<String, usize>,
    annotated: HashMap<String, usize>,
}

impl Item {
    fn parts(&self, text: Text) -> impl DoubleEndedIterator<Item = (usize, &Sent)> {
        let range = self.texts.range((text, 0)..=(text, usize::MAX));
        range.map(|((_, part), sent)| (*part, sent))
    }

    fn text(&self, text: Text) -> String {
        self.parts(text).map(|(_, sent)| &*sent.text).collect()
    }

    /// The part that text without a part index continues.
    fn last(&self, text: Text) -> usize {
        self.parts(text).next_back().map_or(0, |(part, _)| part)
    }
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

    /// The type of the items it is part of.
    fn item(self) -> &'static str {
        match self {
            Text::Output | Text::Refusal => MESSAGE,
            Text::Summary => REASONING,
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
    /// The output items by output index and item type.
    items: BTreeMap<(usize, String), Item>,
    /// The output index of an item, by its type and id.
    ids: HashMap<(String, String), usize>,
    /// Function calls by output index.
    calls: BTreeMap<usize, FunctionCall>,
    /// Calls whose items are done, but did not say whether the call is whole.
    unsettled: BTreeSet<usize>,
    /// Output items carried whole: id and item type.
    carried: BTreeMap<String, String>,
    /// The item and the part the recipient takes the next text for.
    cursor: (usize, usize),
    /// The reasoning item that began and is not done. It stays one item for
    /// the recipient, so what the vendor tells of others meanwhile is held
    /// here, by output index.
    reasoning: Option<usize>,
    held: BTreeMap<usize, Vec<(StreamEvent, JsonValue)>>,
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
        let index = match &event {
            StreamEvent::Completed { response } | StreamEvent::Incomplete { response } => {
                self.release_all(response.output.as_deref().unwrap_or_default(), events)?;
                None
            }
            StreamEvent::Failed {} | StreamEvent::Error {} => {
                self.release_all(&[], events)?;
                None
            }
            // An event that does not say belongs to the item before it.
            _ => value["output_index"]
                .as_u64()
                .and_then(|index| usize::try_from(index).ok())
                .or_else(|| self.held.keys().next_back().copied()),
        };
        if let Some(index) = index
            && self.reasoning.is_some_and(|open| open != index)
        {
            self.held.entry(index).or_default().push((event, value));
            return Ok(());
        }
        self.event(event, value, events)?;
        self.release(events)
    }

    fn end(&mut self, events: &mut Vec<OutputEvent>) -> AdaptorResult<()> {
        self.release_all(&[], events)?;
        events.push(self.terminal.take().ok_or_else(|| {
            AdaptorError::invalid_response("Responses stream ended without a terminal")
        })?);
        Ok(())
    }
}

impl ResponsesDecoder {
    /// Read what was held, one item after another, up to reasoning that is
    /// not done.
    fn release(&mut self, events: &mut Vec<OutputEvent>) -> AdaptorResult<()> {
        while self.reasoning.is_none()
            && let Some((_, held)) = self.held.pop_first()
        {
            for (event, value) in held {
                self.event(event, value, events)?;
            }
        }
        Ok(())
    }

    /// Read all that was held at the end of the stream, whose `output` may
    /// have the rest of the reasoning it waited for.
    fn release_all(
        &mut self,
        output: &[JsonValue],
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        while !self.held.is_empty()
            && let Some(open) = self.reasoning.take()
        {
            let id = self.items[&(open, REASONING.into())].id.clone();
            let same = |item: &&JsonValue| {
                item["type"] == REASONING && item["id"].as_str() == id.as_deref()
            };
            if let Some(item) = output.iter().find(same).filter(|_| id.is_some()) {
                self.item_done(open, item.clone(), events)?;
            }
            self.release(events)?;
        }
        Ok(())
    }

    fn event(
        &mut self,
        event: StreamEvent,
        value: JsonValue,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        let id = value["item_id"].as_str();
        match event {
            StreamEvent::TextDelta {
                output_index,
                content_index,
                delta,
                logprobs,
            } => {
                let part = self.part(output_index, id, Text::Output, content_index, events)?;
                let mut logprobs = tokens(logprobs);
                if !delta.is_empty() || !logprobs.is_empty() {
                    let sent = self.sent(output_index, Text::Output, part);
                    sent.unlogged |= !spell(&logprobs, &delta);
                    if sent.unlogged {
                        sent.late.append(&mut logprobs);
                    }
                }
                self.deliver(output_index, Text::Output, part, delta, logprobs, events)?;
            }
            StreamEvent::RefusalDelta {
                output_index,
                content_index,
                delta,
            } => {
                let part = self.part(output_index, id, Text::Refusal, content_index, events)?;
                self.deliver(output_index, Text::Refusal, part, delta, Vec::new(), events)?;
            }
            StreamEvent::ReasoningDelta {
                output_index,
                summary_index,
                delta,
            } => {
                let part = self.part(output_index, id, Text::Summary, summary_index, events)?;
                self.announce(output_index, events);
                self.deliver(output_index, Text::Summary, part, delta, Vec::new(), events)?;
            }
            StreamEvent::TextDone {
                output_index,
                content_index,
                text,
                logprobs,
            } => {
                self.part(output_index, id, Text::Output, content_index, events)?;
                let logprobs = tokens(logprobs);
                self.restate(
                    output_index,
                    Text::Output,
                    content_index,
                    &text,
                    logprobs,
                    events,
                )?;
            }
            StreamEvent::RefusalDone {
                output_index,
                content_index,
                refusal,
            } => {
                self.part(output_index, id, Text::Refusal, content_index, events)?;
                let (text, none) = (Text::Refusal, Vec::new());
                self.restate(output_index, text, content_index, &refusal, none, events)?;
            }
            StreamEvent::ReasoningDone {
                output_index,
                summary_index,
                text: whole,
            } => {
                self.part(output_index, id, Text::Summary, summary_index, events)?;
                self.announce(output_index, events);
                let (text, none) = (Text::Summary, Vec::new());
                self.restate(output_index, text, summary_index, &whole, none, events)?;
            }
            StreamEvent::ItemAdded { output_index, item } => match parse_item(&item)? {
                OutputItem::FunctionCall {
                    call_id,
                    name,
                    arguments,
                    namespace,
                    ..
                } => {
                    self.note(output_index, FUNCTION_CALL, item["id"].as_str(), events)?;
                    self.start_call(output_index, call_id, name, namespace, events)?;
                    self.call(output_index)?.begin(arguments)?;
                }
                OutputItem::Reasoning { id, .. } => {
                    let known = self.note(output_index, REASONING, id.as_deref(), events)?;
                    // The recipient's item gets the id its own `done` will name.
                    if id.is_some() && !std::mem::replace(&mut known.added, true) {
                        events.push(OutputEvent::ProviderItem(ProviderItem::Added(item)));
                    }
                }
                OutputItem::Message { .. } => {
                    self.note(output_index, MESSAGE, item["id"].as_str(), events)?;
                }
                OutputItem::Other => self.carry(output_index, item, false, events)?,
            },
            StreamEvent::ArgumentsDelta {
                output_index,
                delta,
            } => {
                let call = self.call(output_index)?;
                if call.closed || call.ended || call.whole.is_some() {
                    return Err(AdaptorError::invalid_response(
                        "function arguments continued after they were done",
                    ));
                }
                call.streamed.push_str(&delta);
                // `{}` alone may be a placeholder for arguments that only a
                // `done` event gives, so it waits for what follows it.
                if call.streamed != "{}" {
                    let unsent = call.streamed[call.delivered.len()..].to_owned();
                    call.send(&unsent, events);
                }
            }
            StreamEvent::ArgumentsDone {
                output_index,
                arguments,
            } => self.call(output_index)?.restate(&arguments, false)?,
            StreamEvent::ItemDone { output_index, item } => {
                self.item_done(output_index, item, events)?
            }
            StreamEvent::Annotation {
                output_index,
                content_index,
                annotation,
            } => {
                let (last, part) = self.cursor;
                let index = output_index.unwrap_or(last);
                let id = id.filter(|_| output_index.is_some());
                let item = self.note(index, MESSAGE, id, events)?;
                let part = match (output_index, content_index) {
                    (_, Some(part)) => part,
                    (Some(_), None) => item.last(Text::Output),
                    (None, None) => part,
                };
                self.annotate(index, part, annotation, None, events);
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

    /// The item of this type at `index`, begun if it is new. A model writes one
    /// item after another, so a call before a new one was not cut short.
    fn note(
        &mut self,
        index: usize,
        kind: &str,
        id: Option<&str>,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<&mut Item> {
        let key = (index, kind.to_owned());
        if !self.items.contains_key(&key) {
            for call in self.unsettled.clone().range(..index) {
                let call_index = *call;
                let call = self.calls.get_mut(&call_index).expect("a noted call");
                if call.argued() != Some(false) {
                    self.unsettled.remove(&call_index);
                    call.end(false, events)?;
                }
            }
            if kind == REASONING {
                self.reasoning = Some(index);
            }
        }
        let item = self.items.entry(key).or_default();
        if let Some(id) = id.filter(|id| !id.is_empty()) {
            // A call is known by its call id.
            if kind != FUNCTION_CALL && item.id.as_ref().is_some_and(|known| known != id) {
                return Err(AdaptorError::invalid_response(
                    "a Responses item changed its id",
                ));
            }
            item.id.get_or_insert_with(|| id.to_owned());
            let id = (kind.to_owned(), id.to_owned());
            self.ids.entry(id).or_insert(index);
        }
        Ok(item)
    }

    /// Whether the vendor went on to another item after the one at `index`.
    fn continued(&self, index: usize) -> bool {
        self.items
            .last_key_value()
            .is_some_and(|((last, _), _)| *last > index)
    }

    /// An output item the projection does not decompose, as the provider sent
    /// it when it was added and when it was `done`, each once.
    fn carry(
        &mut self,
        index: usize,
        item: JsonValue,
        done: bool,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        // The item type names the recipient's events, so it is bounded like them.
        let Some(kind) = item["type"].as_str().filter(|kind| {
            (1..=64).contains(&kind.len())
                && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        }) else {
            return Ok(());
        };
        let known = self.note(index, kind, item["id"].as_str(), events)?;
        let told = if done {
            &mut known.whole
        } else {
            &mut known.added
        };
        if std::mem::replace(told, true) {
            return Ok(());
        }
        if let Some(id) = item["id"].as_str() {
            self.carried.insert(id.to_owned(), kind.to_owned());
        }
        events.push(OutputEvent::ProviderItem(if done {
            ProviderItem::Done(item)
        } else {
            ProviderItem::Added(item)
        }));
        Ok(())
    }

    /// Tell the recipient the id of a reasoning item before its first text.
    fn announce(&mut self, index: usize, events: &mut Vec<OutputEvent>) {
        let item = self.items.entry((index, REASONING.into())).or_default();
        if let Some(id) = &item.id
            && !item.added
            && item.texts.is_empty()
        {
            let item_json = serde_json::json!({"type": REASONING, "id": id, "summary": []});
            item.added = true;
            events.push(OutputEvent::ProviderItem(ProviderItem::Added(item_json)));
        }
    }

    /// The part an event's text is for. One that does not say continues the
    /// last, and then no part's place in its item can be told for sure.
    fn part(
        &mut self,
        index: usize,
        id: Option<&str>,
        text: Text,
        part: Option<usize>,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<usize> {
        let item = self.note(index, text.item(), id, events)?;
        item.unindexed |= part.is_none();
        Ok(part.unwrap_or_else(|| item.last(text)))
    }

    fn sent(&mut self, index: usize, text: Text, part: usize) -> &mut Sent {
        let item = self.items.entry((index, text.item().into())).or_default();
        item.texts.entry((text, part)).or_default()
    }

    /// Point the recipient at a part. Text of another item is of its first
    /// part unless it is told otherwise. What only describes a text has no
    /// index of its own, so then `exactly` this part must be named.
    fn aim(&mut self, index: usize, part: usize, exactly: bool, events: &mut Vec<OutputEvent>) {
        let implied = match self.cursor {
            cursor if exactly || cursor.0 == index => cursor,
            _ => (index, 0),
        };
        self.cursor = (index, part);
        if implied != self.cursor {
            events.push(OutputEvent::TextPart { index, part });
        }
    }

    fn deliver(
        &mut self,
        index: usize,
        text: Text,
        part: usize,
        delta: String,
        logprobs: Vec<TokenLogprob>,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        if delta.is_empty() && logprobs.is_empty() {
            return Ok(());
        }
        // The recipient has the parts one after another, and cannot go back.
        let item = self.items.entry((index, text.item().into())).or_default();
        if !delta.is_empty() {
            let other = |kind| {
                let sent = item.texts.get(&(kind, part));
                kind != text && sent.is_some_and(|sent| !sent.text.is_empty())
            };
            let taken = !item.unindexed && (other(Text::Output) || other(Text::Refusal));
            if part < item.reached || taken {
                return Err(displaced());
            }
            item.reached = part;
        }
        self.aim(index, part, !logprobs.is_empty(), events);
        let sent = self.sent(index, text, part);
        sent.text.push_str(&delta);
        sent.logprobs += logprobs.len();
        if !logprobs.is_empty() {
            events.push(OutputEvent::Logprobs(logprobs));
        }
        if !delta.is_empty() {
            events.push(OutputEvent::TextDelta {
                index,
                delta,
                channel: text.channel(),
            });
        }
        Ok(())
    }

    /// A part's whole text, or without a part the item's, of which the deltas
    /// may have given all or some.
    fn restate(
        &mut self,
        index: usize,
        text: Text,
        part: Option<usize>,
        whole: &str,
        logprobs: Vec<TokenLogprob>,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        let item = self.items.entry((index, text.item().into())).or_default();
        let part = part.filter(|_| !item.unindexed);
        let mut shares = item.unlogged(text, part, whole, logprobs);
        let sent: String = item
            .parts(text)
            .filter(|(at, _)| part.is_none_or(|part| part == *at))
            .map(|(_, sent)| &*sent.text)
            .collect();
        let rest = undelivered(&sent, whole);
        let last = part.unwrap_or_else(|| item.last(text));
        let (_, logprobs) = shares.pop().unwrap_or_default();
        for (part, logprobs) in shares {
            self.deliver(index, text, part, String::new(), logprobs, events)?;
        }
        self.deliver(index, text, last, rest, logprobs, events)
    }

    /// An annotation of the text part, given in its own event or among those
    /// its item `restated` so far. Vendors do one or the other, or both.
    fn annotate(
        &mut self,
        index: usize,
        part: usize,
        annotation: JsonValue,
        restated: Option<&mut HashMap<String, usize>>,
        events: &mut Vec<OutputEvent>,
    ) {
        let key = annotation.to_string();
        let sent = self.sent(index, Text::Output, part);
        let given = restated
            .unwrap_or(&mut sent.annotated)
            .entry(key.clone())
            .or_default();
        *given += 1;
        let delivered = sent.annotations.entry(key).or_default();
        if *given > *delivered {
            *delivered += 1;
            self.aim(index, part, true, events);
            events.push(OutputEvent::TextAnnotation(annotation));
        }
    }

    /// The parts a done item holds, against those delivered so far. Each is
    /// delivered in its place, unless the deltas numbered them otherwise.
    fn parts_done(
        &mut self,
        index: usize,
        parts: Vec<TextPart>,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        let parts: Vec<_> = parts.into_iter().map(TextPart::read).collect();
        // New text cannot go before text that the recipient has.
        let mut sent = [Text::Output, Text::Refusal, Text::Summary].map(|text| {
            let item = self.items.get(&(index, text.item().to_owned()));
            item.map_or(0, |item| item.text(text).len())
        });
        let mut new = false;
        for part in parts.iter().flatten().filter(|part| !part.text.is_empty()) {
            let sent = &mut sent[part.kind as usize];
            if new && *sent > 0 {
                return Err(displaced());
            }
            new |= *sent < part.text.len();
            *sent = sent.saturating_sub(part.text.len());
        }
        let mut places: Vec<Option<usize>> = (0..parts.len()).map(Some).collect();
        let mut joined = Vec::new();
        for text in [Text::Output, Text::Refusal, Text::Summary] {
            let Some(item) = self.items.get(&(index, text.item().to_owned())) else {
                continue;
            };
            let whole = |at: usize| parts.get(at)?.as_ref().filter(|part| part.kind == text);
            let mut sent = item.parts(text);
            if !item.unindexed
                && sent.all(|(at, sent)| whole(at).is_some_and(|p| p.text.starts_with(&sent.text)))
            {
                continue;
            }
            let of_kind: Vec<_> = (0..parts.len()).filter(|at| whole(*at).is_some()).collect();
            let sent: Vec<_> = item.parts(text).map(|(at, _)| at).collect();
            if sent.is_empty() {
                continue;
            }
            for (nth, at) in of_kind.iter().enumerate() {
                places[*at] = (sent.len() == of_kind.len()).then(|| sent[nth]);
            }
            if sent.len() != of_kind.len() {
                let all = || of_kind.iter().filter_map(|at| whole(*at));
                let logprobs = all().flat_map(|part| part.logprobs.clone()).collect();
                let whole: String = all().map(|part| &*part.text).collect();
                joined.push((text, whole, logprobs));
            }
        }
        for (part, place) in parts.into_iter().zip(places) {
            let (Some(part), Some(place)) = (part, place) else {
                continue;
            };
            let rest = undelivered(&self.sent(index, part.kind, place).text, &part.text);
            let item = self
                .items
                .entry((index, part.kind.item().into()))
                .or_default();
            let mut shares = item.unlogged(part.kind, Some(place), &part.text, part.logprobs);
            let (_, logprobs) = shares.pop().unwrap_or_default();
            self.deliver(index, part.kind, place, rest, logprobs, events)?;
            let mut given = HashMap::new();
            for annotation in part.annotations {
                self.annotate(index, place, annotation, Some(&mut given), events);
            }
        }
        // Where the parts cannot be told apart, neither can their annotations.
        for (text, whole, logprobs) in joined {
            self.restate(index, text, None, &whole, logprobs, events)?;
        }
        Ok(())
    }

    fn call(&mut self, index: usize) -> AdaptorResult<&mut FunctionCall> {
        self.calls
            .get_mut(&index)
            .ok_or_else(|| AdaptorError::invalid_response("function arguments for an unknown call"))
    }

    fn start_call(
        &mut self,
        output_index: usize,
        id: String,
        name: String,
        namespace: Option<String>,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        let index = self.calls.len();
        let call = self.calls.entry(output_index).or_insert_with(|| {
            events.push(OutputEvent::ToolCallStart(ToolCallStart {
                index,
                id: Some(id.clone()),
                name: name.clone(),
            }));
            FunctionCall {
                index,
                id: id.clone(),
                name: name.clone(),
                ..Default::default()
            }
        });
        let same = |given: &str, known: &str| given.is_empty() || given == known;
        // A vendor may name the namespace when it adds the item, or only when
        // the item is done.
        let namespace = namespace.filter(|namespace| !namespace.is_empty());
        let named = match (&namespace, &call.namespace) {
            (Some(given), Some(known)) => given == known,
            (Some(_), None) => !call.ended,
            (None, _) => true,
        };
        if !same(&id, &call.id) || !same(&name, &call.name) || !named {
            return Err(AdaptorError::invalid_response(
                "a function call changed its id, name or namespace",
            ));
        }
        call.namespace = call.namespace.take().or(namespace);
        Ok(())
    }

    fn item_done(
        &mut self,
        output_index: usize,
        raw: JsonValue,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        match parse_item(&raw)? {
            OutputItem::Message { content } => {
                self.note(output_index, MESSAGE, raw["id"].as_str(), events)?;
                self.parts_done(output_index, content, events)?;
            }
            OutputItem::Reasoning {
                id,
                summary,
                encrypted_content,
            } => {
                let followed = self.continued(output_index);
                let known = self.note(output_index, REASONING, id.as_deref(), events)?;
                let closed = std::mem::replace(&mut known.ended, true) && followed;
                self.reasoning.take_if(|open| *open == output_index);
                // A summary that other output followed takes no more text.
                let summary = if closed { Vec::new() } else { summary };
                if summary
                    .iter()
                    .any(|part| matches!(part, TextPart::Summary { text } if !text.is_empty()))
                {
                    self.announce(output_index, events);
                }
                self.parts_done(output_index, summary, events)?;
                // An item the client can send back on a later turn goes to it
                // whole.
                let item = self.note(output_index, REASONING, None, events)?;
                if encrypted_content.is_some() && !std::mem::replace(&mut item.whole, true) {
                    let part = item.last(Text::Summary);
                    self.aim(output_index, part, true, events);
                    events.push(OutputEvent::ReasoningItem(ReasoningItem::Responses(raw)));
                }
            }
            OutputItem::FunctionCall {
                call_id,
                name,
                arguments,
                namespace,
                status,
            } => {
                self.note(output_index, FUNCTION_CALL, raw["id"].as_str(), events)?;
                self.start_call(output_index, call_id, name, namespace, events)?;
                let continued = self.continued(output_index);
                let call = self
                    .calls
                    .get_mut(&output_index)
                    .expect("start_call registered the call");
                let status = status.as_deref();
                call.restate(&arguments, status == Some("incomplete"))?;
                if call.ended {
                    return match status {
                        Some("incomplete") if call.complete => Err(contradicted()),
                        _ => Ok(()),
                    };
                }
                call.closed = true;
                match (status, call.argued()) {
                    // A cut call is not for running, even if it reads as whole.
                    (Some("incomplete"), _) => call.end(true, events)?,
                    (Some("completed"), _) => call.end(false, events)?,
                    (_, argued) if continued && argued != Some(false) => call.end(false, events)?,
                    // Without a status, the call may be whole or cut: what
                    // follows tells.
                    _ => {
                        self.unsettled.insert(output_index);
                        return Ok(());
                    }
                }
                self.unsettled.remove(&output_index);
            }
            OutputItem::Other => self.carry(output_index, raw, true, events)?,
        }
        Ok(())
    }

    /// The output index of each item of the terminal's `output`, which repeats
    /// what the stream gave and may add to it. Vendors number the two alike,
    /// except some that leave out items or their ids.
    fn places(&self, output: &[JsonValue]) -> Vec<usize> {
        let kind = |item: &JsonValue| item["type"].as_str().unwrap_or_default().to_owned();
        let calls: HashMap<&str, usize> = self
            .calls
            .iter()
            .map(|(index, call)| (call.id.as_str(), *index))
            .collect();
        let mut claimed = HashSet::new();
        let mut places: Vec<Option<usize>> = output
            .iter()
            .map(|item| {
                let id = item["id"].as_str().unwrap_or_default().to_owned();
                let index = match item["call_id"].as_str() {
                    Some(call) if item["type"] == FUNCTION_CALL => calls.get(call),
                    _ => None,
                }
                .or_else(|| self.ids.get(&(kind(item), id)))?;
                claimed.insert((*index, kind(item))).then_some(*index)
            })
            .collect();
        let mut unclaimed: HashMap<&str, VecDeque<usize>> = HashMap::new();
        for (index, kind) in self.items.keys() {
            if !claimed.contains(&(*index, kind.clone())) {
                unclaimed.entry(kind).or_default().push_back(*index);
            }
        }
        let held = |index: usize| {
            let mut at = self.items.range((index, String::new())..);
            at.next().is_some_and(|((at, _), _)| *at == index)
        };
        let last = self
            .items
            .last_key_value()
            .map_or(0, |((last, _), _)| last + 1);
        let mut next = last.max(output.len());
        for (position, item) in output.iter().enumerate() {
            if places[position].is_some() {
                continue;
            }
            let kind = kind(item);
            let mut place = None;
            let here = (position, kind.clone());
            if self.items.get(&here).is_some_and(|at| !at.differs(item)) && !claimed.contains(&here)
            {
                place = Some(position);
            } else if let Some(waiting) = unclaimed.get_mut(kind.as_str())
                && kind != FUNCTION_CALL
            {
                while waiting
                    .front()
                    .is_some_and(|at| claimed.contains(&(*at, kind.clone())))
                {
                    waiting.pop_front();
                }
                place = waiting
                    .front()
                    .copied()
                    .filter(|at| self.items[&(*at, kind.clone())].may_be(item));
            }
            let place = place.unwrap_or_else(|| {
                if !held(position) {
                    return position;
                }
                next += 1;
                next - 1
            });
            claimed.insert((place, kind));
            places[position] = Some(place);
        }
        places.into_iter().flatten().collect()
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
        // The terminal repeats the output, and may hold what no event gave.
        let output = response.output.unwrap_or_default();
        for (index, item) in self.places(&output).into_iter().zip(output) {
            self.item_done(index, item, events)?;
        }
        // No list of them all came for these.
        let mut late = Vec::new();
        for ((index, _), item) in &mut self.items {
            for ((text, part), sent) in &mut item.texts {
                if !sent.late.is_empty() {
                    late.push((*index, *text, *part, std::mem::take(&mut sent.late)));
                }
            }
        }
        for (index, text, part, logprobs) in late {
            self.deliver(index, text, part, String::new(), logprobs, events)?;
        }
        let open: Vec<_> = self
            .calls
            .iter()
            .filter(|(_, call)| !call.ended)
            .map(|(index, call)| {
                let whole = match call.argued() {
                    Some(whole) => whole && (call.closed || self.continued(*index)),
                    None => self.continued(*index),
                };
                (*index, whole)
            })
            .collect();
        for (index, whole) in open {
            let call = self.calls.get_mut(&index).expect("an open call");
            call.end(cut.is_some() && !whole, events)?;
        }
        let refused = self
            .items
            .values()
            .any(|item| !item.text(Text::Refusal).is_empty());
        let called = self.calls.values().any(|call| call.complete);
        self.terminal = Some(OutputEvent::Finished {
            stop_reason: match cut {
                // Words that decline tell more than where they broke off.
                Some(_) if refused => StopReason::ContentFilter,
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

impl Item {
    /// Of the log probabilities `given` with the `whole` text of a part, or of
    /// all, those the recipient lacks, by part and the last part's last. A list
    /// that leaves some of the text out does not tell which it has: it waits,
    /// if there is nothing better.
    fn unlogged(
        &mut self,
        text: Text,
        part: Option<usize>,
        whole: &str,
        given: Vec<TokenLogprob>,
    ) -> Vec<(usize, Vec<TokenLogprob>)> {
        let last = part.unwrap_or_else(|| self.last(text));
        let range = (text, part.unwrap_or(0))..=(text, last);
        if given.is_empty() {
            return Vec::new();
        }
        if spell(&given, whole) {
            let split = self.split(text, *range.start(), last, whole, &given);
            if split.is_some() {
                for (_, sent) in self.texts.range_mut(range) {
                    sent.late.clear();
                }
            }
            return split.unwrap_or_default();
        }
        let mut parts = self.texts.range(range).map(|(_, sent)| sent);
        if parts.all(|sent| sent.logprobs == 0 && sent.late.is_empty()) {
            self.texts.entry((text, last)).or_default().late = given;
        }
        Vec::new()
    }

    /// Share the tokens of the `whole` text among its parts up to the `last`,
    /// less those each was given, unless one belongs to two parts.
    fn split(
        &self,
        text: Text,
        first: (Text, usize),
        last: usize,
        mut whole: &str,
        mut tokens: &[TokenLogprob],
    ) -> Option<Vec<(usize, Vec<TokenLogprob>)>> {
        let mut shares = Vec::new();
        for ((_, at), sent) in self.texts.range(first..(text, last)) {
            whole = whole.strip_prefix(&*sent.text)?;
            let mut left = sent.text.len();
            let mut count = 0;
            while left > 0 {
                left = left.checked_sub(bytes(tokens.get(count)?).len())?;
                count += 1;
            }
            let (own, rest) = tokens.split_at(count);
            shares.push((*at, own.iter().skip(sent.logprobs).cloned().collect()));
            tokens = rest;
        }
        let had = self
            .texts
            .get(&(text, last))
            .map_or(0, |sent| sent.logprobs);
        shares.push((last, tokens.iter().skip(had).cloned().collect()));
        Some(shares)
    }

    /// Whether an item not found by its id has one that is not this one's.
    fn differs(&self, item: &JsonValue) -> bool {
        self.id.is_some() && item["id"].as_str().is_some_and(|id| !id.is_empty())
    }

    /// Whether an item of the terminal can be this one, which has neither its
    /// place nor its id: it then goes on where the delivered text ends.
    fn may_be(&self, item: &JsonValue) -> bool {
        if self.differs(item) {
            return false;
        }
        [
            (Text::Output, "content", "output_text", "text"),
            (Text::Refusal, "content", "refusal", "refusal"),
            (Text::Summary, "summary", "summary_text", "text"),
        ]
        .into_iter()
        .all(|(text, list, kind, field)| {
            let parts = item[list].as_array().into_iter().flatten();
            let whole: String = parts
                .filter(|part| part["type"] == kind)
                .filter_map(|part| part[field].as_str())
                .collect();
            whole.starts_with(&self.text(text))
        })
    }
}

/// A text part of a done item.
struct DonePart {
    kind: Text,
    text: String,
    logprobs: Vec<TokenLogprob>,
    annotations: Vec<JsonValue>,
}

impl TextPart {
    fn read(self) -> Option<DonePart> {
        let (kind, text, logprobs, annotations) = match self {
            TextPart::Output {
                text,
                logprobs,
                annotations,
            } => (Text::Output, text, logprobs, annotations),
            TextPart::Refusal { refusal } => (Text::Refusal, refusal, None, None),
            TextPart::Summary { text } => (Text::Summary, text, None, None),
            TextPart::Ignored => return None,
        };
        Some(DonePart {
            kind,
            text,
            logprobs: tokens(logprobs),
            annotations: annotations.unwrap_or_default(),
        })
    }
}

fn tokens(logprobs: Option<Vec<JsonValue>>) -> Vec<TokenLogprob> {
    super::super::parse_logprobs(&logprobs.unwrap_or_default())
}

/// Whether the tokens are all of the text, and nothing else.
fn spell(tokens: &[TokenLogprob], text: &str) -> bool {
    tokens.iter().flat_map(bytes).eq(text.as_bytes())
}

fn bytes(token: &TokenLogprob) -> &[u8] {
    token.bytes.as_deref().unwrap_or(token.token.as_bytes())
}

/// Whether arguments are more than a placeholder.
fn substantive(arguments: &str) -> bool {
    !arguments.trim().is_empty() && parse_arguments(arguments) != serde_json::json!({})
}

fn is_json(text: &str) -> bool {
    serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
}

/// Whether two statements of a call's arguments agree. Those of a call cut
/// short may break off at different places.
fn agree(a: &str, b: &str, cut: bool) -> bool {
    parse_arguments(a) == parse_arguments(b) || cut && (a.starts_with(b) || b.starts_with(a))
}

impl FunctionCall {
    fn send(&mut self, delta: &str, events: &mut Vec<OutputEvent>) {
        if !delta.is_empty() {
            self.delivered.push_str(delta);
            events.push(OutputEvent::ToolCallArgumentsDelta(
                ToolCallArgumentsDelta {
                    index: self.index,
                    delta: delta.into(),
                },
            ));
        }
    }

    fn begin(&mut self, arguments: String) -> AdaptorResult<()> {
        if !substantive(&arguments) {
            return Ok(());
        }
        if self.first.is_empty() && !self.ended {
            self.first = arguments;
        } else if !agree(self.known(), &arguments, true) {
            return Err(contradicted());
        }
        Ok(())
    }

    /// The arguments as last stated, though they may still grow.
    fn known(&self) -> &str {
        match &self.whole {
            Some(whole) => whole,
            // The deltas may repeat what it began with, in whole or in part.
            None if self.first.starts_with(&self.streamed) => &self.first,
            None if self.first.is_empty() || substantive(&self.streamed) => &self.streamed,
            None => &self.first,
        }
    }

    /// Whether the arguments known so far are whole JSON, or none if there are
    /// none but a placeholder.
    fn argued(&self) -> Option<bool> {
        let known = self.known();
        substantive(known).then(|| is_json(known))
    }

    /// Take the arguments as an event gives them whole.
    fn restate(&mut self, arguments: &str, incomplete: bool) -> AdaptorResult<()> {
        self.empty |= !arguments.is_empty();
        if !substantive(arguments) {
            return Ok(());
        }
        let cut = incomplete || self.ended && !self.complete;
        if self.ended && !agree(arguments, &self.delivered, cut) {
            return Err(contradicted());
        }
        match &self.whole {
            Some(whole) if !agree(arguments, whole, cut) => Err(contradicted()),
            Some(_) => Ok(()),
            None => {
                self.whole = Some(arguments.to_owned());
                Ok(())
            }
        }
    }

    /// End the call with the arguments the vendor gave in its item, in their
    /// own event or as deltas.
    fn end(&mut self, incomplete: bool, events: &mut Vec<OutputEvent>) -> AdaptorResult<()> {
        let whole = match self.known() {
            "" if self.empty || !incomplete => "{}".into(),
            known => known.to_owned(),
        };
        // What it began with may be a first piece of them.
        let grown = !is_json(&self.first) && whole.starts_with(&self.first);
        if !self.first.is_empty() && !grown && !agree(&self.first, &whole, incomplete) {
            return Err(contradicted());
        }
        if let Some(rest) = whole.strip_prefix(&self.delivered) {
            self.send(rest, events);
        } else if !agree(&whole, &self.delivered, incomplete) {
            return Err(contradicted());
        }
        self.ended = true;
        self.complete = !incomplete;
        events.push(OutputEvent::ToolCallEnd(ToolCallEnd {
            index: self.index,
            arguments: parse_arguments(&self.delivered),
            namespace: self.namespace.clone(),
            incomplete,
        }));
        Ok(())
    }
}

fn displaced() -> AdaptorError {
    AdaptorError::invalid_response("Responses text for a part before one already streamed")
}

fn contradicted() -> AdaptorError {
    AdaptorError::invalid_response("function arguments differ from those already streamed")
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
            ended(false, json!([])),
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
                OutputEvent::ToolCallArgumentsDelta(_),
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

    fn call_item(arguments: &str, status: Option<&str>) -> JsonValue {
        let mut item = json!({"type": "function_call", "call_id": "a", "name": "f",
                              "arguments": arguments});
        if let Some(status) = status {
            item["status"] = json!(status);
        }
        item
    }

    fn at(index: usize, kind: &str, item: JsonValue) -> JsonValue {
        json!({"type": format!("response.output_item.{kind}"), "output_index": index, "item": item})
    }

    fn arguments_delta(delta: &str) -> JsonValue {
        json!({"type": "response.function_call_arguments.delta", "output_index": 0, "delta": delta})
    }

    fn arguments_done(arguments: &str) -> JsonValue {
        json!({"type": "response.function_call_arguments.done", "output_index": 0,
               "arguments": arguments})
    }

    fn ended(cut: bool, output: JsonValue) -> JsonValue {
        let mut response = json!({"output": output, "usage": {"output_tokens": 1}});
        let mut kind = "response.completed";
        if cut {
            response["incomplete_details"] = json!({"reason": "max_output_tokens"});
            kind = "response.incomplete";
        }
        json!({"type": kind, "response": response})
    }

    /// Arguments after a call was done once made the decoder panic. They are
    /// an error, whether or not they come in the same chunk.
    #[test]
    fn arguments_after_their_call_ended_are_an_error() {
        for before in [
            vec![
                at(0, "added", call_item("", None)),
                at(0, "done", call_item("{\"x\":1}", None)),
            ],
            vec![at(0, "done", call_item("", Some("completed")))],
            vec![at(0, "done", call_item("", Some("incomplete")))],
            vec![at(0, "done", call_item("", None))],
            vec![
                at(0, "added", call_item("", None)),
                arguments_done("{\"x\":1}"),
            ],
        ] {
            let first = sse(&before);
            let late = sse(&[arguments_delta("}")]);
            let mut split = ResponsesDecoder::default();
            split.push(&first).unwrap();
            let apart = split.push(&late).unwrap_err().to_string();
            assert!(apart.contains("after they were done"), "{apart}");
            let mut whole = ResponsesDecoder::default();
            let together = whole.push(&[first, late].concat()).unwrap_err();
            assert_eq!(together.to_string(), apart);
        }
    }

    /// Whatever is said of a call twice must agree, even once it has ended.
    #[test]
    fn a_call_is_one_call_with_one_set_of_arguments() {
        const ONE: &str = "{\"x\":1}";
        const SPACED: &str = "{ \"x\" : 1 }";
        const TWO: &str = "{\"x\":2}";
        let added = || at(0, "added", call_item("", None));
        let renamed = |field: &str, to: &str| {
            let mut item = call_item(ONE, None);
            item[field] = json!(to);
            item
        };
        let end = |output: JsonValue| ended(false, output);
        let given = || at(0, "added", call_item(ONE, None));
        for (label, events) in [
            (
                "start and item",
                vec![given(), at(0, "done", call_item(TWO, Some("completed")))],
            ),
            (
                "start and deltas",
                vec![given(), arguments_delta(TWO), end(json!([]))],
            ),
            (
                "whole and then cut",
                vec![
                    at(0, "done", call_item(ONE, Some("completed"))),
                    ended(true, json!([call_item(ONE, Some("incomplete"))])),
                ],
            ),
            (
                "start and a piece of it",
                vec![given(), arguments_done("{\"x\":"), end(json!([]))],
            ),
            ("done before its start", vec![arguments_done(ONE), added()]),
            (
                "deltas and done",
                vec![
                    added(),
                    arguments_delta(ONE),
                    arguments_done(TWO),
                    at(0, "done", call_item("", None)),
                    end(json!([])),
                ],
            ),
            (
                "deltas and item",
                vec![
                    added(),
                    arguments_delta(ONE),
                    at(0, "done", call_item(TWO, Some("completed"))),
                ],
            ),
            (
                "done and item",
                vec![
                    added(),
                    arguments_done(ONE),
                    at(0, "done", call_item(TWO, Some("completed"))),
                ],
            ),
            (
                "item and terminal",
                vec![
                    added(),
                    at(0, "done", call_item(ONE, Some("completed"))),
                    end(json!([call_item(TWO, None)])),
                ],
            ),
            (
                "an empty call and terminal",
                vec![
                    at(0, "done", call_item("", Some("completed"))),
                    end(json!([call_item(ONE, None)])),
                ],
            ),
            (
                "another id",
                vec![added(), at(0, "done", renamed("call_id", "b"))],
            ),
            (
                "another name",
                vec![added(), at(0, "done", renamed("name", "g"))],
            ),
            (
                "another id in the terminal",
                vec![
                    added(),
                    at(0, "done", call_item(ONE, Some("completed"))),
                    end(json!([renamed("call_id", "b")])),
                ],
            ),
            (
                "another name in the terminal",
                vec![
                    added(),
                    at(0, "done", call_item(ONE, Some("completed"))),
                    end(json!([renamed("name", "g")])),
                ],
            ),
            (
                "a second start",
                vec![added(), at(0, "added", renamed("name", "g"))],
            ),
            (
                "another namespace",
                vec![
                    at(0, "added", renamed("namespace", "n")),
                    at(0, "done", renamed("namespace", "m")),
                ],
            ),
            (
                "a namespace after the end",
                vec![
                    added(),
                    at(0, "done", call_item(ONE, Some("completed"))),
                    end(json!([renamed("namespace", "n")])),
                ],
            ),
        ] {
            let error = project_events(&events).unwrap_err().to_string();
            assert!(error.contains("function"), "{label}: {error}");
        }
        for (label, events) in [
            (
                "a piece of its start again",
                vec![given(), arguments_delta("{\"x\":"), end(json!([]))],
            ),
            (
                "only its start",
                vec![
                    given(),
                    arguments_delta("{}"),
                    at(0, "done", call_item("", None)),
                    end(json!([])),
                ],
            ),
            (
                "spaced",
                vec![
                    added(),
                    arguments_done(ONE),
                    at(0, "done", call_item(SPACED, None)),
                    end(json!([call_item(SPACED, None)])),
                ],
            ),
            (
                "placeholders",
                vec![
                    added(),
                    arguments_delta("{}"),
                    arguments_done(ONE),
                    at(0, "done", call_item("{}", None)),
                    end(json!([call_item("", None)])),
                ],
            ),
            (
                "no names again",
                vec![
                    added(),
                    at(0, "done", {
                        let mut item = renamed("call_id", "");
                        item["name"] = json!("");
                        item
                    }),
                    end(json!([call_item(ONE, None)])),
                ],
            ),
        ] {
            let projected = project_events(&events).unwrap_or_else(|e| panic!("{label}: {e}"));
            let ends: Vec<_> = projected
                .iter()
                .filter_map(|event| match event {
                    OutputEvent::ToolCallEnd(end) => Some(&end.arguments),
                    _ => None,
                })
                .collect();
            assert_eq!(ends, [&json!({"x": 1})], "{label}");
        }
    }

    /// A call without arguments or a status is empty if the response went on
    /// after it, and else as the terminal tells.
    #[test]
    fn a_call_without_arguments_waits_for_what_follows() {
        let other = |status: Option<&str>| {
            let mut item = call_item("", status);
            item["call_id"] = json!("b");
            item
        };
        let completeness = |events: &[JsonValue]| -> Vec<bool> {
            let projected = project_events(events).unwrap();
            let ends = projected.iter().filter_map(|event| match event {
                OutputEvent::ToolCallEnd(end) => Some(!end.incomplete),
                _ => None,
            });
            ends.collect()
        };
        let added = || at(0, "added", call_item("", None));
        let done = |status| at(0, "done", call_item("", status));
        for (label, events, expected) in [
            (
                "only the terminal, cut",
                vec![added(), ended(true, json!([call_item("", None)]))],
                vec![false],
            ),
            (
                "done, cut",
                vec![added(), done(None), ended(true, json!([]))],
                vec![false],
            ),
            (
                "a placeholder, cut",
                vec![
                    added(),
                    arguments_delta("{}"),
                    done(None),
                    ended(true, json!([])),
                ],
                vec![false],
            ),
            (
                "half an object, cut",
                vec![
                    added(),
                    arguments_delta("{\"x\":"),
                    ended(true, json!([call_item("{\"x\":", None)])),
                ],
                vec![false],
            ),
            (
                "whole, cut",
                vec![
                    added(),
                    at(0, "done", call_item("{\"x\":1}", None)),
                    ended(true, json!([])),
                ],
                vec![true],
            ),
            (
                "completed, cut",
                vec![added(), done(Some("completed")), ended(true, json!([]))],
                vec![true],
            ),
            (
                "done, completed",
                vec![added(), done(None), ended(false, json!([]))],
                vec![true],
            ),
            (
                "only the terminal, completed",
                vec![added(), ended(false, json!([call_item("", None)]))],
                vec![true],
            ),
            (
                "an earlier call, cut",
                vec![
                    added(),
                    done(None),
                    at(1, "added", other(None)),
                    at(1, "done", other(None)),
                    ended(true, json!([])),
                ],
                vec![true, false],
            ),
            (
                "an earlier call in the terminal alone, cut",
                vec![ended(true, json!([call_item("", None), other(None)]))],
                vec![true, false],
            ),
        ] {
            assert_eq!(completeness(&events), expected, "{label}");
        }
    }

    /// Each item and part of the terminal is held against what was delivered
    /// of it: what is new is delivered, and nothing twice.
    #[test]
    fn the_terminal_completes_each_item_for_itself() {
        let sealed = json!({"type": "reasoning", "id": "rs", "encrypted_content": "S",
                            "summary": [{"type": "summary_text", "text": "why"}]});
        let message = message_item("m", "completed", Some("hello"));
        let refusal = json!({"type": "message", "id": "r", "role": "assistant",
                             "content": [{"type": "refusal", "refusal": "no"}]});
        let call = call_item("{\"x\":1}", Some("completed"));
        let search = json!({"type": "web_search_call", "id": "ws", "status": "completed"});
        let all = json!([sealed, message, call, refusal, search]);
        let text = |index: usize, delta: &str| {
            json!({"type": "response.output_text.delta", "output_index": index,
                   "content_index": 0, "delta": delta})
        };
        let summary = json!({"type": "response.reasoning_summary_text.delta", "output_index": 0,
                             "item_id": "rs", "summary_index": 0, "delta": "wh"});
        let end = ended(false, all.clone());
        let items: Vec<_> = all.as_array().unwrap().clone();
        let repeats = (0..5).flat_map(|at_| {
            [
                at(at_, "done", items[at_].clone()),
                at(at_, "done", items[at_].clone()),
            ]
        });
        for (label, before) in [
            ("nothing", vec![]),
            ("a prefix of the message", vec![text(1, "hel")]),
            ("the whole message", vec![text(1, "hello")]),
            (
                "a reasoning start",
                vec![at(
                    0,
                    "added",
                    json!({"type": "reasoning", "id": "rs", "summary": []}),
                )],
            ),
            ("a prefix of the reasoning", vec![summary.clone()]),
            ("a prefix of both", vec![summary, text(1, "hel")]),
            ("only the call", vec![at(2, "done", items[2].clone())]),
            ("everything, twice", repeats.collect()),
        ] {
            let mut events = before;
            events.push(end.clone());
            let projected = project_events(&events).unwrap_or_else(|e| panic!("{label}: {e}"));
            let mut texts = BTreeMap::<String, String>::new();
            let (mut calls, mut sealed_items, mut searches) = (0, 0, 0);
            for event in &projected {
                match event {
                    OutputEvent::TextDelta { delta, channel, .. } => {
                        *texts.entry(format!("{channel:?}")).or_default() += delta
                    }
                    OutputEvent::ToolCallEnd(_) => calls += 1,
                    OutputEvent::ReasoningItem(_) => sealed_items += 1,
                    OutputEvent::ProviderItem(ProviderItem::Done(_)) => searches += 1,
                    _ => {}
                }
            }
            let texts: Vec<_> = texts.values().map(String::as_str).collect();
            assert_eq!(texts, ["hello", "why", "no"], "{label}: {projected:?}");
            assert_eq!((calls, sealed_items, searches), (1, 1, 1), "{label}");
            if label == "a prefix of both" {
                let sealed = |event: &OutputEvent| matches!(event, OutputEvent::ReasoningItem(_));
                assert_eq!(projected.iter().position(sealed), Some(3), "{projected:?}");
            }
        }

        // A terminal that leaves out an item has another in its place.
        let other = message_item("n", "completed", Some("bye"));
        let mut named = text(0, "hello");
        named["item_id"] = json!("m");
        for (first, output) in [
            (at(0, "done", message.clone()), json!([other])),
            (at(0, "done", message.clone()), json!([other, message])),
            (named.clone(), json!([other])),
        ] {
            let events = [first, ended(false, output)];
            let projected = project_events(&events).unwrap();
            let said = projected.iter().filter_map(|event| match event {
                OutputEvent::TextDelta { delta, .. } => Some(delta.as_str()),
                _ => None,
            });
            assert_eq!(said.collect::<Vec<_>>(), ["hello", "bye"]);
        }

        // Text cannot go before text that the recipient already has.
        let part = |text: &str| json!({"type": "output_text", "text": text});
        let no = json!({"type": "refusal", "refusal": "no"});
        let around = json!([part("A"), no, part("B")]);
        for (second, content) in [
            (json!(2), around.clone()),
            (json!(1), around.clone()),
            (json!(null), around),
            (json!(1), json!([part("AX"), part("B")])),
        ] {
            let mut later = text(0, "B");
            later["content_index"] = second;
            let item = json!({"type": "message", "content": content});
            let error = project_events(&[text(0, "A"), later, at(0, "done", item)]).unwrap_err();
            assert!(error.to_string().contains("before one already"), "{error}");
        }

        let refusal = json!({"type": "response.refusal.delta", "output_index": 0,
                             "content_index": 0, "delta": "no"});
        assert!(project_events(&[text(0, "A"), refusal, end]).is_err());

        // Text under another id is another item's.
        let mut done = json!({"type": "response.output_text.done", "output_index": 0,
                              "content_index": 0, "item_id": "n", "text": "bye"});
        let events = |done| [named.clone(), done, ended(false, json!([other]))];
        let error = project_events(&events(done.clone())).unwrap_err();
        assert!(error.to_string().contains("changed its id"), "{error}");
        done["item_id"] = json!("m");
        project_events(&events(done)).unwrap();

        // A vendor that leaves its reasoning out of the terminal numbers the
        // rest differently, with or without ids.
        for id in [true, false] {
            let mut item = message.clone();
            if !id {
                item.as_object_mut().unwrap().remove("id");
            }
            let mut added = message_item("m", "in_progress", None);
            added["content"] = json!([]);
            let events = [
                at(0, "added", json!({"type": "reasoning", "summary": []})),
                at(1, "added", added),
                text(1, "hello"),
                ended(false, json!([item, call])),
            ];
            let projected = project_events(&events).unwrap();
            let said = projected
                .iter()
                .filter(|event| matches!(event, OutputEvent::TextDelta { .. }));
            assert_eq!(said.count(), 1, "{projected:?}");
        }
    }

    /// A refusal is one, whether or not its words were cut.
    #[test]
    fn a_cut_refusal_is_a_refusal() {
        let refusal = json!({"type": "response.refusal.delta", "output_index": 0, "delta": "I ca"});
        for cut in [true, false] {
            let projected = project_events(&[refusal.clone(), ended(cut, json!([]))]).unwrap();
            assert!(matches!(
                projected.last(),
                Some(OutputEvent::Finished {
                    stop_reason: StopReason::ContentFilter,
                    ..
                })
            ));
        }
        // A part without words declines nothing.
        let empty = json!({"type": "message", "content": [
            {"type": "output_text", "text": "yes"}, {"type": "refusal", "refusal": ""}]});
        let projected = project_events(&[ended(false, json!([empty]))]).unwrap();
        assert!(matches!(
            projected.last(),
            Some(OutputEvent::Finished {
                stop_reason: StopReason::EndOfText,
                ..
            })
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
