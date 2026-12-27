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

    fn j(s: &str) -> JsonValue {
        serde_json::from_str(s).unwrap()
    }
    fn sse(evs: &[JsonValue]) -> Vec<u8> {
        let mut s = String::new();
        for e in evs {
            let t = e["type"].as_str().unwrap();
            s.push_str(&format!("event: {t}\ndata: {e}\n\n"));
        }
        s.into_bytes()
    }
    fn run_c(chunks: &[&[u8]]) -> AdaptorResult<Vec<OutputEvent>> {
        let (mut dec, mut out) = (ResponsesDecoder::default(), Vec::new());
        for c in chunks {
            out.extend(dec.push(c)?);
        }
        out.extend(dec.finish()?);
        Ok(out)
    }
    fn run(evs: &[JsonValue]) -> AdaptorResult<Vec<OutputEvent>> {
        run_c(&[&sse(evs)])
    }
    fn run_l(lines: &[String]) -> AdaptorResult<Vec<OutputEvent>> {
        run(&lines.iter().map(|s| j(s)).collect::<Vec<_>>())
    }
    fn base() -> Vec<JsonValue> {
        let s = "{\"type\":\"response.created\",\"response\":{\"id\":\"r1\",\"object\":\"response\",\"status\":\"in_progress\",\"model\":\"gpt-5.5-codex\",\"output\":[]}}\n{\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"message\",\"id\":\"m1\",\"status\":\"in_progress\",\"role\":\"assistant\",\"content\":[]}}\n{\"type\":\"response.content_part.added\",\"item_id\":\"m1\",\"output_index\":0,\"content_index\":0,\"part\":{\"type\":\"output_text\",\"text\":\"\",\"annotations\":[]}}\n{\"type\":\"response.output_text.delta\",\"item_id\":\"m1\",\"output_index\":0,\"content_index\":0,\"delta\":\"hel\"}\n{\"type\":\"response.output_text.delta\",\"item_id\":\"m1\",\"output_index\":0,\"content_index\":0,\"delta\":\"lo\"}\n{\"type\":\"response.output_text.done\",\"item_id\":\"m1\",\"output_index\":0,\"content_index\":0,\"text\":\"hello\"}\n{\"type\":\"response.content_part.done\",\"item_id\":\"m1\",\"output_index\":0,\"content_index\":0,\"part\":{\"type\":\"output_text\",\"text\":\"hello\",\"annotations\":[]}}\n{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"message\",\"id\":\"m1\",\"status\":\"completed\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"hello\",\"annotations\":[]}]}}\n{\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"object\":\"response\",\"status\":\"completed\",\"model\":\"gpt-5.5-codex\",\"output\":[{\"type\":\"message\",\"id\":\"m1\",\"status\":\"completed\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"hello\",\"annotations\":[]}]}],\"usage\":{\"input_tokens\":1,\"output_tokens\":2,\"total_tokens\":3}}}";
        s.lines().map(j).collect()
    }
    fn incomp(mut evs: Vec<JsonValue>, reason: &str) -> Vec<JsonValue> {
        let last = evs.last_mut().unwrap();
        last["type"] = json!("response.incomplete");
        last["response"]["status"] = json!("incomplete");
        last["response"]["incomplete_details"] = json!({"reason": reason});
        evs
    }
    fn rm(v: &mut JsonValue, ks: &str) {
        let o = v.as_object_mut().unwrap();
        for k in ks.split(',') {
            o.remove(k);
        }
    }
    fn fc(id: &str, name: &str, ns: &str, args: &str, st: &str) -> String {
        let mut o =
            json!({"type": "function_call", "call_id": id, "name": name, "arguments": args});
        for (k, v) in [("namespace", ns), ("status", st)] {
            if !v.is_empty() {
                o[k] = json!(v);
            }
        }
        o.to_string()
    }
    fn oa(i: usize, it: &str) -> String {
        format!(r#"{{"type":"response.output_item.added","output_index":{i},"item":{it}}}"#)
    }
    fn od(i: usize, it: &str) -> String {
        format!(r#"{{"type":"response.output_item.done","output_index":{i},"item":{it}}}"#)
    }
    fn fd(i: usize, d: &str) -> String {
        let p = r#"{"type":"response.function_call_arguments.delta","output_index":"#;
        format!(r#"{p}{i},"delta":{}}}"#, json!(d))
    }
    fn fa(i: usize, a: &str) -> String {
        let p = r#"{"type":"response.function_call_arguments.done","output_index":"#;
        format!(r#"{p}{i},"arguments":{}}}"#, json!(a))
    }
    fn term(k: &str, out: &str) -> String {
        let o = (!out.is_empty()).then(|| format!(r#""output":[{out}],"#));
        let i =
            (k != "completed").then_some(r#""incomplete_details":{"reason":"max_output_tokens"},"#);
        let (o, i) = (o.as_deref().unwrap_or(""), i.unwrap_or(""));
        format!(r#"{{"type":"response.{k}","response":{{{o}{i}"usage":{{"output_tokens":1}}}}}}"#)
    }
    fn ok_t(out: &str) -> String {
        term("completed", out)
    }
    fn ic_t(out: &str) -> String {
        term("incomplete", out)
    }
    fn fin(evs: &[OutputEvent]) -> (StopReason, Usage) {
        let Some(OutputEvent::Finished { stop_reason, usage }) = evs.last() else {
            panic!()
        };
        (*stop_reason, usage.unwrap())
    }
    fn tc_ends(evs: &[OutputEvent]) -> Vec<&crate::ToolCallEnd> {
        let mut out = Vec::new();
        for e in evs {
            if let OutputEvent::ToolCallEnd(c) = e {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn chunks_ignored_fields_and_terminal_failures() {
        let bytes = sse(&base());
        let exp = run_c(&[&bytes]).unwrap();
        let split = [&bytes[..17], &bytes[17..103], &bytes[103..]];
        assert!(exp.len() == 3 && exp == run_c(&split).unwrap());

        let (mut u_ev, mut u_f, mut min) = (base(), base(), base());
        let meta = json!({"type": "response.metadata", "metadata": {"x": 1}});
        u_ev.insert(1, meta);
        for e in &mut u_f {
            e["safety_buffering"] = json!(false);
        }
        u_f[8]["response"]["usage"]["output_tokens_details"] = json!({"reasoning_tokens": 0});
        for e in &mut min {
            rm(e, "item_id,content_index");
        }
        for i in [0, 8] {
            rm(&mut min[i]["response"], "id,object,model,output");
        }
        for i in [1, 7] {
            rm(&mut min[i]["item"], "id");
        }
        for evs in [u_ev, u_f, min] {
            assert_eq!(run(&evs).unwrap(), exp);
        }

        let bad_m = format!("secret\n{}", "🧨".repeat(1_024));
        let ns = "ended without a terminal|upstream Responses failure|upstream Responses failure|unknown reason|no output token usage|no output token usage|continued after its terminal";
        for (k, needle) in ns.split('|').enumerate() {
            let mut v = base();
            match k {
                0 => drop(v.pop()),
                1 => {
                    v[8] = json!({"type": "response.failed", "response": {"error": {"message": bad_m}}})
                }
                2 => v[8] = json!({"type": "error", "message": bad_m}),
                3 => v = incomp(v, &bad_m),
                4 => rm(&mut v[8]["response"], "usage"),
                5 => rm(&mut v[8]["response"]["usage"], "output_tokens"),
                _ => v.push(v[8].clone()),
            }
            let err = run(&v).unwrap_err().to_string();
            let diag = err.strip_prefix("invalid wire response: ").unwrap();
            assert!(diag.len() <= 512 && err.contains(needle) && !err.contains("secret"));
        }

        let (sr, u) = fin(&run(&incomp(base(), "content_filter")).unwrap());
        assert!(sr == StopReason::ContentFilter && u.input_tokens == Some(1));
        let mut cap = incomp(base(), "max_output_tokens");
        cap[8]["response"]["usage"]["output_tokens"] = json!(9);
        let (sr, u) = fin(&run(&cap).unwrap());
        assert!(sr == StopReason::MaxOutputTokens && u.output_tokens == Some(9));
    }

    #[test]
    fn reasoning_calls_agreement_and_cut_status() {
        let r0 = r#"{"type":"reasoning","id":"r1","status":"completed","summary":[]}"#;
        let r0d = r#"{"type":"reasoning","id":"r1","status":"completed","summary":[{"type":"summary_text","text":"think"}]}"#;
        let rd = r#"{"type":"response.reasoning_summary_text.delta","item_id":"r1","output_index":0,"summary_index":0,"delta":"think"}"#;
        let (x1, x2) = (r#"{"x":1}"#, r#"{"x":2}"#);
        let c1 = fc("c1", "lookup", "", "", "completed");
        let c1d = fc("c1", "lookup", "", x1, "completed");
        let (d1, d2, a1, od1) = (fd(1, "{\"x\":"), fd(1, "1}"), fa(1, x1), od(1, &c1d));
        let mut seq = vec![oa(0, r0), rd.into(), od(0, r0d), oa(1, &c1)];
        seq.extend([d1, d2, a1, od1, ok_t("")]);
        let out = run_l(&seq).unwrap();
        use ProviderItem::Added;
        assert!(matches!(out[0], OutputEvent::ProviderItem(Added(_))));
        assert!(matches!(&out[1], OutputEvent::TextDelta { delta, .. } if delta == "think"));
        assert!(matches!(&out[2], OutputEvent::ToolCallStart(c) if c.name == "lookup"));
        assert_eq!(tc_ends(&out)[0].arguments, j(x1));

        let full = r#"{"ok":true}"#;
        let rows = "{}|F||collab||F\n|F|||collab|F\n||F|collab|collab|F\n{\"ok\":,true}||{}|collab||F\n{\"ok\":|F|F|collab||F\n{,}|||collab||{}\nF||{ \"ok\": true }|collab||F\n|||collab||{}";
        for row in rows.lines() {
            let r = row.replace('F', full);
            let ps: Vec<_> = r.split('|').collect();
            let mut v = vec![oa(0, &fc("c", "s", ps[3], "", ""))];
            for d in ps[0].split(',').filter(|s| !s.is_empty()) {
                v.push(fd(0, d));
            }
            if !ps[1].is_empty() {
                v.push(fa(0, ps[1]));
            }
            v.extend([od(0, &fc("c", "s", ps[4], ps[2], "")), ok_t("")]);
            let p = run_l(&v).unwrap();
            let mut got = String::new();
            for e in &p {
                if let OutputEvent::ToolCallArgumentsDelta(d) = e {
                    got.push_str(&d.delta);
                }
            }
            let tc = tc_ends(&p)[0];
            assert!(got == ps[5] && tc.arguments == parse_arguments(ps[5]));
            assert_eq!(tc.namespace.as_deref(), Some("collab"));
        }

        let a0 = |a| oa(0, &fc("a", "f", "", a, ""));
        let d0 = |a| od(0, &fc("a", "f", "", a, ""));
        let dc = |a| od(0, &fc("a", "f", "", a, "completed"));
        let m_hi = r#"{"type":"message","id":"m","status":"completed","role":"assistant","content":[{"type":"output_text","text":"hi","annotations":[]}]}"#;
        let term_s = ok_t(&format!("{m_hi},{}", fc("a", "f", "", x1, "")));
        let td0 = r#"{"type":"response.output_text.delta","output_index":0,"delta":"hi"}"#;
        let pre = [td0.into(), oa(1, &fc("a", "f", "", "", "")), term_s.clone()];
        assert_eq!(run_l(&[term_s]).unwrap(), run_l(&pre).unwrap());
        assert!(tc_ends(&run_l(&[a0(x1), ic_t("")]).unwrap())[0].incomplete);

        let late = sse(&[j(&fd(0, "}"))]);
        for bef in [vec![a0(""), d0(x1)], vec![dc("")], vec![a0(""), fa(0, x1)]] {
            let first = sse(&bef.iter().map(|s| j(s)).collect::<Vec<_>>());
            let mut dec = ResponsesDecoder::default();
            dec.push(&first).unwrap();
            let err = dec.push(&late).unwrap_err().to_string();
            assert!(err.contains("after they were done"));
            let all = [first, late.clone()].concat();
            let e2 = ResponsesDecoder::default().push(&all).unwrap_err();
            assert_eq!(e2.to_string(), err);
        }

        let err = |ls: &[String]| assert!(run_l(ls).unwrap_err().to_string().contains("function"));
        err(&[a0(x1), dc(x2)]);
        err(&[a0(x1), fd(0, x2), ok_t("")]);
        err(&[dc(x1), ic_t(&fc("a", "f", "", x1, "incomplete"))]);
        err(&[a0(x1), fa(0, "{\"x\":"), ok_t("")]);
        err(&[fa(0, x1)]);
        err(&[a0(""), fd(0, x1), fa(0, x2), d0(""), ok_t("")]);
        err(&[dc(""), ok_t(&fc("a", "f", "", x1, ""))]);
        err(&[a0(""), od(0, &fc("b", "f", "", x1, ""))]);
        err(&[a0(""), od(0, &fc("a", "g", "", x1, ""))]);
        let na = oa(0, &fc("a", "f", "n", "", ""));
        let nb = od(0, &fc("a", "f", "m", "", ""));
        err(&[na, nb]);
        err(&[dc(x1), ok_t(&fc("a", "f", "n", x1, ""))]);

        let ok = |ls: &[String]| {
            let evs = run_l(ls).unwrap();
            let args: Vec<_> = tc_ends(&evs).iter().map(|c| c.arguments.clone()).collect();
            assert_eq!(args, [j(x1)]);
        };
        ok(&[a0(x1), fd(0, "{\"x\":"), ok_t("")]);
        let t_em = ok_t(&fc("a", "f", "", "", ""));
        ok(&[a0(""), fd(0, "{}"), fa(0, x1), d0("{ \"x\" : 1 }"), t_em]);
        let ed = od(0, &fc("", "", "", "", ""));
        let tx = ok_t(&fc("a", "f", "", x1, ""));
        ok(&[a0(""), ed, tx]);

        let cmp = |ls: &[String], exp: &[bool]| {
            let evs = run_l(ls).unwrap();
            let got: Vec<_> = tc_ends(&evs).iter().map(|c| !c.incomplete).collect();
            assert_eq!(got, exp);
        };
        cmp(&[a0(""), fd(0, "{}"), d0(""), ic_t("")], &[false]);
        let icp = ic_t(&fc("a", "f", "", "{\"x\":", ""));
        cmp(&[a0(""), fd(0, "{\"x\":"), icp], &[false]);
        cmp(&[a0(""), d0(x1), ic_t("")], &[true]);
        cmp(&[a0(""), dc(""), ic_t("")], &[true]);
        cmp(&[a0(""), d0(""), ok_t("")], &[true]);
        let two = format!("{},{}", fc("a", "f", "", "", ""), fc("b", "f", "", "", ""));
        cmp(&[ic_t(&two)], &[true, false]);
    }

    #[test]
    fn terminal_reconciliation_refusals_and_namespace_status() {
        let f_done = fc("a", "f", "", r#"{"x":1}"#, "completed");
        let e5s = format!(
            r#"{{"type":"reasoning","id":"rs","encrypted_content":"S","summary":[{{"type":"summary_text","text":"why"}}]}},{{"type":"message","id":"m","status":"completed","role":"assistant","content":[{{"type":"output_text","text":"hello","annotations":[]}}]}},{f_done},{{"type":"message","id":"r","role":"assistant","content":[{{"type":"refusal","refusal":"no"}}]}},{{"type":"web_search_call","id":"ws","status":"completed"}}"#
        );
        let end5 = ok_t(&e5s);
        let p0 = r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"item_id":"rs","summary_index":0,"delta":"wh"}"#;
        let p1 = r#"{"type":"response.output_text.delta","output_index":1,"content_index":0,"delta":"hel"}"#;
        let r0 = (false, vec![]);
        let r1 = (true, vec![p0.into(), p1.into()]);
        let r2 = (false, vec![od(2, &f_done)]);
        for (chk, mut pre) in [r0, r1, r2] {
            pre.push(end5.clone());
            let out = run_l(&pre).unwrap();
            let (mut ts, mut c) = ([String::new(), String::new(), String::new()], [0, 0, 0]);
            for e in &out {
                match e {
                    OutputEvent::TextDelta { delta, channel, .. } => {
                        let k = usize::from(*channel == TextChannel::Reasoning)
                            + 2 * usize::from(*channel == TextChannel::Refusal);
                        ts[k] += delta;
                    }
                    OutputEvent::ToolCallEnd(_) => c[0] += 1,
                    OutputEvent::ReasoningItem(_) => c[1] += 1,
                    OutputEvent::ProviderItem(ProviderItem::Done(_)) => c[2] += 1,
                    _ => {}
                }
            }
            assert!(ts == ["hello", "why", "no"] && c == [1, 1, 1]);
            let is_ri = |e: &OutputEvent| matches!(e, OutputEvent::ReasoningItem(_));
            assert!(!chk || out.iter().position(is_ri) == Some(3));
        }

        let tp = r#"{"type":"response.output_text.delta","output_index":0,"content_index":"#;
        let td = |ci, d| format!(r#"{tp}{ci},"delta":"{d}"}}"#);
        let m_om = r#"{"type":"response.output_text.delta","output_index":0,"content_index":0,"item_id":"m","delta":"hello"}"#;
        let m_n = r#"{"type":"message","id":"n","status":"completed","role":"assistant","content":[{"type":"output_text","text":"bye","annotations":[]}]}"#;
        let mut said = Vec::new();
        for e in run_l(&[m_om.into(), ok_t(m_n)]).unwrap() {
            if let OutputEvent::TextDelta { delta, .. } = e {
                said.push(delta);
            }
        }
        assert_eq!(said, ["hello", "bye"]);

        let m1 = r#"{"type":"message","content":[{"type":"output_text","text":"A"},{"type":"refusal","refusal":"no"},{"type":"output_text","text":"B"}]}"#;
        let m2 = r#"{"type":"message","content":[{"type":"output_text","text":"AX"},{"type":"output_text","text":"B"}]}"#;
        let b1 = [td(0, "A"), td(2, "B"), od(0, m1)];
        let b2 = [td(0, "A"), td(1, "B"), od(0, m2)];
        for b in [b1, b2] {
            let e = run_l(&b).unwrap_err();
            assert!(e.to_string().contains("before one already"));
        }
        let rf =
            r#"{"type":"response.refusal.delta","output_index":0,"content_index":0,"delta":"no"}"#;
        assert!(run_l(&[td(0, "A"), rf.into(), end5]).is_err());

        let im = m_om.to_owned();
        let id = r#"{"type":"response.output_text.done","output_index":0,"content_index":0,"item_id":"n","text":"bye"}"#.to_owned();
        let e = run_l(&[im.clone(), id.clone(), ok_t("")]).unwrap_err();
        assert!(e.to_string().contains("changed its id"));
        run_l(&[im, id.replace("\"n\"", "\"m\""), ok_t("")]).unwrap();

        let mp = r#"{"type":"message","#;
        let mt = r#""status":"completed","role":"assistant","content":[{"type":"output_text","text":"hello"}]}"#;
        let is_t = |e: &&OutputEvent| matches!(e, OutputEvent::TextDelta { .. });
        for keep in [true, false] {
            let id_f = ["", r#""id":"m","#][usize::from(keep)];
            let ma = r#"{"type":"message","id":"m","status":"in_progress","role":"assistant","content":[]}"#;
            let t_d = r#"{"type":"response.output_text.delta","output_index":1,"content_index":0,"delta":"hello"}"#;
            let me = format!("{mp}{id_f}{mt}");
            let rs = oa(0, r#"{"type":"reasoning","summary":[]}"#);
            let evs = run_l(&[rs, oa(1, ma), t_d.into(), ok_t(&me)]).unwrap();
            assert_eq!(evs.iter().filter(is_t).count(), 1);
        }

        use TextChannel::Output;
        let rfd = r#"{"type":"response.refusal.delta","output_index":0,"delta":"declined"}"#;
        let is_o = |e: &OutputEvent| matches!(e, OutputEvent::TextDelta { channel, .. } if *channel == Output);
        for t in [ok_t(""), ic_t("")] {
            let o = run_l(&[rfd.into(), t]).unwrap();
            assert!(fin(&o).0 == StopReason::ContentFilter && !o.iter().any(is_o));
        }
        let emp = r#"{"type":"message","content":[{"type":"output_text","text":"yes"},{"type":"refusal","refusal":""}]}"#;
        assert_eq!(fin(&run_l(&[ok_t(emp)]).unwrap()).0, StopReason::EndOfText);

        for (ans, st) in [("collab", "completed"), ("", "incomplete")] {
            let a = oa(0, &fc("c1", "spawn", ans, "", ""));
            let d = od(0, &fc("c1", "spawn", "collab", "", st));
            let evs = run_l(&[a, fd(0, "{}"), d, ok_t("")]).unwrap();
            let tc = tc_ends(&evs)[0];
            assert!(tc.namespace.as_deref() == Some("collab") && tc.arguments == json!({}));
            assert_eq!(tc.incomplete, st == "incomplete");
        }
    }
}
