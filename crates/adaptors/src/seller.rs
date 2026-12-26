//! Seller dialects. The buyer encodes a canonical request in the vendor
//! protocol a seller speaks and decodes the vendor's stream back into
//! canonical events; the seller signs the vendor bytes as they were.
use crate::{
    AdaptorError, AdaptorResult, CanonicalExecution, ContentPart, InputItem, OutputEvent,
    ToolCallEnd, ToolCallStart, ToolChoice,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};
use std::collections::{BTreeMap, BTreeSet};

pub use hellas_fetch::dialect::{Dialect, Quirk};

/// The protocol a seller speaks, as its vendor speaks it: one wire format of
/// the signed operation and the operation's quirks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seller {
    pub dialect: Dialect,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub quirks: BTreeSet<Quirk>,
}

/// A request encoded for one seller, and what decoding its response needs.
pub struct Encoded {
    pub body: JsonMap<String, JsonValue>,
    dialect: Dialect,
    names: BTreeMap<String, (String, String)>,
}

impl Seller {
    /// Whether a request in this seller's own dialect must be encoded anew
    /// rather than sent as the client wrote it.
    pub fn requires_rewrite(&self, canonical: &CanonicalExecution) -> bool {
        let namespaces = (self.dialect != Dialect::OpenaiResponses
            || self.quirks.contains(&Quirk::NoNamespaces))
            && (canonical.tools.iter().any(|tool| tool.namespace.is_some())
                || matches!(&canonical.input, crate::Input::Items(items) if items.iter().any(|item| matches!(item, InputItem::ToolCall { namespace: Some(_), .. }))));
        let system = self.dialect == Dialect::AnthropicMessages
            && self.quirks.contains(&Quirk::HoistSystem)
            && crate::anthropic::seller::inner_system(canonical);
        namespaces || system
    }

    /// Encode `canonical` for this seller. `client` is the dialect the request
    /// arrived in, if any: only a request in the seller's own dialect may carry
    /// items and tools the canonical form keeps as vendor JSON. What the
    /// dialect cannot express is refused, never dropped.
    pub fn encode(
        self,
        canonical: &CanonicalExecution,
        client: Option<Dialect>,
    ) -> AdaptorResult<Encoded> {
        let Seller { dialect, quirks } = self;
        if canonical.previous_response_id.is_some() {
            return Err(refused("a stored previous response"));
        }
        refuse_choices(canonical)?;
        if dialect != Dialect::AnthropicMessages {
            refuse_silent_failures(canonical)?;
        }
        if dialect != Dialect::OpenaiResponses {
            refuse_includes(canonical)?;
        }
        let mut canonical = canonical.clone();
        if client == Some(Dialect::OpenaiChat) && dialect != Dialect::OpenaiChat {
            canonical.input =
                crate::openai::chat_completions::project_raw_messages(canonical.input)?;
        }
        let names = if dialect != Dialect::OpenaiResponses || quirks.contains(&Quirk::NoNamespaces)
        {
            flatten_namespaces(&mut canonical)?
        } else {
            BTreeMap::new()
        };
        let own = client == Some(dialect);
        let body = match dialect {
            Dialect::OpenaiChat => {
                crate::openai::chat_completions::seller::encode(&canonical, own)?
            }
            Dialect::OpenaiResponses => crate::openai::responses::seller::encode(&canonical, own)?,
            Dialect::AnthropicMessages => {
                crate::anthropic::seller::encode(&canonical, quirks.contains(&Quirk::HoistSystem))?
            }
        };
        Ok(Encoded {
            body,
            dialect,
            names,
        })
    }
}

impl Encoded {
    /// The decoder for the seller's response.
    pub fn decoder(self) -> Decoder {
        Decoder::new(self.dialect, self.names)
    }
}

impl Decoder {
    /// Read a same-protocol seller stream with unchanged tool names.
    pub fn for_dialect(dialect: Dialect) -> Self {
        Self::new(dialect, BTreeMap::new())
    }

    fn new(dialect: Dialect, names: BTreeMap<String, (String, String)>) -> Self {
        let inner: Box<dyn StreamDecoder> = match dialect {
            Dialect::OpenaiChat => {
                Box::<crate::openai::chat_completions::seller::Decoder>::default()
            }
            Dialect::OpenaiResponses => {
                Box::<crate::openai::responses::decoder::ResponsesDecoder>::default()
            }
            Dialect::AnthropicMessages => Box::<crate::anthropic::seller::Decoder>::default(),
        };
        Decoder {
            inner,
            names,
            namespaces: BTreeMap::new(),
            failure: None,
        }
    }
}

/// A vendor stream decoder.
pub(crate) trait StreamDecoder: Send {
    fn sse(&mut self) -> &mut crate::SseDecoder;

    /// Read one frame's JSON, or `None` for `[DONE]`.
    fn frame(
        &mut self,
        frame: Option<JsonValue>,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()>;

    /// Check that the stream is whole, and give its terminal.
    fn end(&mut self, events: &mut Vec<OutputEvent>) -> AdaptorResult<()>;

    /// Read `bytes`, or the end of the stream. `events` keeps what the frames
    /// before a failure gave.
    fn read(&mut self, bytes: Option<&[u8]>, events: &mut Vec<OutputEvent>) -> AdaptorResult<()> {
        let frames = match bytes {
            Some(bytes) => self.sse().push(bytes)?,
            None => self.sse().finish()?,
        };
        for frame in frames {
            self.frame(sse_json(frame)?, events)?;
        }
        match bytes {
            Some(_) => Ok(()),
            None => self.end(events),
        }
    }

    #[cfg(test)]
    fn push(&mut self, bytes: &[u8]) -> AdaptorResult<Vec<OutputEvent>> {
        let mut events = Vec::new();
        self.read(Some(bytes), &mut events).map(|()| events)
    }

    #[cfg(test)]
    fn finish(&mut self) -> AdaptorResult<Vec<OutputEvent>> {
        let mut events = Vec::new();
        self.read(None, &mut events).map(|()| events)
    }
}

/// Decodes a seller's response, restoring the namespaces its encoding flattened.
pub struct Decoder {
    inner: Box<dyn StreamDecoder>,
    names: BTreeMap<String, (String, String)>,
    /// The namespace of each restored call, by call index.
    namespaces: BTreeMap<usize, String>,
    /// What ended the stream after the events last returned.
    failure: Option<AdaptorError>,
}

impl Decoder {
    pub fn push(&mut self, bytes: &[u8]) -> AdaptorResult<Vec<OutputEvent>> {
        self.read(Some(bytes))
    }

    /// The rest of the stream at its end, the terminal last.
    pub fn finish(&mut self) -> AdaptorResult<Vec<OutputEvent>> {
        self.read(None)
    }

    /// The failure that followed the events last returned, if one did. One
    /// left here fails the next call.
    pub fn failure(&mut self) -> Option<AdaptorError> {
        self.failure.take()
    }

    fn read(&mut self, bytes: Option<&[u8]>) -> AdaptorResult<Vec<OutputEvent>> {
        if let Some(failure) = self.failure() {
            return Err(failure);
        }
        let mut events = Vec::new();
        match self.inner.read(bytes, &mut events) {
            Err(failure) if events.is_empty() => return Err(failure),
            result => self.failure = result.err(),
        }
        Ok(self.restore(events))
    }

    fn restore(&mut self, mut events: Vec<OutputEvent>) -> Vec<OutputEvent> {
        for event in &mut events {
            match event {
                OutputEvent::ToolCallStart(ToolCallStart { index, name, .. }) => {
                    if let Some((namespace, original)) = self.names.get(name.as_str()) {
                        self.namespaces.insert(*index, namespace.clone());
                        *name = original.clone();
                    }
                }
                OutputEvent::ToolCallEnd(ToolCallEnd {
                    index, namespace, ..
                }) => {
                    if let Some(restored) = self.namespaces.get(index) {
                        *namespace = Some(restored.clone());
                    }
                }
                _ => {}
            }
        }
        events
    }
}

/// Gives each namespaced tool, and each call of one, a flat name, and returns
/// the way back.
fn flatten_namespaces(
    canonical: &mut CanonicalExecution,
) -> AdaptorResult<BTreeMap<String, (String, String)>> {
    let mut names = BTreeMap::new();
    let flat = |namespace: &str, name: &str| format!("{namespace}__{name}");
    for tool in &mut canonical.tools {
        if let Some(namespace) = tool.namespace.take() {
            let name = flat(&namespace.name, &tool.name);
            names.insert(
                name.clone(),
                (namespace.name, std::mem::replace(&mut tool.name, name)),
            );
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    if canonical.tools.iter().any(|tool| !seen.insert(&tool.name)) {
        return Err(refused(
            "a flattened tool name that another tool already has",
        ));
    }
    if let ToolChoice::Tool { name, namespace } = &mut canonical.tool_choice {
        let namespace = namespace.take();
        // An unqualified name means the tool outside every namespace, if there
        // is one, and never picks between namespaces.
        let root = |tool: &crate::ToolSpec| tool.name == *name && !names.contains_key(name);
        if namespace.is_some() || !canonical.tools.iter().any(root) {
            let mut matching = names.iter().filter(|(_, (within, original))| {
                original == name
                    && namespace
                        .as_ref()
                        .is_none_or(|namespace| namespace == within)
            });
            match (matching.next(), matching.next()) {
                (Some((flat_name, _)), None) => *name = flat_name.clone(),
                (Some(_), Some(_)) => {
                    return Err(refused("a tool choice that several namespaces match"));
                }
                (None, _) if namespace.is_some() => {
                    return Err(refused("a tool choice outside the offered namespaces"));
                }
                (None, _) => {}
            }
        }
    }
    if let crate::Input::Items(items) = &mut canonical.input {
        for item in items {
            if let InputItem::ToolCall {
                name, namespace, ..
            } = item
                && let Some(namespace) = namespace.take()
            {
                *name = flat(&namespace, name);
            }
        }
    }
    Ok(names)
}

pub(crate) fn refused(feature: &str) -> AdaptorError {
    AdaptorError::unsupported(format!("this seller's protocol cannot express {feature}"))
}

/// Only a response relayed as its vendor wrote it holds several answers.
pub fn refuse_choices(canonical: &CanonicalExecution) -> AdaptorResult<()> {
    match canonical.sampling.choices {
        None | Some(1) => Ok(()),
        Some(_) => Err(AdaptorError::unsupported(
            "`n` must be 1 for a response the gateway translates or streams",
        )),
    }
}

/// Only a Responses seller knows the details its selectors name.
pub fn refuse_includes(canonical: &CanonicalExecution) -> AdaptorResult<()> {
    match canonical.include.first() {
        None => Ok(()),
        Some(selector) => Err(refused(&format!("`include` of `{selector}`"))),
    }
}

/// The canonical input as items.
pub(crate) fn items(canonical: &CanonicalExecution) -> std::borrow::Cow<'_, [InputItem]> {
    use crate::{Input, Message};
    match &canonical.input {
        Input::Text(text) => vec![InputItem::Message(Message::text("user", text.clone()))].into(),
        Input::Messages(messages) => {
            let items = messages.iter().cloned().map(InputItem::Message);
            items.collect::<Vec<_>>().into()
        }
        Input::Items(items) => items.into(),
    }
}

/// A failed tool call is told by its message where a protocol has no flag for
/// it, as Chat, Responses and chat templates have none. A failure without a
/// message would reach the model as a success.
pub fn refuse_silent_failures(canonical: &CanonicalExecution) -> AdaptorResult<()> {
    let silent = |item: &InputItem| {
        matches!(item, InputItem::ToolResult { output, is_error: Some(true), .. }
            if output.iter().all(|part|
                matches!(part, ContentPart::Text { text, .. } if text.trim().is_empty())))
    };
    if items(canonical).iter().any(silent) {
        return Err(AdaptorError::unsupported(
            "a failed tool result needs a message: this model's protocol has no error flag",
        ));
    }
    Ok(())
}

/// Usage without cache counts its input cannot contain. The answer was paid
/// for whole, so an inconsistent detail costs only itself.
pub(crate) fn consistent_usage(mut usage: crate::Usage) -> crate::Usage {
    let (read, written) = (usage.cached_input_tokens, usage.cache_write_input_tokens);
    let cached = read.unwrap_or(0).checked_add(written.unwrap_or(0));
    if (read.is_some() || written.is_some())
        && !cached.is_some_and(|cached| usage.input_tokens.is_some_and(|input| cached <= input))
    {
        tracing::warn!(?usage, "seller counts more cached than total input tokens");
        usage.cached_input_tokens = None;
        usage.cache_write_input_tokens = None;
    }
    usage
}

/// The text of content that must be text only, such as a tool result.
pub(crate) fn plain_text(parts: &[ContentPart], what: &str) -> AdaptorResult<String> {
    parts
        .iter()
        .map(|part| match part {
            ContentPart::Text { text, .. } => Ok(text.as_str()),
            _ => Err(refused(&format!("non-text {what}"))),
        })
        .collect()
}

/// An image as the URL OpenAI protocols take: its own, or its data inline.
pub(crate) fn image_url(
    uri: &Option<String>,
    media_type: &Option<String>,
    data: &Option<String>,
) -> AdaptorResult<String> {
    match (uri, data) {
        (Some(uri), _) => Ok(uri.clone()),
        (None, Some(data)) => Ok(format!(
            "data:{};base64,{data}",
            media_type.as_deref().unwrap_or("image/png")
        )),
        (None, None) => Err(refused("an image without a source")),
    }
}

/// Vendor JSON the canonical form does not type, as a seller sends it. An
/// explicit `null` on one of its fields means the field is absent, and an
/// absent field is left out.
pub(crate) fn forwarded(value: &JsonValue) -> JsonValue {
    match value {
        JsonValue::Object(fields) => JsonValue::Object(
            fields
                .iter()
                .filter(|(_, value)| !value.is_null())
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Sets each field that has a value.
pub(crate) fn insert_some<'a>(
    body: &mut JsonMap<String, JsonValue>,
    fields: impl IntoIterator<Item = (&'a str, Option<JsonValue>)>,
) {
    for (key, value) in fields {
        if let Some(value) = value {
            body.insert(key.into(), value);
        }
    }
}

/// The stop reason a client codec renders as `reason`.
pub(crate) fn stop_reason(
    reason: &str,
    rendered: fn(crate::StopReason) -> JsonValue,
) -> AdaptorResult<crate::StopReason> {
    use crate::StopReason::*;
    [EndOfText, MaxOutputTokens, ToolCall, ContentFilter]
        .into_iter()
        .find(|stop| rendered(*stop) == reason)
        .ok_or_else(|| AdaptorError::invalid_response(format!("unknown stop reason `{reason}`")))
}

/// Streamed text of the seller's block or item `index`, if there is any.
pub(crate) fn push_text(
    events: &mut Vec<OutputEvent>,
    index: usize,
    text: &JsonValue,
    channel: crate::TextChannel,
) {
    if let Some(text) = text.as_str().filter(|text| !text.is_empty()) {
        events.push(OutputEvent::TextDelta {
            index,
            delta: text.into(),
            channel,
        });
    }
}

/// Streamed tool calls by the vendor's key, each with its canonical index
/// and its arguments so far.
#[derive(Default)]
pub(crate) struct ToolCalls {
    open: BTreeMap<u64, (usize, String)>,
    started: usize,
}

impl ToolCalls {
    pub(crate) fn contains(&self, key: u64) -> bool {
        self.open.contains_key(&key)
    }

    pub(crate) fn start(
        &mut self,
        key: u64,
        id: Option<&str>,
        name: Option<&str>,
        events: &mut Vec<OutputEvent>,
    ) -> AdaptorResult<()> {
        let name =
            name.ok_or_else(|| AdaptorError::invalid_response("tool call without a name"))?;
        events.push(OutputEvent::ToolCallStart(ToolCallStart {
            index: self.started,
            id: id.map(str::to_owned),
            name: name.into(),
        }));
        self.open.insert(key, (self.started, String::new()));
        self.started += 1;
        Ok(())
    }

    pub(crate) fn arguments(&mut self, key: u64, delta: &str, events: &mut Vec<OutputEvent>) {
        if let Some((index, arguments)) = self.open.get_mut(&key)
            && !delta.is_empty()
        {
            arguments.push_str(delta);
            events.push(OutputEvent::ToolCallArgumentsDelta(
                crate::ToolCallArgumentsDelta {
                    index: *index,
                    delta: delta.into(),
                },
            ));
        }
    }

    /// Whether a call's arguments so far are all the seller will send.
    pub(crate) fn whole(&self, key: u64) -> bool {
        self.open.get(&key).is_some_and(|(_, sent)| {
            sent.is_empty() || serde_json::from_str::<serde::de::IgnoredAny>(sent).is_ok()
        })
    }

    /// End a call. One that streamed no arguments has `whole`, else none, which
    /// a client that only joins the pieces must also be told. A response that
    /// was `cut` leaves a call without JSON arguments unfinished.
    pub(crate) fn end(
        &mut self,
        key: u64,
        whole: Option<&JsonValue>,
        cut: bool,
        events: &mut Vec<OutputEvent>,
    ) {
        if self.open.get(&key).is_some_and(|(_, sent)| sent.is_empty()) && !cut {
            let whole = whole.map_or_else(|| "{}".into(), JsonValue::to_string);
            self.arguments(key, &whole, events);
        }
        if let Some((index, arguments)) = self.open.remove(&key) {
            let parsed = serde_json::from_str(&arguments);
            events.push(OutputEvent::ToolCallEnd(ToolCallEnd {
                index,
                incomplete: cut && parsed.is_err(),
                arguments: parsed.unwrap_or(JsonValue::String(arguments)),
                namespace: None,
            }));
        }
    }

    pub(crate) fn end_all(&mut self, stop: crate::StopReason, events: &mut Vec<OutputEvent>) {
        use crate::StopReason::*;
        let cut = matches!(stop, MaxOutputTokens | ContentFilter | Cancelled);
        for key in self.open.keys().copied().collect::<Vec<_>>() {
            self.end(key, None, cut, events);
        }
    }
}

/// One server-sent event's JSON, `[DONE]` as `None`.
fn sse_json(frame: crate::WireStreamEvent) -> AdaptorResult<Option<JsonValue>> {
    match frame.data {
        crate::WireEventData::Text(text) if text.trim() == "[DONE]" => Ok(None),
        crate::WireEventData::Text(text) => serde_json::from_str(&text).map(Some),
        crate::WireEventData::Bytes(bytes) => serde_json::from_slice(&bytes).map(Some),
        crate::WireEventData::Json(value) => Ok(Some(value)),
    }
    .map_err(|_| AdaptorError::invalid_response("invalid SSE JSON"))
}

#[cfg(test)]
mod tests;
