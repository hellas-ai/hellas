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
        if canonical.audio.is_some() {
            return Err(refused("chat audio"));
        }
        if canonical.previous_response_id.is_some() {
            return Err(refused("a stored previous response"));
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
        }
    }
}

/// A vendor stream decoder.
pub(crate) trait StreamDecoder: Send {
    fn push(&mut self, bytes: &[u8]) -> AdaptorResult<Vec<OutputEvent>>;
    /// The rest of the stream at its end, the terminal last.
    fn finish(&mut self) -> AdaptorResult<Vec<OutputEvent>>;
}

impl StreamDecoder for crate::openai::responses::decoder::ResponsesDecoder {
    fn push(&mut self, bytes: &[u8]) -> AdaptorResult<Vec<OutputEvent>> {
        self.push(bytes)
    }

    fn finish(&mut self) -> AdaptorResult<Vec<OutputEvent>> {
        self.finish()
    }
}

/// Decodes a seller's response, restoring the namespaces its encoding flattened.
pub struct Decoder {
    inner: Box<dyn StreamDecoder>,
    names: BTreeMap<String, (String, String)>,
    /// The namespace of each restored call, by call index.
    namespaces: BTreeMap<usize, String>,
}

impl Decoder {
    pub fn push(&mut self, bytes: &[u8]) -> AdaptorResult<Vec<OutputEvent>> {
        let events = self.inner.push(bytes)?;
        Ok(self.restore(events))
    }

    pub fn finish(&mut self) -> AdaptorResult<Vec<OutputEvent>> {
        let events = self.inner.finish()?;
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
    if let ToolChoice::Tool { name } = &mut canonical.tool_choice
        && let Some((flat_name, _)) = names.iter().find(|(_, (_, original))| original == name)
    {
        *name = flat_name.clone();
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

/// Tool arguments as the JSON text OpenAI protocols carry.
pub(crate) fn arguments_text(arguments: &JsonValue) -> String {
    match arguments {
        JsonValue::String(text) => text.clone(),
        other => other.to_string(),
    }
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

/// Streamed text, if there is any.
pub(crate) fn push_text(
    events: &mut Vec<OutputEvent>,
    text: &JsonValue,
    channel: crate::TextChannel,
) {
    if let Some(text) = text.as_str().filter(|text| !text.is_empty()) {
        events.push(OutputEvent::TextDelta {
            index: 0,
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

    pub(crate) fn arguments(
        &mut self,
        key: u64,
        delta: Option<&JsonValue>,
        events: &mut Vec<OutputEvent>,
    ) {
        let delta = delta
            .and_then(JsonValue::as_str)
            .filter(|delta| !delta.is_empty());
        if let (Some((index, arguments)), Some(delta)) = (self.open.get_mut(&key), delta) {
            arguments.push_str(delta);
            events.push(OutputEvent::ToolCallArgumentsDelta(
                crate::ToolCallArgumentsDelta {
                    index: *index,
                    delta: delta.into(),
                },
            ));
        }
    }

    pub(crate) fn end(&mut self, key: u64, events: &mut Vec<OutputEvent>) {
        if let Some((index, arguments)) = self.open.remove(&key) {
            events.push(OutputEvent::ToolCallEnd(ToolCallEnd {
                index,
                arguments: match arguments.as_str() {
                    "" => JsonValue::Object(JsonMap::new()),
                    text => serde_json::from_str(text).unwrap_or(JsonValue::String(arguments)),
                },
                namespace: None,
                incomplete: false,
            }));
        }
    }

    pub(crate) fn end_all(&mut self, events: &mut Vec<OutputEvent>) {
        for key in self.open.keys().copied().collect::<Vec<_>>() {
            self.end(key, events);
        }
    }
}

/// Server-sent JSON events, `[DONE]` as `None`.
pub(crate) fn sse_json(
    frames: Vec<crate::WireStreamEvent>,
) -> AdaptorResult<Vec<(Option<String>, Option<JsonValue>)>> {
    frames
        .into_iter()
        .map(|frame| {
            let value = match frame.data {
                crate::WireEventData::Text(text) if text.trim() == "[DONE]" => None,
                crate::WireEventData::Text(text) => Some(serde_json::from_str(&text)),
                crate::WireEventData::Bytes(bytes) => Some(serde_json::from_slice(&bytes)),
                crate::WireEventData::Json(value) => Some(Ok(value)),
            }
            .transpose()
            .map_err(|_| AdaptorError::invalid_response("invalid SSE JSON"))?;
            Ok((frame.name, value))
        })
        .collect()
}
