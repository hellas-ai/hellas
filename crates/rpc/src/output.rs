//! Canonical streaming output vocabulary.
//!
//! These are the semantic events a producer commits to inside signed
//! output transcripts: [`crate::fetch`] encodes them as dag-cbor payloads
//! of [`crate::OutputEventEnvelope`]s, and the gateway renders provider
//! streams into and out of them. Because the encoded bytes are signed,
//! every field here is protocol surface; changing any shape is a payload
//! codec version change (see the codec strings in [`crate::fetch`]).

pub use hellas_fetch::http::{HttpFraming, HttpResponseEvent};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum OutputEvent {
    TextDelta {
        index: usize,
        delta: String,
        channel: TextChannel,
    },
    ToolCallStart(ToolCallStart),
    ToolCallArgumentsDelta(ToolCallArgumentsDelta),
    ToolCallEnd(ToolCallEnd),
    StructuredOutputDelta(StructuredDelta),
    /// A provider-specific event that has already been decoded into a closed,
    /// owned adaptor vocabulary. Unlike [`StructuredDelta::Json`], this is not
    /// an arbitrary JSON escape hatch: the attested adaptor chooses one of the
    /// typed variants below before the event is signed.
    Adaptor(AdaptorEvent),
    /// A provider output item carried whole rather than decomposed, such as a
    /// built-in tool call (`web_search_call`).
    ProviderItem(ProviderItem),
    /// A provider annotation on output text, such as a URL citation, as the
    /// provider's JSON.
    TextAnnotation(JsonValue),
    /// A complete reasoning item, replayable to the protocol that made it.
    ReasoningItem(ReasoningItem),
    /// Token log probabilities of the output text that follows, or, if no more
    /// follows, of that delivered and not yet described.
    Logprobs(Vec<TokenLogprob>),
    Usage(Usage),
    /// The stop sequence the vendor matched. Gateway-only detail decoded from
    /// signed HTTP bytes: it has no signed encoding.
    #[serde(skip)]
    StopSequence(String),
    Finished {
        stop_reason: StopReason,
        usage: Option<Usage>,
    },
    Error {
        message: String,
        code: Option<String>,
    },
    Provenance(Provenance),
    /// What follows (text, its log probabilities, its annotations, or the
    /// whole of a Responses reasoning item) is of this part of the item `index`. Text of another item than the last is of its
    /// part 0 without being told. Gateway-only detail decoded from signed HTTP
    /// bytes: it has no signed encoding.
    #[serde(skip)]
    TextPart {
        index: usize,
        part: usize,
    },
}

impl OutputEvent {
    /// None for nonterminal events; Some indicates success or failure/cancellation.
    pub fn terminal(&self) -> Option<bool> {
        match self {
            Self::Finished { stop_reason, .. } => Some(*stop_reason != StopReason::Cancelled),
            Self::Error { .. } => Some(false),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum AdaptorEvent {
    /// Exact HTTP metadata and bytes, without LLM-specific projection.
    Http(HttpResponseEvent),
}

/// The provider's JSON for an item it added, for one of the item's own stream
/// events (such as `response.web_search_call.searching`, without its stream
/// position), and for the item when done. Events name their item by its `id`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ProviderItem {
    Added(JsonValue),
    Event(JsonValue),
    Done(JsonValue),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TextChannel {
    Output,
    Reasoning,
    /// The model declining to answer, in its own words. Gateway-only detail
    /// decoded from signed HTTP bytes: it has no signed encoding.
    #[serde(skip)]
    Refusal,
}

/// A vendor's reasoning item as its own JSON, by the protocol that made it.
/// Only that protocol can take it back: a Responses `reasoning` item carries
/// its `encrypted_content`, a Messages `thinking` block its `signature`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ReasoningItem {
    Responses(JsonValue),
    /// A `thinking` or `redacted_thinking` content block.
    Messages(JsonValue),
}

/// One output token's log probability and its most likely alternatives,
/// which have no alternatives of their own. The field names are the OpenAI
/// ones, which Chat and Responses share.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TokenLogprob {
    pub token: String,
    pub logprob: f64,
    pub bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub top_logprobs: Vec<TokenLogprob>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolCallStart {
    pub index: usize,
    pub id: Option<String>,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolCallArgumentsDelta {
    pub index: usize,
    pub delta: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolCallEnd {
    pub index: usize,
    pub arguments: JsonValue,
    /// The namespace the called tool belongs to. A vendor may name it only
    /// when the call completes.
    pub namespace: Option<String>,
    /// The vendor stopped the call before it was complete.
    pub incomplete: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum StructuredDelta {
    Text(String),
    Json(JsonValue),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StopReason {
    EndOfText,
    MaxOutputTokens,
    StopSequence,
    ToolCall,
    /// The vendor ended the response early for its content policy.
    ContentFilter,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    /// Of `input_tokens`, how many the vendor served from its prompt cache.
    pub cached_input_tokens: Option<u64>,
    /// Of `input_tokens`, how many the vendor wrote to its prompt cache.
    /// Gateway-only detail decoded from signed HTTP bytes. Keep the signed
    /// Fetch event and terminal codecs unchanged.
    #[serde(skip)]
    pub cache_write_input_tokens: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Lowercase hex commitment string ready for provider wire JSON.
    pub call_commitment: Option<String>,
}
