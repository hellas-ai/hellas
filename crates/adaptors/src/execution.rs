use hellas_rpc::output::{ReasoningItem, StopReason, TextChannel, TokenLogprob, Usage};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRef {
    pub name: String,
    pub provider: Option<String>,
    pub revision: Option<String>,
}

impl ModelRef {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            provider: None,
            revision: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExecutionRequest {
    pub canonical: CanonicalExecution,
}

impl ExecutionRequest {
    pub fn new(canonical: CanonicalExecution) -> Self {
        Self { canonical }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CanonicalExecution {
    pub model: ModelRef,
    pub input: Input,
    pub instructions: Option<String>,
    pub sampling: SamplingOptions,
    pub tools: Vec<ToolSpec>,
    pub tool_choice: ToolChoice,
    pub response_format: Option<ResponseFormat>,
    pub reasoning: Option<ReasoningOptions>,
    /// Return reasoning items the client can send back on a later turn.
    pub replayable_reasoning: bool,
    pub previous_response_id: Option<String>,
    /// Response details the client asked for, by their Responses selectors,
    /// that no other field here names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Routes requests that share a prompt prefix to the same vendor cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_key: Option<String>,
}

impl CanonicalExecution {
    pub fn new(model: ModelRef, input: Input) -> Self {
        Self {
            model,
            input,
            instructions: None,
            sampling: SamplingOptions::default(),
            tools: Vec::new(),
            tool_choice: ToolChoice::Auto,
            response_format: None,
            reasoning: None,
            replayable_reasoning: false,
            previous_response_id: None,
            include: Vec::new(),
            cache_key: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Input {
    Text(String),
    Messages(Vec<Message>),
    Items(Vec<InputItem>),
}

/// A tool call belonging to one historical assistant message.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HistoricalToolCall {
    pub id: String,
    pub name: String,
    pub arguments: JsonValue,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub role: String,
    pub content: Vec<ContentPart>,
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<HistoricalToolCall>,
}

impl Message {
    pub fn text(role: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            content: vec![ContentPart::Text {
                text: text.into(),
                cache: None,
            }],
            name: None,
            tool_calls: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum InputItem {
    Message(Message),
    ToolCall {
        id: String,
        name: String,
        namespace: Option<String>,
        arguments: JsonValue,
    },
    ToolResult {
        call_id: String,
        output: Vec<ContentPart>,
        /// Whether the tool failed, if the client said.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        is_error: Option<bool>,
    },
    Reasoning(ReasoningItem),
    Raw(JsonValue),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ContentPart {
    Text {
        text: String,
        /// The prompt is cached up to and including this part.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache: Option<CacheBreakpoint>,
    },
    Image {
        uri: Option<String>,
        media_type: Option<String>,
        data: Option<String>,
        /// How closely the model looks: `low`, `high` or `auto`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    File {
        file_id: Option<String>,
        filename: Option<String>,
        data: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uri: Option<String>,
    },
    /// An earlier turn's refusal to answer, in the model's words.
    Refusal(String),
    Json(JsonValue),
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SamplingOptions {
    pub max_output_tokens: Option<u32>,
    pub temperature: Option<f32>,
    pub top_p: Option<f32>,
    /// Return each output token's log probability, with `top_logprobs`
    /// alternatives.
    pub logprobs: bool,
    pub top_logprobs: Option<u32>,
    pub parallel_tool_calls: Option<bool>,
    pub truncation: Option<String>,
    pub stop: Vec<String>,
    /// How many alternative answers to return, if the client named a number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choices: Option<u32>,
    /// How long the answer should be: `low`, `medium` or `high`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verbosity: Option<String>,
}

/// A prompt cache breakpoint, in Anthropic's `cache_control` form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename = "ephemeral")]
pub struct CacheBreakpoint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
}

impl CacheBreakpoint {
    /// The `cache_control` of a vendor block. A cache hint never changes the
    /// answer, so one this codec cannot read is left out.
    pub(crate) fn of(block: &serde_json::Map<String, JsonValue>) -> Option<Self> {
        Self::deserialize(block.get("cache_control")?).ok()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: Option<String>,
    pub parameters: JsonValue,
    /// Whether arguments must match `parameters` exactly, if the client said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
    pub kind: ToolKind,
    /// The namespace grouping this tool, as the client declared it.
    pub namespace: Option<ToolNamespace>,
    /// The prompt is cached up to and including this tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheBreakpoint>,
    pub raw: JsonValue,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolNamespace {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolKind {
    Function,
    BuiltIn(String),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ToolChoice {
    Auto,
    None,
    Required,
    Tool {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
    },
    Raw(JsonValue),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ResponseFormat {
    Text,
    JsonObject,
    JsonSchema {
        name: Option<String>,
        schema: JsonValue,
        strict: Option<bool>,
    },
    Raw(JsonValue),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReasoningOptions {
    pub effort: Option<ReasoningEffort>,
    pub budget_tokens: Option<u32>,
    pub summary: Option<ReasoningSummary>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReasoningEffort {
    None,
    Minimal,
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReasoningSummary {
    Auto,
    Concise,
    Detailed,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExecutionResult {
    pub output: Vec<OutputItem>,
    pub usage: Option<Usage>,
    pub stop_reason: StopReason,
    /// The stop sequence the vendor matched, if it said.
    pub stop_sequence: Option<String>,
    pub provenance: Option<Provenance>,
    pub error: Option<ExecutionErrorInfo>,
}

/// Provenance of one job, rendered as the `hellas` object of each response
/// that carries it. A provider signs none of it: the gateway vouches for the
/// job it ran, apart from the signed output vocabulary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Lowercase hex commitment: the work id the provider accepted.
    pub commitment: Option<String>,
    /// The accepting provider's key, as
    /// [`hellas_rpc::provenance::encode_public_key`] renders it.
    pub provider: Option<String>,
    /// Base64 of the canonical provider-signed transcript, once the job
    /// has completed, while the encoding fits
    /// [`hellas_rpc::provenance::MAX_INLINE_TRANSCRIPT_BYTES`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transcript: Option<String>,
    /// Lowercase hex SHA-256 of the canonical provider-signed transcript, in
    /// place of `transcript` when its encoding would exceed that bound: the
    /// transcript is not delivered, and the digest verifies a copy obtained
    /// out of band.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transcript_digest: Option<String>,
}

impl Provenance {
    /// The fields `next` names replace these.
    pub fn merge(&mut self, next: Provenance) {
        if next.commitment.is_some() {
            self.commitment = next.commitment;
        }
        if next.provider.is_some() {
            self.provider = next.provider;
        }
        if next.transcript.is_some() || next.transcript_digest.is_some() {
            self.transcript = next.transcript;
            self.transcript_digest = next.transcript_digest;
        }
    }
}

/// A call commitment a provider signed into its output.
impl From<hellas_rpc::output::Provenance> for Provenance {
    fn from(provenance: hellas_rpc::output::Provenance) -> Self {
        Self {
            commitment: provenance.call_commitment,
            ..Self::default()
        }
    }
}

/// Merge `next` into `current`, starting it if there is none yet.
pub(crate) fn merge_provenance(current: &mut Option<Provenance>, next: Provenance) {
    current.get_or_insert_default().merge(next);
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExecutionErrorInfo {
    pub message: String,
    pub code: Option<String>,
}

/// The stop reason for a format that cannot mark one call unfinished: a client
/// must not run the calls it has as if the answer were whole.
pub(crate) fn delivered_stop(stop: StopReason, unfinished_call: bool) -> StopReason {
    match stop {
        StopReason::EndOfText | StopReason::ToolCall if unfinished_call => {
            StopReason::MaxOutputTokens
        }
        stop => stop,
    }
}

pub(crate) fn unfinished_call(output: &[OutputItem]) -> bool {
    output.iter().any(|item| {
        matches!(
            item,
            OutputItem::ToolCall {
                incomplete: true,
                ..
            }
        )
    })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum OutputItem {
    Text {
        text: String,
        channel: TextChannel,
    },
    /// The next text is another part of the same item as the text before.
    SameItem,
    ToolCall {
        id: String,
        name: String,
        namespace: Option<String>,
        /// A completed response can still contain an unfinished call.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        incomplete: bool,
        arguments: JsonValue,
    },
    StructuredJson(JsonValue),
    Reasoning(ReasoningItem),
    Logprobs(Vec<TokenLogprob>),
    Raw(JsonValue),
    /// An item only its own protocol has, such as a built-in tool call. It is
    /// no part of the answer in another.
    ProviderItem(JsonValue),
    /// A provider annotation on the output text before it, such as a URL
    /// citation.
    Annotation(JsonValue),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execution_request_keeps_canonical_shape() {
        let canonical =
            CanonicalExecution::new(ModelRef::new("model-a"), Input::Text("hello".to_string()));

        let request = ExecutionRequest::new(canonical);

        assert_eq!(request.canonical.model.name, "model-a");
        assert_eq!(request.canonical.input, Input::Text("hello".to_string()));
    }

    #[test]
    fn message_text_constructor_uses_content_parts() {
        let message = Message::text("user", "hi");
        assert_eq!(message.role, "user");
        assert_eq!(
            message.content,
            vec![ContentPart::Text {
                text: "hi".to_string(),
                cache: None,
            }]
        );
    }

    #[test]
    fn historical_tool_calls_round_trip_without_changing_plain_message_encoding() {
        let plain = Message::text("assistant", "hi");
        let encoded = serde_json::to_value(&plain).unwrap();
        assert!(encoded.get("tool_calls").is_none());
        assert_eq!(serde_json::from_value::<Message>(encoded).unwrap(), plain);
        let mut message = plain;
        message.tool_calls.push(HistoricalToolCall {
            id: "call_1".into(),
            name: "lookup".into(),
            arguments: serde_json::json!({"q":"tea"}),
        });
        let encoded = serde_json::to_value(&message).unwrap();
        assert_eq!(serde_json::from_value::<Message>(encoded).unwrap(), message);
    }
}
