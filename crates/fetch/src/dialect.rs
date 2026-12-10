//! Vendor dialects an HTTP resource speaks, and where a vendor departs from one.
use serde::{Deserialize, Serialize};

/// The vendor protocol an HTTP resource speaks. It selects how usage is read
/// from the signed vendor bytes and how a request bounds its output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Dialect {
    /// Opaque HTTP: unmetered.
    None,
    OpenaiChat,
    OpenaiResponses,
    AnthropicMessages,
}
impl Dialect {
    /// The request field that bounds generated tokens.
    pub fn cap_field(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::OpenaiChat | Self::AnthropicMessages => Some("max_tokens"),
            Self::OpenaiResponses => Some("max_output_tokens"),
        }
    }
}

/// A way a vendor departs from its dialect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Quirk {
    /// The vendor refuses tool namespaces.
    NoNamespaces,
}
