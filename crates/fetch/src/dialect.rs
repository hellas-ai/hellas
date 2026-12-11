//! Vendor wire formats an operation accepts, and where a vendor departs from one.
use serde::{Deserialize, Serialize};

/// A vendor wire format. A buyer encodes requests in it and decodes the
/// vendor's response from it; a profile reads usage from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Dialect {
    OpenaiChat,
    OpenaiResponses,
    AnthropicMessages,
}
impl Dialect {
    /// The request field that bounds generated tokens.
    pub const fn cap_field(self) -> &'static str {
        match self {
            Self::OpenaiChat | Self::AnthropicMessages => "max_tokens",
            Self::OpenaiResponses => "max_output_tokens",
        }
    }
}

/// A way a vendor departs from its wire format. Buyers apply each quirk;
/// a quirk never changes how usage is read, since the profile bills.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Quirk {
    /// The vendor refuses tool namespaces. Request: each namespaced tool and
    /// each call of one is sent under the flat name `namespace__name`.
    /// Stream: a call under a flat name comes back under its namespace.
    NoNamespaces,
    /// The vendor refuses the `system` role inside Messages `messages[]`.
    /// Request: each such entry moves, in order, to the end of the top-level
    /// `system` blocks.
    HoistSystem,
}
