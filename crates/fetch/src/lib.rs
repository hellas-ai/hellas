//! The signed HTTP exchange: request and response vocabulary with its raw
//! caps, the seller's resource and the one operation a request matches,
//! profiles, wire formats and quirks, the outcome classifier, and the bounded
//! JSON and SSE readers that usage metering shares with decoders.

pub mod dialect;
pub mod http;
pub mod json;
pub mod outcome;
pub mod profile;
pub mod resource;
pub mod sse;
#[cfg(feature = "usage")]
pub mod usage;

pub use resource::{HttpResource, HttpTls, HttpTrustRoots};

/// Legacy Fetch HTTP adaptor version retained for verifying existing signed jobs.
pub const HTTP_ADAPTOR_V0_0_3: &str = "http-0.0.3";

/// Current Fetch HTTP adaptor version carried by new signed policies and offers.
/// Covers `outcome.md`, vendor profile error codes, token headers, `http::wire`,
/// and raw exchange-usage parsing; tests enforce bumping on any semantic change.
pub const HTTP_ADAPTOR: &str = "http-0.0.4";

/// Supported Fetch HTTP adaptor versions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HttpAdaptorVersion {
    /// Legacy (`"http-0.0.3"`): a second OpenAI Responses terminal without usage
    /// overwrote `billable` while keeping the first terminal's usage (released
    /// `66528a61` peers; excludes interim unversioned `491b0f5a` builds).
    V0_0_3,
    /// Current (`"http-0.0.4"`): any second OpenAI Responses terminal faults as
    /// malformed (`Payment::Zero` on completion).
    #[default]
    V0_0_4,
}

impl HttpAdaptorVersion {
    pub const CURRENT: Self = Self::V0_0_4;

    pub fn parse(adaptor: &str) -> Option<Self> {
        match adaptor {
            HTTP_ADAPTOR_V0_0_3 => Some(Self::V0_0_3),
            HTTP_ADAPTOR => Some(Self::V0_0_4),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V0_0_3 => HTTP_ADAPTOR_V0_0_3,
            Self::V0_0_4 => HTTP_ADAPTOR,
        }
    }

    pub const fn rejects_duplicate_responses_terminal(self) -> bool {
        matches!(self, Self::V0_0_4)
    }
}

#[cfg(test)]
const HTTP_ADAPTOR_DIGEST: u64 = 0x9fc9_e8e0_c1b1_756d;
#[cfg(all(test, feature = "usage"))]
const HTTP_ADAPTOR_TRANSCRIPT_DIGEST: u64 = 0xc937_e809_3877_a372;
#[cfg(all(test, feature = "usage"))]
const HTTP_ADAPTOR_V0_0_3_TRANSCRIPT_DIGEST: u64 = 0xaf77_d960_7746_7322;
