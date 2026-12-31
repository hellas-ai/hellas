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

/// The Fetch HTTP adaptor version carried by new signed policies and offers.
/// Covers `outcome.md`, vendor profile error codes, token headers, `http::wire`,
/// and raw exchange-usage parsing; tests enforce bumping on any semantic change.
pub const HTTP_ADAPTOR: &str = "http-0.0.4";

#[cfg(test)]
const HTTP_ADAPTOR_DIGEST: u64 = 0x8efa_d57f_6d1a_804d;
#[cfg(all(test, feature = "usage"))]
const HTTP_ADAPTOR_TRANSCRIPT_DIGEST: u64 = 0xc937_e809_3877_a372;
