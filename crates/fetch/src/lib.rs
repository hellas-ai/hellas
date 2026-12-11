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

/// The Fetch contract's adaptor version, which signed policies and offers
/// carry. It covers the outcome table (`outcome.md`), the vendor profiles'
/// error codes and the wire rules (`http::wire`): a change to any of them
/// ships only under a new version, which a test enforces.
pub const HTTP_ADAPTOR: &str = "http-0.0.2";
/// The digest of what [`HTTP_ADAPTOR`] covers, at that version.
#[cfg(test)]
const HTTP_ADAPTOR_DIGEST: u64 = 0x1609_6a3b_6156_f7fc;
