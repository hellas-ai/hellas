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
