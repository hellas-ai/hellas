//! The signed HTTP exchange: request and response vocabulary with its raw
//! caps, the resource template a request must match, vendor dialects, and the
//! bounded JSON and SSE readers that usage metering shares with decoders.

pub mod dialect;
pub mod http;
pub mod json;
pub mod sse;
pub mod template;
#[cfg(feature = "usage")]
pub mod usage;

pub use template::{HttpTemplate, HttpTls, HttpTrustRoots};
