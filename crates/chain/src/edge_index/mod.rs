//! Bounded native discovery and public state projection. Responses are deliberately
//! separate from the authenticated light-client object API.
pub mod projection;
pub mod query;
pub mod types;
pub use types::*;
#[cfg(feature = "indexer-api")]
mod native;
#[cfg(feature = "indexer-api")]
mod store;
#[cfg(feature = "indexer-api")]
pub use native::{EdgeIndex, EdgeIndexError};

#[cfg(all(test, feature = "indexer-api", feature = "integration-tests"))]
mod tests;

#[cfg(feature = "indexer-api")]
pub(crate) mod http;
#[cfg(feature = "indexer-api")]
pub(crate) mod rpc;

#[cfg(all(test, feature = "indexer-api", feature = "integration-tests"))]
pub(crate) use tests::{Harness as IndexedNodeHarness, basic as indexed_basic};

#[cfg(feature = "indexer-api")]
mod execution;
#[cfg(feature = "indexer-api")]
pub(crate) use execution::QUERY_BUDGET;

#[cfg(feature = "indexer-api")]
mod publication;
#[cfg(feature = "indexer-api")]
pub(crate) use publication::Publication;
