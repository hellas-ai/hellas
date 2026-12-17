//! Authenticated prefixes and durable completion of one Compute job.
use crate::protocol::invocation::output::{ArtifactChunk, InvocationOutput};
use hellas_auth::PublicKey;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ComputeEvent {
    /// A step chunk or final output with its per-artifact byte offset.
    /// Text tokens use `emitted` and `catena.u64le.v1`.
    Output(ArtifactChunk),
    /// Complete verified artifacts and the provider whose signature bound them.
    Done {
        output: InvocationOutput,
        provider: PublicKey,
    },
}
