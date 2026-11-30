#[cfg(feature = "apple-app-attest")]
mod apple;
use std::future::Future;

use hellas_auth::Digest;

#[cfg(feature = "apple-app-attest")]
pub use apple::{
    AppleAppId, AppleCdHash, AppleClaims, AppleCredential, AppleCredentialIdentity, ApplePolicy,
    AssertionCounterStore, DEFAULT_APP_ID, RegisteredAppleCredential, apple_app_attest_root_ca,
    apple_app_id_hash, apple_client_data_hash, apple_credential_identity, register_apple,
    verify_apple_provider_genesis,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorTime(pub u64);

/// Produces the root proofs that bind a provider identity to its enrollment
/// statement and to a live confidential transport.
///
/// The two inputs are deliberately separate. A software root signs Hellas's
/// digest of a statement, while Apple App Attest signs SHA-256(statement).
/// A confidential-open binding is already a protocol digest and must not be
/// hashed a second time by this interface.
pub type RootProofFuture<'a> = std::pin::Pin<
    Box<dyn Future<Output = Result<hellas_rpc::RootProof, AttestationError>> + Send + 'a>,
>;

pub trait RootProver: Send + Sync {
    fn prove_statement<'a>(&'a self, statement: &'a [u8]) -> RootProofFuture<'a>;
    fn prove_open_binding(&self, binding: hellas_auth::Digest) -> RootProofFuture<'_>;
}

impl RootProver for hellas_auth::ProducerSigningKey {
    fn prove_statement<'a>(&'a self, statement: &'a [u8]) -> RootProofFuture<'a> {
        Box::pin(async move { self.prove_open_binding(Digest::hash(statement)).await })
    }
    fn prove_open_binding<'a>(&'a self, binding: Digest) -> RootProofFuture<'a> {
        Box::pin(async move {
            self.sign_digest(binding)
                .map(hellas_rpc::RootProof::Software)
                .map_err(|_| AttestationError::Signature)
        })
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AttestationError {
    #[error("wrong root proof kind")]
    RootProofKind,
    #[error("invalid evidence credential")]
    Credential,
    #[error("malformed {0}")]
    Malformed(&'static str),
    #[error("evidence does not bind the expected challenge")]
    Binding,
    #[error("evidence signature is invalid")]
    Signature,
    #[cfg(feature = "apple-app-attest")]
    #[error("assertion counter did not increase")]
    Counter,
    #[cfg(feature = "apple-app-attest")]
    #[error("Apple attestation state is unavailable")]
    State,
    #[cfg(feature = "apple-app-attest")]
    #[error(
        "the provider's app (RP-ID hash {}) is none of the required Apple app IDs: {}",
        hex::encode(rp_id_hash),
        required.join(", ")
    )]
    AppleAppIdMismatch {
        rp_id_hash: [u8; 32],
        required: Vec<String>,
    },
    #[cfg(feature = "apple-app-attest")]
    #[error("CDHash {} is not a required Apple build", hex::encode(.0))]
    AppleCdHashMismatch([u8; 32]),
    #[cfg(feature = "apple-app-attest")]
    #[error("Apple App Attest omitted required CDHash evidence")]
    AppleCdHashMissing,
    #[error("platform attestation failed: {0}")]
    Platform(String),
}
