/// Digest of the genesis document's canonical JSON representation.
/// Whitespace in independently provisioned JSON does not change consensus identity.
pub fn genesis_digest(
    genesis: &hellas_genesis::Genesis,
) -> commonware_cryptography::sha256::Digest {
    use commonware_cryptography::{Hasher as _, Sha256};
    Sha256::hash(&[&serde_json::to_vec(genesis).expect("genesis serializes")])
}

/// Shared domain for every consensus signature, including finalization and round seeds.
pub fn consensus_namespace(
    network: hellas_kernel::NetworkId,
    genesis: commonware_cryptography::sha256::Digest,
) -> Vec<u8> {
    let mut namespace = b"hellas/consensus/v1".to_vec();
    namespace.extend_from_slice(&(network.as_str().len() as u16).to_be_bytes());
    namespace.extend_from_slice(network.as_str().as_bytes());
    namespace.extend_from_slice(genesis.as_ref());
    namespace
}

use crate::domain::ThresholdVariant;
use crate::{ConsensusInfo, LatestBlock, QueryError};
use commonware_codec::{Decode, DecodeExt};
use commonware_consensus::simplex::types::Finalization as SimplexFinalization;
use commonware_cryptography::{certificate::UnboundedCodec as _, sha256::Digest};
use commonware_parallel::Sequential;
use thiserror::Error;

pub(crate) type Verifier =
    commonware_consensus::simplex::scheme::bls12381_threshold::vrf::CertificateVerifier<
        ThresholdVariant,
    >;
pub type Finalization<S = Verifier> = SimplexFinalization<S, Digest>;

type ConsensusIdentity =
    <ThresholdVariant as commonware_cryptography::bls12381::primitives::variant::Variant>::Public;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConsensusVerificationError {
    #[error("threshold identity was empty")]
    EmptyThresholdIdentity,
    #[error("invalid consensus network id")]
    InvalidNetwork,
    #[error("invalid threshold identity")]
    InvalidThresholdIdentity,
    #[error("invalid finalization")]
    InvalidFinalization,
    #[error("finalization payload mismatch")]
    PayloadMismatch,
    #[error("finalization verification failed")]
    VerificationFailed,
}

impl From<ConsensusVerificationError> for QueryError {
    fn from(err: ConsensusVerificationError) -> Self {
        Self::Remote(err.to_string())
    }
}

#[derive(Clone)]
pub struct ConsensusVerifier {
    network: hellas_kernel::NetworkId,
    scheme: Verifier,
}

impl ConsensusVerifier {
    pub const fn network(&self) -> hellas_kernel::NetworkId {
        self.network
    }

    pub fn new(info: &ConsensusInfo, genesis: Digest) -> Result<Self, ConsensusVerificationError> {
        let network = hellas_kernel::NetworkId::new(&info.network_id)
            .ok_or(ConsensusVerificationError::InvalidNetwork)?;
        let namespace = consensus_namespace(network, genesis);
        if info.threshold_identity.is_empty() {
            return Err(ConsensusVerificationError::EmptyThresholdIdentity);
        }
        let identity = ConsensusIdentity::decode(commonware_codec::Copying(
            info.threshold_identity.as_slice(),
        ))
        .map_err(|_| ConsensusVerificationError::InvalidThresholdIdentity)?;
        Ok(Self {
            network,
            scheme: Verifier::new(&namespace, identity),
        })
    }

    pub const fn scheme(&self) -> &Verifier {
        &self.scheme
    }

    pub fn decode_finalization(encoded: &[u8]) -> Result<Finalization, ConsensusVerificationError> {
        Finalization::decode_cfg(
            commonware_codec::Copying(encoded),
            &Verifier::certificate_codec_config_unbounded(),
        )
        .map_err(|_| ConsensusVerificationError::InvalidFinalization)
    }

    pub fn verify_finalization(
        &self,
        finalization: &Finalization,
        expected_payload: Digest,
    ) -> Result<(), ConsensusVerificationError> {
        if finalization.proposal.payload != expected_payload {
            return Err(ConsensusVerificationError::PayloadMismatch);
        }
        let mut rng = rand::rng();
        if !finalization.verify(&mut rng, &self.scheme, &Sequential) {
            return Err(ConsensusVerificationError::VerificationFailed);
        }
        Ok(())
    }

    pub fn verify_snapshot(
        &self,
        snapshot: &LatestBlock,
        block: &[u8],
    ) -> Result<(), ConsensusVerificationError> {
        crate::FinalizedBlockView::decode(&crate::FinalizedBlock {
            snapshot: snapshot.clone(),
            block: block.to_vec(),
        })
        .map_err(|_| ConsensusVerificationError::InvalidFinalization)?;
        crate::finality_proof::FinalityProof::decode(&snapshot.finalization)?.verify(self, snapshot)
    }
}
