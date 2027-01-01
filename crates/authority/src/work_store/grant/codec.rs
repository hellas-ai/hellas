//! How the grant tables hold what has no column type of its own.
use super::NodeStoreError;
use hellas_auth::{Digest, Signature};
use hellas_rpc::protocol::value::{canonical_dag_cbor, decode_dag_cbor};

pub(super) fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, NodeStoreError> {
    canonical_dag_cbor(value).map_err(|_| NodeStoreError::Malformed)
}
pub(super) fn decode<T: serde::de::DeserializeOwned>(stored: &[u8]) -> Result<T, NodeStoreError> {
    decode_dag_cbor(stored).map_err(|_| NodeStoreError::Malformed)
}
pub(super) fn bytes<const N: usize>(stored: Vec<u8>) -> Result<[u8; N], NodeStoreError> {
    stored.try_into().map_err(|_| NodeStoreError::Malformed)
}
pub(super) fn digest(stored: Vec<u8>) -> Result<Digest, NodeStoreError> {
    bytes(stored).map(Digest::from_bytes)
}
/// A grant channel's client and provider both sign with secp256k1 keys.
pub(super) fn signature(stored: Vec<u8>) -> Result<Signature, NodeStoreError> {
    bytes(stored).map(Signature::Secp256k1)
}
