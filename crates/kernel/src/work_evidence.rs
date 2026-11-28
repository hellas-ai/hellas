//! Fixed-width records signed by both endpoints of a paid work channel.

use hellas_xet::{MIN_CHUNK_SIZE, SingleChunkHasher, XetHash};

use crate::canonical::{ENVELOPE_SIZE, decode_envelope, decode_field, encode_envelope, tag};
use crate::{BlockHeight, Decode, DecodeError, Encode, NetworkId, PayloadHash, Writer};

const AUTHORIZE_DOMAIN: &[u8] = b"hellas.work.paid-job-authorize.v3";
const RESULT_DOMAIN: &[u8] = b"hellas.work.paid-job-result.v2";

/// Finalized block anchoring a proposal's deadlines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WorkAnchor {
    /// Finalized block height.
    pub height: BlockHeight,
    /// Payload commitment of the finalized block.
    pub payload: PayloadHash,
}

/// Commitment to a byte string and its exact length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WorkContentRef {
    /// Content digest.
    pub id: XetHash,
    /// Length in bytes.
    pub bytes: u64,
}

/// Whether the endpoints retain the job's content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkRetention {
    /// Release the content when the job ends.
    Ephemeral,
    /// Retain the content under the channel's retention policy.
    Retain,
}

impl WorkRetention {
    /// Whether the signed authorization requires retained content.
    #[must_use]
    pub const fn should_retain(self) -> bool {
        matches!(self, Self::Retain)
    }
}

/// The paid work authorization both parties sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WorkAuthorization {
    /// Channel identity.
    pub channel_id: XetHash,
    /// Execution policy digest.
    pub work_policy_digest: XetHash,
    /// Price policy digest.
    pub payment_policy_digest: XetHash,
    /// Exact prepared-input bytes.
    pub input_content: WorkContentRef,
    /// Digest binding the prepared input to the channel.
    pub prepared_input_digest: XetHash,
    /// Client-chosen job nonce.
    pub proposal_nonce: u64,
    /// Certified block from which the channel derives the deadlines.
    pub anchor: WorkAnchor,
    /// Invocation request commitment.
    pub request_commitment: XetHash,
    /// Execution environment manifest commitment.
    pub environment_commitment: XetHash,
    /// Execution route commitment.
    pub route_commitment: XetHash,
    /// Execution contract and profile commitment.
    pub contract_commitment: XetHash,
    /// Maximum encoded terminal transcript length in bytes.
    pub max_transcript_bytes: u64,
    /// Price of a payable terminal result.
    pub price: u64,
    /// Content retention decision.
    pub retention: WorkRetention,
}

impl WorkAuthorization {
    /// Hashes the authorization in the network and channel signing domain.
    #[must_use]
    pub fn work_id(&self, network: NetworkId, channel: XetHash) -> XetHash {
        signed_work_hash(AUTHORIZE_DOMAIN, network, channel, self)
    }
}

impl Encode for WorkAuthorization {
    const MAX_ENCODED_SIZE: usize = ENVELOPE_SIZE + 10 * 32 + 5 * 8 + 1;

    fn encoded_size(&self) -> usize {
        Self::MAX_ENCODED_SIZE
    }

    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        encode_envelope(writer, tag::WORK_AUTHORIZATION);
        writer.write(self.channel_id.as_bytes());
        writer.write(self.work_policy_digest.as_bytes());
        writer.write(self.payment_policy_digest.as_bytes());
        writer.write(self.input_content.id.as_bytes());
        self.input_content.bytes.encode_to(writer);
        writer.write(self.prepared_input_digest.as_bytes());
        self.proposal_nonce.encode_to(writer);
        self.anchor.height.get().encode_to(writer);
        self.anchor.payload.encode_to(writer);
        writer.write(self.request_commitment.as_bytes());
        writer.write(self.environment_commitment.as_bytes());
        writer.write(self.route_commitment.as_bytes());
        writer.write(self.contract_commitment.as_bytes());
        self.max_transcript_bytes.encode_to(writer);
        self.price.encode_to(writer);
        writer.write(&[match self.retention {
            WorkRetention::Ephemeral => 0,
            WorkRetention::Retain => 1,
        }]);
    }
}

impl Decode for WorkAuthorization {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut offset = decode_envelope(buf, tag::WORK_AUTHORIZATION)?;
        let authorization = Self {
            channel_id: decode_digest(buf, &mut offset)?,
            work_policy_digest: decode_digest(buf, &mut offset)?,
            payment_policy_digest: decode_digest(buf, &mut offset)?,
            input_content: WorkContentRef {
                id: decode_digest(buf, &mut offset)?,
                bytes: decode_field(buf, &mut offset)?,
            },
            prepared_input_digest: decode_digest(buf, &mut offset)?,
            proposal_nonce: decode_field(buf, &mut offset)?,
            anchor: WorkAnchor {
                height: BlockHeight::new(decode_field(buf, &mut offset)?),
                payload: decode_field(buf, &mut offset)?,
            },
            request_commitment: decode_digest(buf, &mut offset)?,
            environment_commitment: decode_digest(buf, &mut offset)?,
            route_commitment: decode_digest(buf, &mut offset)?,
            contract_commitment: decode_digest(buf, &mut offset)?,
            max_transcript_bytes: decode_field(buf, &mut offset)?,
            price: decode_field(buf, &mut offset)?,
            retention: match decode_field::<u8>(buf, &mut offset)? {
                0 => WorkRetention::Ephemeral,
                1 => WorkRetention::Retain,
                tag => return Err(DecodeError::InvalidTag { tag }),
            },
        };
        Ok((authorization, offset))
    }
}

/// The outcome the provider signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkResultOutcome {
    /// The invocation completed.
    Finished,
    /// The invocation failed and is unpaid.
    Failed,
}

/// A provider's signed terminal commitment for one accepted job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WorkResult {
    /// Work ID of the co-signed authorization.
    pub work_id: XetHash,
    /// Commitment to the terminal event.
    pub terminal_transcript_commitment: XetHash,
    /// Commitment to the normalized output.
    pub canonical_output_digest: XetHash,
    /// Finished or failed.
    pub outcome: WorkResultOutcome,
    /// Exact signed transcript bytes.
    pub transcript_content: WorkContentRef,
    /// Request commitment reported by the provider.
    pub request_commitment: XetHash,
    /// Environment commitment reported by the provider.
    pub environment_commitment: XetHash,
    /// Route commitment reported by the provider.
    pub route_commitment: XetHash,
    /// Contract and profile commitment reported by the provider.
    pub contract_commitment: XetHash,
}

impl WorkResult {
    /// Hashes the result in the network and channel signing domain.
    #[must_use]
    pub fn digest(&self, network: NetworkId, channel: XetHash) -> XetHash {
        signed_work_hash(RESULT_DOMAIN, network, channel, self)
    }

    /// Compares a result with its authenticated authorization.
    ///
    /// The caller checks the signatures, channel and work ID before using
    /// this predicate as violation evidence.
    #[must_use]
    pub fn violates(&self, authorization: &WorkAuthorization) -> bool {
        self.request_commitment != authorization.request_commitment
            || self.environment_commitment != authorization.environment_commitment
            || self.route_commitment != authorization.route_commitment
            || self.contract_commitment != authorization.contract_commitment
            || self.transcript_content.bytes > authorization.max_transcript_bytes
    }
}

impl Encode for WorkResult {
    const MAX_ENCODED_SIZE: usize = ENVELOPE_SIZE + 8 * 32 + 8 + 1;

    fn encoded_size(&self) -> usize {
        Self::MAX_ENCODED_SIZE
    }

    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        encode_envelope(writer, tag::WORK_RESULT);
        writer.write(self.work_id.as_bytes());
        writer.write(self.terminal_transcript_commitment.as_bytes());
        writer.write(self.canonical_output_digest.as_bytes());
        writer.write(&[match self.outcome {
            WorkResultOutcome::Finished => 0,
            WorkResultOutcome::Failed => 1,
        }]);
        writer.write(self.transcript_content.id.as_bytes());
        self.transcript_content.bytes.encode_to(writer);
        writer.write(self.request_commitment.as_bytes());
        writer.write(self.environment_commitment.as_bytes());
        writer.write(self.route_commitment.as_bytes());
        writer.write(self.contract_commitment.as_bytes());
    }
}

impl Decode for WorkResult {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut offset = decode_envelope(buf, tag::WORK_RESULT)?;
        let result = Self {
            work_id: decode_digest(buf, &mut offset)?,
            terminal_transcript_commitment: decode_digest(buf, &mut offset)?,
            canonical_output_digest: decode_digest(buf, &mut offset)?,
            outcome: match decode_field::<u8>(buf, &mut offset)? {
                0 => WorkResultOutcome::Finished,
                1 => WorkResultOutcome::Failed,
                tag => return Err(DecodeError::InvalidTag { tag }),
            },
            transcript_content: WorkContentRef {
                id: decode_digest(buf, &mut offset)?,
                bytes: decode_field(buf, &mut offset)?,
            },
            request_commitment: decode_digest(buf, &mut offset)?,
            environment_commitment: decode_digest(buf, &mut offset)?,
            route_commitment: decode_digest(buf, &mut offset)?,
            contract_commitment: decode_digest(buf, &mut offset)?,
        };
        Ok((result, offset))
    }
}

fn decode_digest(buf: &[u8], offset: &mut usize) -> Result<XetHash, DecodeError> {
    decode_field::<PayloadHash>(buf, offset).map(|hash| XetHash::from_bytes(hash.to_bytes()))
}

const _: () = {
    let domain_prefix = NetworkId::MAX_ENCODED_SIZE + XetHash::LEN;
    assert!(
        AUTHORIZE_DOMAIN.len() + domain_prefix + WorkAuthorization::MAX_ENCODED_SIZE
            < MIN_CHUNK_SIZE
    );
    assert!(RESULT_DOMAIN.len() + domain_prefix + WorkResult::MAX_ENCODED_SIZE < MIN_CHUNK_SIZE);
};

fn signed_work_hash<T: Encode>(
    domain: &[u8],
    network: NetworkId,
    channel: XetHash,
    record: &T,
) -> XetHash {
    let mut hasher = SingleChunkHasher::new();
    hasher.update(domain);
    network.encode_to(&mut hasher);
    hasher.update(channel.as_bytes());
    record.encode_to(&mut hasher);
    hasher.finalize()
}
