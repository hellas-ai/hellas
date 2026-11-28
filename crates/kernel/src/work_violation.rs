//! Evidence for a Violation close of a leased provider bond.

use crate::{
    Decode, DecodeError, Encode, NetworkId, Parties, PayloadHash, Sig, SigVerifier,
    WorkAuthorization, WorkResult, Writer, canonical::decode_field,
};
use hellas_xet::XetHash;

/// Provider's terminal record and signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignedWorkResult {
    /// Terminal commitment.
    pub result: WorkResult,
    /// Provider signature over its channel-scoped digest.
    pub signature: Sig,
}

/// Rule alleged to have been violated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(
    clippy::large_enum_variant,
    reason = "the second signed result is stored inline in the allocation-free kernel"
)]
pub enum WorkViolationKind {
    /// A second distinct result signed for the same accepted work.
    Equivocation(SignedWorkResult),
    /// The result contradicts the authorized execution envelope.
    TermsViolation,
    /// Reserved until Catena evidence has a consensus verifier.
    ReservedCatena,
}

/// Canonical records and signatures submitted against a leased bond.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WorkViolation {
    /// Authorization for the work being challenged.
    pub authorization: WorkAuthorization,
    /// Client's signature admitting the job.
    pub client_signature: Sig,
    /// Provider's signature accepting the same job.
    pub provider_signature: Sig,
    /// Signed result presented by the filer.
    pub first: SignedWorkResult,
    /// Evidence specific to the alleged violation.
    pub kind: WorkViolationKind,
}

impl WorkViolation {
    /// Verifies signatures and the asserted violation against the covered channel.
    #[must_use]
    pub fn verifies<V: SigVerifier + ?Sized>(
        &self,
        verifier: &V,
        network: NetworkId,
        channel: XetHash,
        parties: Parties,
    ) -> bool {
        let work_id = self.authorization.work_id(network, channel);
        let authorized = PayloadHash::from_bytes(work_id.into_bytes());
        let signed = |record: &SignedWorkResult| {
            record.result.work_id == work_id
                && verifier.verify_sig(
                    record.signature,
                    parties.taker().signer(),
                    PayloadHash::from_bytes(record.result.digest(network, channel).into_bytes()),
                )
        };
        self.authorization.channel_id == channel
            && match &self.kind {
                WorkViolationKind::Equivocation(second) => {
                    self.first.result != second.result && signed(second)
                }
                WorkViolationKind::TermsViolation => {
                    self.first.result.violates(&self.authorization)
                }
                WorkViolationKind::ReservedCatena => false,
            }
            && signed(&self.first)
            && verifier.verify_sig(self.client_signature, parties.maker().signer(), authorized)
            && verifier.verify_sig(
                self.provider_signature,
                parties.taker().signer(),
                authorized,
            )
    }
}

impl Encode for SignedWorkResult {
    const MAX_ENCODED_SIZE: usize = WorkResult::MAX_ENCODED_SIZE + Sig::MAX_ENCODED_SIZE;
    fn encoded_size(&self) -> usize {
        Self::MAX_ENCODED_SIZE
    }
    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        self.result.encode_to(writer);
        self.signature.encode_to(writer);
    }
}

impl Decode for SignedWorkResult {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut consumed = 0;
        let result = decode_field(buf, &mut consumed)?;
        let signature = decode_field(buf, &mut consumed)?;
        Ok((Self { result, signature }, consumed))
    }
}

impl Encode for WorkViolation {
    const MAX_ENCODED_SIZE: usize = WorkAuthorization::MAX_ENCODED_SIZE
        + 2 * Sig::MAX_ENCODED_SIZE
        + 1
        + 2 * SignedWorkResult::MAX_ENCODED_SIZE;
    fn encoded_size(&self) -> usize {
        WorkAuthorization::MAX_ENCODED_SIZE
            + 2 * Sig::MAX_ENCODED_SIZE
            + 1
            + SignedWorkResult::MAX_ENCODED_SIZE
            + match self.kind {
                WorkViolationKind::Equivocation(_) => SignedWorkResult::MAX_ENCODED_SIZE,
                WorkViolationKind::TermsViolation | WorkViolationKind::ReservedCatena => 0,
            }
    }
    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        self.authorization.encode_to(writer);
        self.client_signature.encode_to(writer);
        self.provider_signature.encode_to(writer);
        self.first.encode_to(writer);
        match &self.kind {
            WorkViolationKind::Equivocation(second) => {
                0u8.encode_to(writer);
                second.encode_to(writer);
            }
            WorkViolationKind::TermsViolation => 1u8.encode_to(writer),
            WorkViolationKind::ReservedCatena => 2u8.encode_to(writer),
        }
    }
}

impl Decode for WorkViolation {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut offset = 0;
        let authorization = decode_field(buf, &mut offset)?;
        let client_signature = decode_field(buf, &mut offset)?;
        let provider_signature = decode_field(buf, &mut offset)?;
        let first = decode_field(buf, &mut offset)?;
        let kind = match decode_field(buf, &mut offset)? {
            0 => WorkViolationKind::Equivocation(decode_field(buf, &mut offset)?),
            1 => WorkViolationKind::TermsViolation,
            2 => WorkViolationKind::ReservedCatena,
            tag => return Err(DecodeError::InvalidTag { tag }),
        };
        Ok((
            Self {
                authorization,
                client_signature,
                provider_signature,
                first,
                kind,
            },
            offset,
        ))
    }
}
