#![allow(clippy::redundant_pub_crate)]

//! A bonded payment holds the provider's stake through the evidence filing cutoff.
//! Its lease occupies one registry slot and survives payment settlement.
//! A proven violation or stake recovery consumes the bond and clears that slot.

use crate::{
    canonical::{
        Decode, DecodeError, ENVELOPE_SIZE, Encode, Writer, decode_envelope, decode_field,
        encode_envelope, tag,
    },
    consts::REGISTRY_CHUNK_DATA_CAPACITY,
    error::BondLeaseFault,
    network::NetworkId,
    primitive::{EdgeId, TermsHash},
    registry::{
        RegistryChunk, RegistryChunkId, RegistryMutation, RegistryNamespace, RegistryRecordTag,
    },
    store::Batch,
};

/// Body version every bond-lease record carries. Decode rejects any
/// other value, so one body shape has exactly one meaning.
const BOND_LEASE_VERSION: u8 = 4;

const _: () = assert!(BondLease::ENCODED_SIZE <= REGISTRY_CHUNK_DATA_CAPACITY);

/// The payment edge, terms commitment and filing deadline for a leased bond.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub struct BondLease {
    bond_edge: EdgeId,
    payment_edge: EdgeId,
    payment_terms_hash: TermsHash,
    filing_cutoff: u64,
}

impl BondLease {
    /// Canonical encoded length, envelope included.
    pub const ENCODED_SIZE: usize = ENVELOPE_SIZE
        + u8::MAX_ENCODED_SIZE
        + 2 * EdgeId::MAX_ENCODED_SIZE
        + TermsHash::MAX_ENCODED_SIZE
        + u64::MAX_ENCODED_SIZE;

    /// Creates the lease a payment open takes out over `bond_edge`.
    #[must_use]
    pub(crate) const fn opened(
        bond_edge: EdgeId,
        payment_edge: EdgeId,
        payment_terms_hash: TermsHash,
        filing_cutoff: u64,
    ) -> Self {
        Self {
            bond_edge,
            payment_edge,
            payment_terms_hash,
            filing_cutoff,
        }
    }

    /// Returns the bond this lease is held over.
    #[must_use]
    pub const fn bond_edge(&self) -> EdgeId {
        self.bond_edge
    }

    /// Returns the payment channel holding the lease.
    #[must_use]
    pub const fn payment_edge(&self) -> EdgeId {
        self.payment_edge
    }

    /// Returns the payment terms the lease is bound to.
    #[must_use]
    pub const fn payment_terms_hash(&self) -> TermsHash {
        self.payment_terms_hash
    }

    /// Finalized height at which recovery replaces the right to file evidence.
    #[must_use]
    pub const fn filing_cutoff(&self) -> u64 {
        self.filing_cutoff
    }

    fn to_chunk(self) -> Option<RegistryChunk> {
        let mut bytes = [0; Self::ENCODED_SIZE];
        self.write_to(&mut bytes);
        RegistryChunk::split(
            RegistryNamespace::BondLease,
            RegistryRecordTag::BondLease,
            &bytes,
            0,
        )
    }
}

/// Registry slot holding the lease over `bond_edge`.
#[must_use]
pub fn bond_lease_slot(network: NetworkId, bond_edge: EdgeId) -> RegistryChunkId {
    RegistryChunkId::derive(
        network,
        RegistryNamespace::BondLease,
        bond_edge.to_bytes(),
        0,
    )
}

/// Reads a bond lease from its derived slot. An empty slot means the bond is unleased.
///
/// # Errors
///
/// A present chunk must contain the complete canonical lease for the requested bond.
pub fn parse_bond_lease(
    chunk: Option<RegistryChunk>,
    bond_edge: EdgeId,
) -> Result<Option<BondLease>, BondLeaseFault> {
    let Some(chunk) = chunk else {
        return Ok(None);
    };
    if chunk.namespace() != RegistryNamespace::BondLease
        || chunk.record_tag() != RegistryRecordTag::BondLease
        || chunk.chunk_count() != 1
        || chunk.chunk_index() != 0
        || usize::from(chunk.value_len()) != BondLease::ENCODED_SIZE
    {
        return Err(BondLeaseFault::Shape);
    }
    let lease = BondLease::decode_exact(chunk.data()).map_err(|_| BondLeaseFault::Body)?;
    if lease.bond_edge != bond_edge {
        return Err(BondLeaseFault::Edge);
    }
    Ok(Some(lease))
}

pub(crate) fn read_bond_lease<B: Batch>(
    batch: &B,
    network: NetworkId,
    bond_edge: EdgeId,
) -> Result<Option<BondLease>, BondLeaseFault> {
    parse_bond_lease(
        batch.registry_chunk(bond_lease_slot(network, bond_edge)),
        bond_edge,
    )
}

pub(crate) fn create_mutation(network: NetworkId, lease: BondLease) -> Option<RegistryMutation> {
    Some(RegistryMutation::write(
        bond_lease_slot(network, lease.bond_edge),
        lease.to_chunk()?,
    ))
}

impl Encode for BondLease {
    const MAX_ENCODED_SIZE: usize = Self::ENCODED_SIZE;

    fn encoded_size(&self) -> usize {
        Self::ENCODED_SIZE
    }

    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        encode_envelope(writer, tag::BOND_LEASE);
        BOND_LEASE_VERSION.encode_to(writer);
        self.bond_edge.encode_to(writer);
        self.payment_edge.encode_to(writer);
        self.payment_terms_hash.encode_to(writer);
        // Raw eight bytes, not the `BlockHeight` composite: §0.1 fixes
        // every height inside a registry record as a bare `u64`.
        self.filing_cutoff.encode_to(writer);
    }
}

impl Decode for BondLease {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut consumed = decode_envelope(buf, tag::BOND_LEASE)?;
        let version = decode_field::<u8>(buf, &mut consumed)?;
        if version != BOND_LEASE_VERSION {
            return Err(DecodeError::InvalidTag { tag: version });
        }
        let bond_edge = decode_field(buf, &mut consumed)?;
        let payment_edge = decode_field(buf, &mut consumed)?;
        let payment_terms_hash = decode_field(buf, &mut consumed)?;
        let filing_cutoff = decode_field(buf, &mut consumed)?;
        Ok((
            Self {
                bond_edge,
                payment_edge,
                payment_terms_hash,
                filing_cutoff,
            },
            consumed,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lease_slot_distinguishes_absence_from_malformed_state() {
        let bond = EdgeId::from_bytes([0x11; EdgeId::LENGTH]);
        let payment = EdgeId::from_bytes([0x22; EdgeId::LENGTH]);
        let lease = BondLease::opened(
            bond,
            payment,
            TermsHash::from_bytes([0x33; TermsHash::LENGTH]),
            9_001,
        );
        let Some(chunk) = lease.to_chunk() else {
            panic!("lease fits one slot");
        };
        assert_eq!(BondLease::ENCODED_SIZE, 107);
        assert_eq!(parse_bond_lease(None, bond), Ok(None));
        assert_eq!(parse_bond_lease(Some(chunk), bond), Ok(Some(lease)));
        assert_eq!(
            parse_bond_lease(Some(chunk), payment),
            Err(BondLeaseFault::Edge)
        );
        let chunk_with = |value: &[u8]| {
            RegistryChunk::split(
                RegistryNamespace::BondLease,
                RegistryRecordTag::BondLease,
                value,
                0,
            )
        };
        assert_eq!(
            parse_bond_lease(chunk_with(&[0]), bond),
            Err(BondLeaseFault::Shape)
        );
        let mut bytes = [0; BondLease::ENCODED_SIZE];
        lease.write_to(&mut bytes);
        bytes[ENVELOPE_SIZE] = BOND_LEASE_VERSION - 1;
        assert_eq!(
            parse_bond_lease(chunk_with(&bytes), bond),
            Err(BondLeaseFault::Body)
        );
    }
}
