//! Bilateral funding consumed by an edge open.
//!
//! Abstract counterpart: the funding inputs in `models/l1.qnt::openEdge`.
//! `Funding` carries one bounded per-party list of coin ids; the kernel
//! consumes those coins and locks their summed value into the produced
//! edge.

use super::{MAX_PARTY_INPUTS, PartyCoins};
use crate::{
    canonical::{
        Decode, DecodeError, ENVELOPE_SIZE, Encode, Writer, decode_envelope, decode_field,
        encode_envelope, tag,
    },
    list::List,
    primitive::CoinId,
};

/// Funding consumed by an edge open.
#[derive(Debug, Clone, Eq, Hash, PartialEq)]
pub struct Funding([PartyCoins; 2]);

impl Funding {
    /// Creates the input lists in canonical side order.
    #[must_use]
    pub const fn new(a: PartyCoins, b: PartyCoins) -> Self {
        Self([a, b])
    }

    /// Returns the funding input IDs of one side.
    #[must_use]
    pub const fn get(&self, side: crate::Side) -> &List<CoinId, MAX_PARTY_INPUTS> {
        side.get(&self.0)
    }

    pub(super) const fn len(&self) -> usize {
        let [a, b] = &self.0;
        a.len() + b.len()
    }

    /// Every coin of both sides, side A's first.
    pub fn iter(&self) -> impl Iterator<Item = CoinId> + '_ {
        self.0.iter().flat_map(|coins| coins.iter().copied())
    }
}

impl Encode for Funding {
    const MAX_ENCODED_SIZE: usize = ENVELOPE_SIZE + 2 * <PartyCoins as Encode>::MAX_ENCODED_SIZE;

    fn encoded_size(&self) -> usize {
        ENVELOPE_SIZE + self.0.iter().map(Encode::encoded_size).sum::<usize>()
    }

    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        encode_envelope(writer, tag::FUNDING);
        for coins in &self.0 {
            coins.encode_to(writer);
        }
    }
}

impl Decode for Funding {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut consumed = decode_envelope(buf, tag::FUNDING)?;
        let a = decode_field(buf, &mut consumed)?;
        let b = decode_field(buf, &mut consumed)?;
        Ok((Self::new(a, b), consumed))
    }
}
