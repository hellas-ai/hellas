//! Timing committed at payment open.

use crate::{
    BlockHeight,
    canonical::{Decode, DecodeError, Encode, Writer, decode_field},
};

/// Block margins and certified-time response window for a work channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WorkPaymentTiming {
    /// Blocks from the finalized proposal anchor to acceptance.
    pub admission_blocks: u64,
    /// Blocks from acceptance to dispatch.
    pub dispatch_blocks: u64,
    /// Blocks from dispatch to terminal delivery.
    pub delivery_blocks: u64,
    /// Blocks from delivery to payment expiry.
    pub oracle_grace_blocks: u64,
    /// Blocks after the bonded admission horizon during which evidence can be filed.
    pub evidence_blocks: u64,
    /// Time to respond to a close start, in certified milliseconds.
    pub response_window_ms: u64,
}

/// Absolute deadlines for a job admitted under the channel terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WorkJobDeadlines {
    /// Final height for acceptance.
    pub acceptance: BlockHeight,
    /// Dispatch cutoff.
    pub dispatch: BlockHeight,
    /// Terminal delivery cutoff.
    pub terminal: BlockHeight,
    /// Payment cutoff.
    pub payment: BlockHeight,
}

impl WorkPaymentTiming {
    /// Smallest response window accepted by consensus, in milliseconds.
    pub const MIN_WINDOW_MS: u64 = 120_000;
    /// Largest response window accepted by consensus, in milliseconds.
    pub const MAX_WINDOW_MS: u64 = 3_600_000;

    /// Derives all deadlines from the proposal anchor. Each interval must
    /// advance height, and payment must precede the admission horizon.
    #[must_use]
    pub fn deadlines(self, anchor: BlockHeight, horizon: BlockHeight) -> Option<WorkJobDeadlines> {
        let advance = |height: BlockHeight, margin| {
            if margin == 0 {
                None
            } else {
                height.get().checked_add(margin).map(BlockHeight::new)
            }
        };
        let acceptance = advance(anchor, self.admission_blocks)?;
        let dispatch = advance(acceptance, self.dispatch_blocks)?;
        let terminal = advance(dispatch, self.delivery_blocks)?;
        let payment = advance(terminal, self.oracle_grace_blocks)?;
        (payment < horizon).then_some(WorkJobDeadlines {
            acceptance,
            dispatch,
            terminal,
            payment,
        })
    }
}

impl Encode for WorkPaymentTiming {
    const MAX_ENCODED_SIZE: usize = 6 * u64::MAX_ENCODED_SIZE;

    fn encoded_size(&self) -> usize {
        Self::MAX_ENCODED_SIZE
    }

    fn encode_to<W: Writer + ?Sized>(&self, writer: &mut W) {
        self.admission_blocks.encode_to(writer);
        self.dispatch_blocks.encode_to(writer);
        self.delivery_blocks.encode_to(writer);
        self.oracle_grace_blocks.encode_to(writer);
        self.evidence_blocks.encode_to(writer);
        self.response_window_ms.encode_to(writer);
    }
}

impl Decode for WorkPaymentTiming {
    fn decode(buf: &[u8]) -> Result<(Self, usize), DecodeError> {
        let mut consumed = 0;
        let timing = Self {
            admission_blocks: decode_field(buf, &mut consumed)?,
            dispatch_blocks: decode_field(buf, &mut consumed)?,
            delivery_blocks: decode_field(buf, &mut consumed)?,
            oracle_grace_blocks: decode_field(buf, &mut consumed)?,
            evidence_blocks: decode_field(buf, &mut consumed)?,
            response_window_ms: decode_field(buf, &mut consumed)?,
        };
        Ok((timing, consumed))
    }
}
