//! Height deadlines for work accepted on a channel.

use crate::{BlockHeight, ChannelTiming};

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

impl ChannelTiming {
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
        let acceptance = advance(anchor, self.admission)?;
        let dispatch = advance(acceptance, self.dispatch)?;
        let terminal = advance(dispatch, self.delivery)?;
        let payment = advance(terminal, self.grace)?;
        (payment < horizon).then_some(WorkJobDeadlines {
            acceptance,
            dispatch,
            terminal,
            payment,
        })
    }
}
