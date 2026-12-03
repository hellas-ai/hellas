//! Recover the included Close of an edge from the certified blocks its journal missed.
use super::WorkChannelSnapshot;
use crate::{
    FinalizedBlock, FinalizedBlockQuery, FinalizedBlockView, LightClient, QueryError,
    domain::{Digest, Transaction},
    work_blocks::WorkBlocks,
};
use hellas_channel::{
    model::setup::{Settlement, SettlementEvidence},
    work_store::EdgeConsumed,
};
use hellas_kernel::{ChannelAction, EdgeId, Proof, Tx};

/// Finalized blocks by height, for walking back from a consumed edge.
pub trait ChannelHistory: Sync {
    /// The finalized block at `height`, or `None` when the source no longer
    /// retains it.
    fn history_block(
        &self,
        height: u64,
    ) -> impl Future<Output = Result<Option<FinalizedBlock>, QueryError>> + Send;
}

impl<C: LightClient + Sync> ChannelHistory for C {
    fn history_block(
        &self,
        height: u64,
    ) -> impl Future<Output = Result<Option<FinalizedBlock>, QueryError>> + Send {
        self.get_finalized_block(FinalizedBlockQuery::Height(height))
    }
}

impl<C: LightClient + Sync> ChannelHistory for WorkBlocks<C> {
    fn history_block(
        &self,
        height: u64,
    ) -> impl Future<Output = Result<Option<FinalizedBlock>, QueryError>> + Send {
        self.client().history_block(height)
    }
}

/// A walk down the blocks between a journal's last live read of an edge and
/// its first read of the edge consumed. The Close is in one of them.
#[derive(Debug)]
pub struct CloseHistory {
    edge: EdgeId,
    height: u64,
    payload: Digest,
    live_height: u64,
    live_lanes: [u64; 2],
    close: Option<SettlementEvidence>,
    lanes: [Option<u64>; 2],
}

/// Where one wake of a close history walk left it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseRecovery {
    /// The read now carries the Close and can be applied.
    Recovered,
    /// The wake's time ran out first; the next wake resumes the walk.
    Walking,
    /// This source no longer retains the block at `height`.
    Pruned { height: u64 },
}

/// Why a close history walk stopped short.
#[derive(Debug, thiserror::Error)]
pub enum CloseHistoryError {
    /// The source failed, or answered no block within the wake; another may.
    #[error(transparent)]
    Source(#[from] QueryError),
    /// The source's blocks contradict the chain the journal read.
    #[error("the channel's close history is inconsistent: {0}")]
    Inconsistent(&'static str),
}

impl CloseHistory {
    /// The next block the walk needs.
    #[must_use]
    pub const fn height(&self) -> u64 {
        self.height
    }

    /// Starts at the first read that found the edge consumed.
    fn new(edge: EdgeId, consumed: &EdgeConsumed) -> Self {
        Self {
            edge,
            height: consumed.height,
            payload: Digest::from(consumed.payload),
            live_height: consumed.live_height,
            live_lanes: consumed.live_lanes,
            close: None,
            lanes: [None; 2],
        }
    }

    /// Reads blocks, each the parent of the last, until the Close is found
    /// or the source no longer retains the next one (`None`). Progress is
    /// kept block by block, so a caller may stop this at any await.
    async fn walk(
        &mut self,
        source: &impl ChannelHistory,
    ) -> Result<Option<SettlementEvidence>, CloseHistoryError> {
        loop {
            let Some(block) = source.history_block(self.height).await? else {
                return Ok(None);
            };
            if let Some(evidence) = self.advance(&block)? {
                return Ok(Some(evidence));
            }
        }
    }

    fn advance(
        &mut self,
        block: &FinalizedBlock,
    ) -> Result<Option<SettlementEvidence>, CloseHistoryError> {
        let view = FinalizedBlockView::decode(block)
            .map_err(|_| CloseHistoryError::Inconsistent("a block does not decode"))?;
        if view.height() != self.height || view.payload() != self.payload {
            return Err(CloseHistoryError::Inconsistent("parent mismatch"));
        }
        for Transaction::Kernel(tx) in view.txs().iter().rev() {
            match tx {
                Tx::Close {
                    input,
                    proof,
                    outputs,
                } if *input == self.edge => {
                    let evidence = SettlementEvidence {
                        edge: self.edge,
                        height: self.height,
                        payload: self.payload.0,
                        payouts: outputs.iter().copied().collect(),
                        lanes: [0; 2],
                    };
                    match proof {
                        Proof::Agreed { lanes, .. } => {
                            return Ok(Some(SettlementEvidence {
                                lanes: *lanes,
                                ..evidence
                            }));
                        }
                        Proof::Contested { .. } => self.close = Some(evidence),
                        Proof::Mutual { .. } | Proof::Timeout { .. } => {
                            return Err(CloseHistoryError::Inconsistent(
                                "the edge closed without a channel close",
                            ));
                        }
                    }
                }
                // A finalized block contains only accepted moves. Walking backwards,
                // the first write to each lane is its value at Close. Only Start and
                // Raise write lanes; a record created otherwise starts at zero.
                Tx::Move { action } if self.close.is_some() && action.edge == self.edge => {
                    match &action.action {
                        ChannelAction::Raise { side, cert, .. } => {
                            side.other()
                                .get_mut(&mut self.lanes)
                                .get_or_insert(cert.cert.cumulative);
                        }
                        ChannelAction::Start {
                            opener, own, owed, ..
                        } => {
                            opener.get_mut(&mut self.lanes).get_or_insert(*own);
                            opener
                                .other()
                                .get_mut(&mut self.lanes)
                                .get_or_insert(owed.as_ref().map_or(0, |c| c.cert.cumulative));
                        }
                        ChannelAction::Expire => {
                            for lane in &mut self.lanes {
                                lane.get_or_insert(0);
                            }
                        }
                        ChannelAction::Violate { .. }
                        | ChannelAction::Concede { .. }
                        | ChannelAction::Exit { .. } => {}
                    }
                }
                _ => {}
            }
            if let [Some(a), Some(b)] = self.lanes
                && let Some(evidence) = self.close.take()
            {
                return Ok(Some(SettlementEvidence {
                    lanes: [a, b],
                    ..evidence
                }));
            }
        }
        if self.height == self.live_height + 1 {
            // Lanes nothing wrote since the last live read still hold its contest's values.
            let Some(evidence) = self.close.take() else {
                return Err(CloseHistoryError::Inconsistent(
                    "no channel close after the last live read",
                ));
            };
            let [a, b] = self.lanes;
            return Ok(Some(SettlementEvidence {
                lanes: [
                    a.unwrap_or(self.live_lanes[0]),
                    b.unwrap_or(self.live_lanes[1]),
                ],
                ..evidence
            }));
        }
        self.height -= 1;
        self.payload = view.parent();
        Ok(None)
    }
}

impl WorkChannelSnapshot {
    /// Walks the blocks below this read of a consumed edge until `deadline`
    /// and attaches its Close once found. Call after the journal recorded
    /// the absence as `consumed`; `history` resumes the walk across wakes
    /// and sources. A source that answers no block before the deadline has
    /// failed.
    pub async fn recover_close(
        &mut self,
        consumed: &EdgeConsumed,
        history: &mut Option<CloseHistory>,
        source: &impl ChannelHistory,
        context: &commonware_runtime::tokio::Context,
        deadline: std::time::SystemTime,
    ) -> Result<CloseRecovery, CloseHistoryError> {
        use commonware_runtime::Clock as _;
        let walk = history.get_or_insert_with(|| CloseHistory::new(self.query.edge, consumed));
        let start = walk.height;
        let walked = tokio::select! {
            walked = walk.walk(source) => Some(walked),
            () = context.sleep_until(deadline) => None,
        };
        match walked {
            Some(Ok(Some(evidence))) => {
                *history = None;
                self.settlement = Some(Settlement::Verified(evidence));
                Ok(CloseRecovery::Recovered)
            }
            Some(Ok(None)) => Ok(CloseRecovery::Pruned {
                height: walk.height,
            }),
            Some(Err(error)) => Err(error),
            None if walk.height != start => Ok(CloseRecovery::Walking),
            None => Err(QueryError::StateUnavailable(format!(
                "no channel history block at height {start} before the walk's deadline"
            ))
            .into()),
        }
    }

    /// Attaches a Close no source retains: call once every source has
    /// answered [`CloseRecovery::Pruned`] for the walk's next block.
    pub fn close_unverifiable(&mut self, history: &mut Option<CloseHistory>) {
        *history = None;
        self.settlement = Some(Settlement::Unverifiable);
    }
}
