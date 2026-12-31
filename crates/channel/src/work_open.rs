//! Drives a paid channel's opening from certified reads of its chain.
use std::collections::BTreeSet;

use hellas_kernel::{ChannelRecord, CoinId, Edge, EdgeId, Secp256k1Verifier};

use crate::model::setup::ObservedChannel;
use crate::work_close::{BlockSourceError, TxSink, observe, observe_absence};
use crate::work_store::{
    ChannelStore, SetupDecision, SetupDriver, SetupOrigin, SetupState, WorkStoreError,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupQuery {
    pub edge: EdgeId,
    pub funding: BTreeSet<CoinId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedSetup {
    pub query: SetupQuery,
    pub height: u64,
    pub certified_at_ms: u64,
    pub payload: [u8; 32],
    pub payment: Option<Edge>,
    pub record: Option<ChannelRecord>,
    /// Whether every funding coin is there to spend.
    pub funded: bool,
}

impl FinalizedSetup {
    pub fn observed_channel(&self) -> ObservedChannel<'_> {
        ObservedChannel {
            height: self.height,
            certified_at_ms: self.certified_at_ms,
            payload: self.payload,
            payment: self.payment.as_ref(),
            record: self.record.as_ref(),
            settlement: None,
        }
    }
}

/// What one step of an opening came to.
#[derive(Debug)]
pub enum SetupAdvance {
    /// Nothing for this endpoint to do until the other side or the chain moves.
    Waiting,
    /// The signed Open was sent to consensus. A later read shows whether it landed.
    Submitted(hellas_rpc::SubmitTxOutcome),
    /// The channel is live, and its journal is open at `origin`.
    Mounted {
        origin: SetupOrigin,
        channel: Box<ChannelStore>,
    },
    /// The opening ended without a channel.
    Expired,
}

/// Why one step of an opening did not finish.
#[derive(Debug, thiserror::Error)]
pub enum SetupDriveError {
    #[error(transparent)]
    Source(#[from] BlockSourceError),
    #[error(transparent)]
    Store(#[from] WorkStoreError),
}

impl SetupDriver {
    /// Records what `read` shows of the channel, without acting on it.
    pub async fn observe(&self, read: &FinalizedSetup) -> Result<SetupState, WorkStoreError> {
        let (state, _) = self.step(|state| state.observe(read)).await?;
        Ok(state)
    }

    /// Takes one step from `read`. The caller has the clock: it reads the chain
    /// again and comes back until the channel is mounted or the opening expires.
    /// The peer is still answered while the sink takes a transaction.
    pub async fn advance<T: TxSink + ?Sized>(
        &self,
        read: &FinalizedSetup,
        sink: &T,
        now: std::time::SystemTime,
    ) -> Result<SetupAdvance, SetupDriveError> {
        let (state, decision) = self.step(|state| state.observe(read)).await?;
        Ok(match decision {
            SetupDecision::Wait => SetupAdvance::Waiting,
            SetupDecision::SubmitOpen(open) => SetupAdvance::Submitted(sink.submit(*open).await?),
            SetupDecision::Complete(origin) => SetupAdvance::Mounted {
                origin,
                channel: Box::new(Box::pin(self.mount(&state, origin, read, now)).await?),
            },
            SetupDecision::Expired => SetupAdvance::Expired,
        })
    }

    /// Opens the channel's journal and applies `read` as its first observation: a
    /// contest started before this endpoint first looked is already in that read.
    async fn mount(
        &self,
        state: &SetupState,
        origin: SetupOrigin,
        read: &FinalizedSetup,
        now: std::time::SystemTime,
    ) -> Result<ChannelStore, SetupDriveError> {
        let verifier = Secp256k1Verifier::new();
        let resources = self.resources();
        let mut channel = ChannelStore::open(
            &resources.journals,
            state.descriptor().channel().clone(),
            state.side(),
            origin,
            resources.content.clone(),
            &verifier,
        )
        .await?;
        let observed = read.observed_channel();
        // A channel consumed while this endpoint was away mounts frozen; its
        // watcher then recovers the Close from the blocks it missed.
        if observed.payment.is_some() {
            observe(&mut channel, &observed, &verifier, now).await?;
        } else {
            observe_absence(&mut channel, origin.edge, &observed, &verifier).await?;
        }
        Ok(channel)
    }
}
