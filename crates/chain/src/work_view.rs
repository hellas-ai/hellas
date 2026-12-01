//! Proof-checked channel and funding reads at one certified state root.

use std::collections::BTreeSet;

#[cfg(feature = "work-watcher")]
mod settlement;
#[cfg(feature = "work-watcher")]
pub use settlement::{ChannelHistory, CloseHistory, CloseHistoryError, CloseRecovery};

use crate::light_client::{LatestBlock, QueryError};
use hellas_kernel::{
    ChannelRecord, CoinId, Edge, EdgeId, RecordFault, RegistryChunk, parse_channel_record,
};

/// Objects required to decide setup and settlement at one finalized height.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkChannelQuery {
    /// Channel being observed.
    pub edge: EdgeId,
    /// Funding inputs whose liveness must be read alongside the edge.
    pub funding: BTreeSet<CoinId>,
}

impl WorkChannelQuery {
    #[cfg(feature = "client-core")]
    pub(crate) fn object_keys(
        &self,
        network: hellas_kernel::NetworkId,
    ) -> Vec<crate::domain::ObjectKey> {
        use crate::domain::ObjectKey;
        let mut keys = vec![
            ObjectKey::Edge(self.edge),
            ObjectKey::RegistryChunk(hellas_kernel::channel_record_slot(network, self.edge)),
        ];
        keys.extend(self.funding.iter().copied().map(ObjectKey::Coin));
        keys
    }
}

/// A single finalized read of the edge, its contest and all requested funding inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkChannelSnapshot {
    query: WorkChannelQuery,
    block: LatestBlock,
    certified_at_ms: u64,
    edge: Option<Edge>,
    record: Option<ChannelRecord>,
    live_funding: BTreeSet<CoinId>,
    #[cfg(feature = "work-watcher")]
    settlement: Option<hellas_channel::model::setup::Settlement>,
}

impl WorkChannelSnapshot {
    #[cfg(feature = "client-core")]
    pub(crate) fn from_objects(
        network: hellas_kernel::NetworkId,
        query: WorkChannelQuery,
        snapshot: crate::light_client::ObjectSnapshot,
    ) -> Result<Self, QueryError> {
        if snapshot.network != network {
            return Err(QueryError::Remote("object witness network differs".into()));
        }
        let edge = snapshot.edge(query.edge)?;
        let slot =
            snapshot.registry_chunk(hellas_kernel::channel_record_slot(network, query.edge))?;
        let mut live = BTreeSet::new();
        for id in &query.funding {
            if snapshot.coin(*id)?.is_some() {
                live.insert(*id);
            }
        }
        Self::new(
            query,
            snapshot.block,
            snapshot.certified_at_ms,
            edge,
            slot,
            live,
        )
        .map_err(|error| QueryError::Remote(format!("invalid channel record: {error:?}")))
    }

    /// Assembles objects read from the same certified root.
    ///
    /// # Errors
    /// The slot must be absent or contain a canonical record for this edge.
    pub fn new(
        query: WorkChannelQuery,
        block: LatestBlock,
        certified_at_ms: u64,
        edge: Option<Edge>,
        slot: Option<RegistryChunk>,
        live_funding: BTreeSet<CoinId>,
    ) -> Result<Self, RecordFault> {
        let record = parse_channel_record(slot, query.edge)?;
        Ok(Self {
            query,
            block,
            certified_at_ms,
            edge,
            record,
            live_funding,
            #[cfg(feature = "work-watcher")]
            settlement: None,
        })
    }
    /// Objects requested at this height.
    #[must_use]
    pub const fn query(&self) -> &WorkChannelQuery {
        &self.query
    }
    /// Certified block of the read.
    #[must_use]
    pub const fn block(&self) -> &LatestBlock {
        &self.block
    }
    /// Timestamp from the same finalized block as the object proofs.
    #[must_use]
    pub const fn certified_at_ms(&self) -> u64 {
        self.certified_at_ms
    }
    /// Live edge, if present.
    #[must_use]
    pub const fn edge(&self) -> Option<&Edge> {
        self.edge.as_ref()
    }
    /// Live contest, if present.
    #[must_use]
    pub const fn record(&self) -> Option<&ChannelRecord> {
        self.record.as_ref()
    }
    /// Requested coins found live at the certified height.
    #[must_use]
    pub const fn live_funding(&self) -> &BTreeSet<CoinId> {
        &self.live_funding
    }
    /// Returns the survivors only when this snapshot covers exactly the supplied inputs.
    #[must_use]
    pub fn live_funding_of(&self, funding: &BTreeSet<CoinId>) -> Option<&BTreeSet<CoinId>> {
        (&self.query.funding == funding).then_some(&self.live_funding)
    }
}

#[cfg(feature = "work-watcher")]
impl WorkChannelSnapshot {
    /// Projects a finalized read for a channel watcher.
    #[must_use]
    pub fn observed_channel(&self) -> hellas_channel::model::setup::ObservedChannel<'_> {
        hellas_channel::model::setup::ObservedChannel {
            height: self.block.height,
            certified_at_ms: self.certified_at_ms,
            payload: self.block.payload.0,
            payment: self.edge(),
            record: self.record(),
            settlement: self.settlement.as_ref(),
        }
    }
    /// Projects the read for a retained Open with the same edge and funding inputs.
    #[must_use]
    pub fn finalized_setup(
        &self,
        query: &hellas_channel::work_open::SetupQuery,
    ) -> Option<hellas_channel::work_open::FinalizedSetup> {
        if self.query.edge != query.edge {
            return None;
        }
        Some(hellas_channel::work_open::FinalizedSetup {
            query: query.clone(),
            height: self.block.height,
            certified_at_ms: self.certified_at_ms,
            payload: self.block.payload.0,
            payment: self.edge,
            record: self.record,
            live_funding: self.live_funding_of(&query.funding)?.clone(),
        })
    }
}
/// A narrow finalized read of one work channel.
///
/// Separate from [`crate::LightClient`] on purpose. This is the whole of
/// what a paid endpoint needs from a chain, and a client that does paid
/// work should not have to be handed coin queries, an activity stream,
/// and a mempool to get it. It is also what lets an endpoint be tested
/// against a state it constructs rather than a validator it runs.
pub trait FinalizedWorkView: Clone + Send + Sync + 'static {
    /// Returns every object of one channel at one finalized block.
    ///
    /// `Ok(None)` means the node has no finalized state to answer from
    /// yet — not that the channel is absent. An existing channel whose
    /// objects are all missing at a real finalized block is
    /// `Ok(Some(..))` with absent objects, and those are different
    /// facts: the first says "ask again", the second says "this is not
    /// a channel".
    fn work_channel_snapshot(
        &self,
        query: WorkChannelQuery,
    ) -> impl Future<
        Output = Result<Option<crate::light_client::Verified<WorkChannelSnapshot>>, QueryError>,
    > + Send;

    /// Returns one snapshot per query, in order. Each is coherent at its
    /// own block; different channels may be read at different blocks.
    fn work_channel_snapshots(
        &self,
        queries: Vec<WorkChannelQuery>,
    ) -> impl Future<
        Output = Result<
            Vec<Option<crate::light_client::Verified<WorkChannelSnapshot>>>,
            QueryError,
        >,
    > + Send {
        async move {
            let mut snapshots = Vec::with_capacity(queries.len());
            for query in queries {
                snapshots.push(self.work_channel_snapshot(query).await?);
            }
            Ok(snapshots)
        }
    }
}

#[cfg(feature = "client-core")]
impl FinalizedWorkView for crate::client::RemoteLightClient {
    async fn work_channel_snapshot(
        &self,
        query: WorkChannelQuery,
    ) -> Result<Option<crate::light_client::Verified<WorkChannelSnapshot>>, QueryError> {
        use crate::LightClient as _;
        let network = self.pinned_network();
        let Some(snapshot) = self.get_objects(query.object_keys(network)).await? else {
            return Ok(None);
        };
        let snapshot = WorkChannelSnapshot::from_objects(network, query, snapshot.into_inner())?;
        Ok(Some(crate::light_client::Verified::new(snapshot)))
    }

    /// One proof read per chunk of whole channels: as many channels'
    /// keys as fit the read's key limit share one certified root.
    async fn work_channel_snapshots(
        &self,
        queries: Vec<WorkChannelQuery>,
    ) -> Result<Vec<Option<crate::light_client::Verified<WorkChannelSnapshot>>>, QueryError> {
        use crate::LightClient as _;
        let network = self.pinned_network();
        let mut snapshots = Vec::with_capacity(queries.len());
        let mut chunk: Vec<WorkChannelQuery> = Vec::new();
        let mut keys = Vec::new();
        let mut queries = queries.into_iter().peekable();
        while let Some(query) = queries.next() {
            keys.extend(query.object_keys(network));
            chunk.push(query);
            let full = queries.peek().is_none_or(|next| {
                keys.len() + next.object_keys(network).len() > crate::proof_verify::MAX_CURRENT_KEYS
            });
            if !full {
                continue;
            }
            let read = self.get_objects(std::mem::take(&mut keys)).await?;
            for query in chunk.drain(..) {
                snapshots.push(match &read {
                    Some(objects) => Some(crate::light_client::Verified::new(
                        WorkChannelSnapshot::from_objects(network, query, (**objects).clone())?,
                    )),
                    None => None,
                });
            }
        }
        Ok(snapshots)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Digest;
    use hellas_kernel::{StartId, StartKind};

    #[test]
    fn snapshot_binds_record_and_funding_to_the_query() {
        let edge = EdgeId::from_bytes([1; 32]);
        let query = WorkChannelQuery {
            edge,
            funding: BTreeSet::from([CoinId::from_bytes([2; 32])]),
        };
        let block = LatestBlock {
            height: 42,
            payload: Digest::from([3; 32]),
            state_root: Digest::from([4; 32]),
            finalization: vec![],
        };
        let record = ChannelRecord {
            edge,
            start_id: StartId::from_bytes([5; 32]),
            start_height: 40,
            kind: StartKind::Expiry,
            claim: 0,
            lanes: [0; 2],
            spoke: [false; 2],
            slashed: [false; 2],
            exit: [false; 2],
        };
        let snapshot = WorkChannelSnapshot::new(
            query.clone(),
            block.clone(),
            100,
            None,
            record.to_chunk(),
            BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(snapshot.record(), Some(&record));
        assert_eq!(
            snapshot.live_funding_of(&query.funding),
            Some(&BTreeSet::new())
        );
        assert_eq!(snapshot.live_funding_of(&BTreeSet::new()), None);
        let other = WorkChannelQuery {
            edge: EdgeId::from_bytes([6; 32]),
            ..query
        };
        assert_eq!(
            WorkChannelSnapshot::new(other, block, 100, None, record.to_chunk(), BTreeSet::new()),
            Err(RecordFault::Edge)
        );
    }
}
