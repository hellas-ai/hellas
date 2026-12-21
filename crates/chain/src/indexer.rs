#[cfg(feature = "indexer-api")]
pub(crate) mod archive_head;
#[cfg(any(test, feature = "full-node"))]
mod retention;
#[cfg(feature = "indexer-api")]
pub(crate) mod trusted_epochs;
use crate::{
    app::{HellasBlock, MarshalMailbox},
    light_client::{FinalizedBlock, FinalizedBlockQuery, LatestBlock, QueryError},
};
#[cfg(any(test, feature = "full-node"))]
use crate::{config::Config, consensus::Finalization};
use commonware_codec::Encode;
use commonware_cryptography::certificate::Verifier as CertificateVerifier;

// Both roles use the same threshold certificate format. Only validators carry a roster.
pub trait ChainVerifier:
    commonware_consensus::simplex::scheme::CertificateVerifier<Digest>
    + CertificateVerifier<
        Certificate = <crate::consensus::Verifier as CertificateVerifier>::Certificate,
    >
{
}
impl ChainVerifier for crate::consensus::Verifier {}
#[cfg(feature = "validator")]
impl ChainVerifier for crate::domain::Scheme {}
use commonware_consensus::{
    Block as _, CertifiableBlock, Heightable, simplex::marshal::Identifier as MarshalIdentifier,
    types::Height,
};
#[cfg(any(test, feature = "full-node"))]
use commonware_consensus::{
    simplex::marshal::{self, Start, core::Actor as MarshalActor, standard::Standard},
    types::ViewDelta,
};
use commonware_cryptography::{Digestible, sha256::Digest};
#[cfg(any(test, feature = "full-node"))]
use commonware_runtime::{Clock, Metrics, Spawner, Storage};
#[cfg(any(test, feature = "full-node"))]
use commonware_utils::NZU64;
#[cfg(any(test, feature = "full-node"))]
use rand_core::CryptoRng;
#[cfg(any(test, feature = "full-node"))]
use std::{num::NonZeroUsize, sync::Arc};

#[cfg(any(test, feature = "full-node"))]
pub(crate) type Archive<E, V> = retention::Retained<
    commonware_storage::archive::prunable::Archive<
        commonware_storage::translator::EightCap,
        E,
        Digest,
        V,
    >,
>;
#[cfg(any(test, feature = "full-node"))]
pub(crate) type ArchiveActor<E, P, H> = MarshalActor<
    E,
    Standard<HellasBlock>,
    P,
    Archive<E, Finalization<<P as commonware_cryptography::certificate::Provider>::Verifier>>,
    Archive<E, Arc<HellasBlock>>,
    H,
    commonware_parallel::Sequential,
    commonware_utils::acknowledgement::Exact,
    crate::domain::PublicKey,
>;

/// All roles open exactly these stores with the same codec and partition names.
#[cfg(any(test, feature = "full-node"))]
pub(crate) async fn init<E, P, H>(
    context: E,
    partition_prefix: &str,
    config: &Config,
    start: Start<P::Verifier, Digest, commonware_cryptography::Digested<HellasBlock>>,
    provider: P,
    epocher: H,
    #[cfg(feature = "indexer-api")] archive_head: Option<archive_head::ArchiveHead>,
) -> (
    ArchiveActor<E, P, H>,
    ChainIndexer<P::Verifier>,
    marshal::core::Floor,
)
where
    E: Clock + Metrics + Spawner + Storage + CryptoRng,
    P: commonware_cryptography::certificate::Provider<
            Scope = commonware_consensus::types::Epoch,
            Verifier: ChainVerifier,
        >,
    H: commonware_consensus::types::Epocher,
{
    let floor = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let certificates = retention::open::<_, Finalization<P::Verifier>>(
        context.child("finalizations_by_height"),
        format!("{partition_prefix}-certificates"),
        config,
        (),
        floor.clone(),
        #[cfg(feature = "indexer-api")]
        archive_head.clone(),
    )
    .await;
    let blocks = retention::open::<_, Arc<HellasBlock>>(
        context.child("finalized_blocks"),
        format!("{partition_prefix}-blocks"),
        config,
        (),
        floor.clone(),
        #[cfg(feature = "indexer-api")]
        archive_head.clone(),
    )
    .await;
    // Recover the same selector used by marshal, even when execution is far
    // behind. A missing tip block can be repaired after a crash.
    #[cfg(feature = "indexer-api")]
    if let Some(head) = &archive_head {
        use commonware_consensus::simplex::marshal::store::{Blocks as _, Certificates as _};
        if let Some(height) = certificates.last_index() {
            let cert = certificates
                .get(commonware_storage::archive::Identifier::Index(height.get()))
                .await
                .expect("read archived tip certificate")
                .expect("archive tip certificate missing");
            let digest = cert.proposal.payload;
            head.certificate(height.get(), digest);
            if let Some(block) = blocks
                .get(commonware_storage::archive::Identifier::Key(&digest))
                .await
                .expect("read archived tip block")
            {
                head.block(height.get(), digest, block.timestamp());
            }
        }
    }
    let (actor, marshal, progress) = MarshalActor::init(
        context.child("marshal"),
        certificates,
        blocks,
        marshal::Config {
            provider,
            epocher,
            start,
            partition_prefix: partition_prefix.to_owned(),
            mailbox_size: NonZeroUsize::new(config.mailbox_size).unwrap_or(NonZeroUsize::MIN),
            view_retention: ViewDelta::new(config.activity_timeout),
            prunable_items_per_section: NZU64!(256),
            page_cache: config.page_cache(),
            replay_buffer: NonZeroUsize::new(config.replay_buffer).unwrap_or(NonZeroUsize::MIN),
            key_write_buffer: NonZeroUsize::new(config.write_buffer).unwrap_or(NonZeroUsize::MIN),
            value_write_buffer: NonZeroUsize::new(config.write_buffer).unwrap_or(NonZeroUsize::MIN),
            block_codec_config: (),
            max_repair: NonZeroUsize::new(config.max_repair).unwrap_or(NonZeroUsize::MIN),
            max_pending_acks: NonZeroUsize::MIN,
            strategy: commonware_parallel::Sequential,
        },
    )
    .await;
    let mut indexer = ChainIndexer::new(marshal);
    indexer.storage_floor = floor;
    (actor, indexer, progress)
}

#[derive(Clone)]
pub struct ChainIndexer<S: CertificateVerifier = crate::consensus::Verifier> {
    pub(crate) marshal: MarshalMailbox<S>,
    #[cfg(feature = "full-node")]
    retained_from: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(any(test, feature = "full-node"))]
    storage_floor: Arc<std::sync::atomic::AtomicU64>,
}

impl<S: ChainVerifier> ChainIndexer<S> {
    /// Store a proof already verified against the node's provisioned authority.
    /// Retain the certificate too: a downloaded ancestor is not necessarily
    /// within one public proof's bounds of the subscribed head.
    #[cfg(any(test, feature = "test-support", feature = "full-node"))]
    pub(crate) async fn accept_verified_proof(
        &self,
        block: HellasBlock,
        proof: crate::finality_proof::FinalityProof,
    ) -> Result<(), QueryError> {
        use commonware_consensus::simplex::types::CertificateActivity;
        // Store the certified terminal before its ancestors. Once the certificate
        // is registered, every subsequently exposed ancestor has local evidence.
        let mut blocks = std::iter::once(block).chain(proof.descendants).rev();
        let terminal = blocks.next().expect("proof includes its target block");
        if !self
            .marshal
            .verified(
                terminal.context().round,
                commonware_cryptography::Digested::compute(
                    terminal,
                    &commonware_parallel::Sequential,
                )
                .await,
            )
            .await
        {
            return Err(QueryError::ChannelClosed);
        }
        if !self
            .marshal
            .clone()
            .report_certificate(CertificateActivity::Finalization(Finalization {
                proposal: proof.certificate.proposal,
                certificate: proof.certificate.certificate,
            }))
            .accepted()
        {
            return Err(QueryError::ChannelClosed);
        }
        for candidate in blocks {
            if !self
                .marshal
                .verified(
                    candidate.context().round,
                    commonware_cryptography::Digested::compute(
                        candidate,
                        &commonware_parallel::Sequential,
                    )
                    .await,
                )
                .await
            {
                return Err(QueryError::ChannelClosed);
            }
        }
        Ok(())
    }
}
impl<S: CertificateVerifier> ChainIndexer<S> {
    #[cfg(feature = "full-node")]
    pub(crate) fn retain_from(&self, public_floor: u64, recovery_floor: u64) {
        self.retained_from
            .fetch_max(public_floor, std::sync::atomic::Ordering::AcqRel);
        self.storage_floor
            .fetch_max(recovery_floor, std::sync::atomic::Ordering::AcqRel);
        self.marshal.prune(Height::new(recovery_floor));
    }

    pub fn new(marshal: MarshalMailbox<S>) -> Self {
        Self {
            marshal,
            #[cfg(feature = "full-node")]
            retained_from: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(any(test, feature = "full-node"))]
            storage_floor: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub async fn get_finalization(&self, payload: Digest) -> Result<Option<Vec<u8>>, QueryError> {
        let Some((height, stored_payload)) = self.marshal.get_info(&payload).await else {
            return Ok(None);
        };
        if stored_payload != payload {
            return Err(QueryError::StateUnavailable(
                "finalization index returned a mismatched payload".to_string(),
            ));
        }
        Ok(self
            .get_finalized_block_at(height, payload)
            .await?
            .map(|block| block.snapshot.finalization))
    }

    pub async fn get_latest_block(&self) -> Result<Option<LatestBlock>, QueryError> {
        Ok(self
            .get_finalized_block(FinalizedBlockQuery::Latest)
            .await?
            .map(|block| block.snapshot))
    }

    pub async fn get_finalized_block(
        &self,
        query: FinalizedBlockQuery,
    ) -> Result<Option<FinalizedBlock>, QueryError> {
        let info = match query {
            FinalizedBlockQuery::Latest => self.marshal.get_info(MarshalIdentifier::Latest).await,
            FinalizedBlockQuery::Height(height) => self.marshal.get_info(Height::new(height)).await,
            FinalizedBlockQuery::Payload(payload) => self.marshal.get_info(&payload).await,
        };
        let Some((height, payload)) = info else {
            return Ok(None);
        };
        if let FinalizedBlockQuery::Payload(expected) = query
            && payload != expected
        {
            return Err(QueryError::StateUnavailable(
                "finalized block index returned a mismatched payload".to_string(),
            ));
        }
        self.get_finalized_block_at(height, payload).await
    }

    async fn get_finalized_block_at(
        &self,
        height: Height,
        payload: Digest,
    ) -> Result<Option<FinalizedBlock>, QueryError> {
        #[cfg(feature = "full-node")]
        if height.get()
            < self
                .retained_from
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(None);
        }
        let Some(block) = self.marshal.get_block(height).await else {
            return Err(QueryError::StateUnavailable(format!(
                "finalized block is missing at height {}",
                height.get()
            )));
        };
        if block.digest() != payload {
            return Err(QueryError::StateUnavailable(
                "finalized block digest did not match index".to_string(),
            ));
        }
        let block = block.inner();
        let finalization = self.finality_proof(block).await?;
        Ok(Some(finalized_block(block, finalization)))
    }

    pub(crate) async fn finality_proof(&self, block: &HellasBlock) -> Result<Vec<u8>, QueryError> {
        let height = block.height();
        let mut descendants = Vec::new();
        let mut candidate = block.clone();
        let mut proof_bytes = 0usize;
        loop {
            if let Some(finalization) = self.marshal.get_finalization(candidate.height()).await {
                if finalization.proposal.payload != candidate.digest()
                    || finalization.proposal.round != candidate.context().round
                {
                    return Err(QueryError::StateUnavailable(
                        "finalization did not match its certified block".into(),
                    ));
                }
                let encoded = crate::finality_proof::FinalityProof::encode(
                    &finalization.encode(),
                    &descendants,
                )
                .map_err(|_| QueryError::FinalityProofUnavailable {
                    height: height.get(),
                })?;
                return Ok(encoded);
            }
            if descendants.len() >= crate::finality_proof::MAX_FINALITY_DESCENDANTS {
                return Err(QueryError::FinalityProofUnavailable {
                    height: height.get(),
                });
            }
            let next_height = candidate.height().get().checked_add(1).ok_or_else(|| {
                QueryError::StateUnavailable("finality ancestry height overflow".into())
            })?;
            let Some(child) = self.marshal.get_block(Height::new(next_height)).await else {
                return Err(QueryError::StateUnavailable(format!(
                    "no certified descendant available for finalized height {}",
                    height.get()
                )));
            };
            if child.height().get() != next_height || child.parent() != candidate.digest() {
                return Err(QueryError::StateUnavailable(
                    "finalized ancestry is not contiguous".into(),
                ));
            }
            proof_bytes = proof_bytes.saturating_add(child.encode().len());
            if proof_bytes > crate::finality_proof::MAX_FINALITY_PROOF_BYTES {
                return Err(QueryError::FinalityProofUnavailable {
                    height: height.get(),
                });
            }
            candidate = child.inner().clone();
            descendants.push(candidate.clone());
        }
    }
}

pub(crate) fn finalized_block(block: &HellasBlock, finalization: Vec<u8>) -> FinalizedBlock {
    FinalizedBlock {
        snapshot: LatestBlock {
            height: block.height().get(),
            payload: block.digest(),
            state_root: block.state_root(),
            finalization,
        },
        block: block.encode().to_vec(),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) mod fixtures;
#[cfg(all(test, feature = "full-node"))]
mod tests;
