//! Certified history enters execution through the same boundary for every source.
use super::*;

#[derive(Clone)]
pub(super) struct FinalizedInput {
    archive: ChainIndexer,
    readiness: Arc<Readiness>,
    trust: Trust,
}

impl FinalizedInput {
    pub(super) fn new(archive: ChainIndexer, readiness: Arc<Readiness>, trust: Trust) -> Self {
        Self {
            archive,
            readiness,
            trust,
        }
    }

    pub(super) async fn accept(
        &self,
        incoming: &FinalizedBlock,
        source: Option<&replication::Sources>,
    ) -> Result<(), Error> {
        self.readiness.running()?;
        let (block, proof) = self.trust.verify(incoming)?;
        let height = proof
            .certified_height(incoming.snapshot.height)
            .map_err(invalid)?;
        self.readiness.advance(Some(height), 0);
        if let Some(source) = source {
            source.observe(height);
        }
        self.archive.accept_verified_proof(block, proof).await?;
        Ok(())
    }
}
