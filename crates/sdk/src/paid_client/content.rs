//! Restore every bought channel's content obligations before node collection.
use super::*;
use hellas_channel::work_store::{
    ChannelStore, WorkStoreError,
    journal::{Journal, JournalKind},
};
use hellas_store::content::DiskStore;
use std::collections::BTreeMap;

/// Restores the content that every channel this home buys work on still needs.
/// This performs no chain read and does not open admission.
pub async fn recover_content(config: &WorkConfig, content: &DiskStore) -> Result<()> {
    let mut unmatched = BTreeMap::new();
    for root in &config
        .chain
        .client_journal_roots()
        .map_err(hellas_channel::work_store::JournalError::from)
        .map_err(WorkStoreError::from)?
    {
        for stem in Journal::stems(root).map_err(WorkStoreError::from)? {
            if !stem.starts_with("channel-") {
                continue;
            }
            let (id, replay) = Journal::inspect(root, &stem)
                .await
                .map_err(WorkStoreError::from)?;
            if id.kind != JournalKind::Channel
                || id.side != hellas_kernel::Side::A
                || stem != format!("channel-{}", hex::encode(id.key))
            {
                return Err(PaidClientError::UnmatchedChannel {
                    path: Journal::path(root, &stem),
                });
            }
            if replay.checkpoint.is_some() || !replay.records.is_empty() {
                unmatched.insert(id.key, Journal::path(root, &stem));
            }
        }
    }
    for opening in config.setups(hellas_kernel::Side::A).all().await? {
        if opening.origin().is_none() {
            continue;
        }
        let recovered = ChannelStore::recover(
            &journal_root(config, &opening)?,
            opening.descriptor().channel().clone(),
            hellas_kernel::Side::A,
            content.clone(),
            &Secp256k1Verifier::new(),
        )
        .await?;
        // Journal::Drop closes synchronously. The shared Disk Core keeps the
        // restored pins and Work reservations after this handle ends.
        if let Some(store) = recovered {
            unmatched.remove(&ChannelStore::journal_key(store.state().channel()));
        }
    }
    if let Some((_, path)) = unmatched.into_iter().next() {
        return Err(PaidClientError::UnmatchedChannel { path });
    }
    Ok(())
}
