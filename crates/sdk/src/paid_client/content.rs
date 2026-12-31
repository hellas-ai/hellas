//! Restore every bought channel's content obligations before node collection.
use super::*;
use hellas_channel::work_store::ChannelStore;
use hellas_store::content::DiskStore;

/// Restores the content that every channel this home buys work on still needs.
/// This performs no chain read and does not open admission.
pub async fn recover_content(config: &WorkConfig, content: &DiskStore) -> Result<()> {
    let setups = config.setups(hellas_kernel::Side::A);
    for opening in setups.all().await? {
        let Some(origin) = opening.origin() else {
            continue;
        };
        // The content store keeps the restored pins and reservations after
        // this handle ends.
        ChannelStore::open(
            &setups,
            opening.descriptor().channel().clone(),
            origin,
            content.clone(),
            &Secp256k1Verifier::new(),
        )
        .await?;
    }
    Ok(())
}
