//! Restore every client book's content obligations before node collection.
use super::*;
use hellas_channel::work_store::{ChannelStore, scan_initialized_channels};
use hellas_kernel::NetworkId;
use hellas_private::StoreLocation;
use hellas_store::content::DiskStore;

/// Restore a client root without chain reads or admission. The host
/// must call it for every root sharing the upper before `finish_recovery`.
/// Ordinary online setup/origin/chain checks still gate admission and execution.
pub async fn recover_content(
    root: &StoreLocation,
    network: NetworkId,
    content: &DiskStore,
) -> Result<()> {
    recover_books(root, network, content, None).await
}

/// A daemon hands its recovered writers straight to the observers after the
/// content barrier. A short-lived client keeps only their content pins.
pub(crate) struct RecoveredBook {
    pub(super) setup: SetupStore,
    pub(super) journal: Option<ChannelStore>,
}

pub(crate) async fn recover_books(
    root: &StoreLocation,
    network: NetworkId,
    content: &DiskStore,
    mut keep: Option<&mut Vec<RecoveredBook>>,
) -> Result<()> {
    use hellas_kernel::Side;
    let mut unmatched = scan_initialized_channels(root, network, Side::A).await?;
    let verifier = Secp256k1Verifier::new();
    for id in funding::setup_ids(root, network).await? {
        let mut setup = SetupStore::open_existing(root, network, id, Side::A, &verifier).await?;
        let mut journal = match (setup.state().close_descriptor(), setup.state().origin()) {
            (Some(descriptor), Some(origin)) if unmatched.remove(&descriptor.channel().id()) => {
                Some(
                    ChannelStore::open_existing(
                        root,
                        descriptor.channel().clone(),
                        Side::A,
                        origin,
                        content.clone(),
                        &verifier,
                    )
                    .await?,
                )
            }
            _ => None,
        };
        if let Some(books) = keep.as_deref_mut() {
            // Only armed setups and open channels need to hand a writer to
            // an observer. Do not retain thousands of historical connections.
            if setup.state().origin().is_some() {
                setup.close().await;
            }
            if let Some(book) = journal.as_mut()
                && book.state().is_settled()
            {
                book.close().await?;
            }
            books.push(RecoveredBook { setup, journal });
        }
    }
    if !unmatched.is_empty() {
        return Err(PaidClientError::UnmatchedChannel {
            path: root.to_path_buf(),
        });
    }
    Ok(())
}
