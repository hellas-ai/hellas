//! Chain-owned content recovery shared by native hosts and the CLI.
use crate::work_config::WorkConfig;
use hellas_channel::work_store::{ChannelStore, Setups, WorkStoreError};
use hellas_kernel::Secp256k1Verifier;
use hellas_storage::home::HomeDatabase;
use hellas_store::content::{DiskStore, IndexMode, Reservations};

pub(crate) async fn recover_content(
    setups: &Setups,
    content: &DiskStore,
) -> Result<(), WorkStoreError> {
    for opening in setups.all().await? {
        let Some(origin) = opening.origin() else {
            continue;
        };
        // The content store keeps the restored pins and reservations after
        // this handle ends.
        ChannelStore::open(
            setups,
            opening.descriptor().channel().clone(),
            origin,
            content.clone(),
            &Secp256k1Verifier::new(),
        )
        .await?;
    }
    Ok(())
}

/// Restore provider content, including chains without a listener.
pub async fn recover_provider_chains(
    database: &HomeDatabase,
    content: &DiskStore,
) -> Result<(), WorkStoreError> {
    for setups in Setups::provider_chains(database).await? {
        recover_content(&setups, content).await?;
    }
    content.finish_recovery().await?;
    Ok(())
}

/// Restore buyer content on this chain before collection.
pub async fn open_client_content(config: &WorkConfig) -> Result<DiskStore, WorkStoreError> {
    let store = DiskStore::open(
        config.chain.client().child("content"),
        vec![],
        IndexMode::Resume,
        None,
        Reservations::ram(hellas_channel::content::DEFAULT_MAX_STAGING_BYTES),
        false,
    )
    .await?;
    let restored = async {
        recover_content(&config.setups(hellas_kernel::Side::A), &store).await?;
        store.finish_recovery().await?;
        Ok(())
    }
    .await;
    if let Err(error) = restored {
        store.close().await;
        return Err(error);
    }
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hellas_private::StoreLocation;

    #[tokio::test]
    async fn provider_recovery_restores_retained_content_before_cleanup() {
        use crate::provider::tests::node::{bundle, write_accepted_channel, write_setup};
        use hellas_channel::test_support::channel::content_store;
        use hellas_store::content::{ContentStore as _, LocalStore, Scope, owner_pins};

        let directory = tempfile::tempdir().unwrap();
        write_setup(directory.path()).await;
        write_accepted_channel(directory.path()).await;
        let content = content_store(directory.path()).await;
        let pins = owner_pins(&content, "channel/").await.unwrap();
        assert_eq!(pins.len(), 1);
        for (name, pin) in &pins {
            content
                .set_pin(&Scope::Owner, name, Some(pin), None)
                .await
                .unwrap();
        }
        content.close().await;
        let other = content_store(&directory.path().join("other-store")).await;
        let database = HomeDatabase::at(&StoreLocation::for_test(directory.path()));
        let error = recover_provider_chains(&database, &other)
            .await
            .unwrap_err()
            .to_string();
        let tree = pins.values().next().unwrap().target.object().id();
        assert!(
            error.contains(&format!("(tree {tree}): content is missing")),
            "{error}"
        );
        other.close().await;
        let content = content_store(directory.path()).await;
        recover_provider_chains(&database, &content).await.unwrap();
        assert_eq!(owner_pins(&content, "channel/").await.unwrap(), pins);
        assert_eq!(content.collect(&Scope::Owner).await.unwrap().objects, 0);
        let input = bundle().canonical_bytes().unwrap();
        let bytes = hellas_channel::content::read(
            &LocalStore::Disk(content.clone()),
            &Scope::Owner,
            hellas_rpc::ContentRef::for_bytes(&input),
            input.len() as u64,
        )
        .await
        .unwrap();
        assert_eq!(bytes, input);
        content.close().await;
    }

    #[tokio::test]
    async fn a_refused_recovery_closes_the_content_store() {
        let directory = tempfile::tempdir().unwrap();
        let home = StoreLocation::for_test(directory.path());
        let profile =
            hellas_chain::genesis::ChainProfile::known(hellas_chain::genesis::Chain::Devnet);
        let config = crate::work_config::WorkConfig::for_chain(profile, &home).unwrap();
        let blocked = home.join("hellas.sqlite");
        std::fs::create_dir(&blocked).unwrap();
        assert!(open_client_content(&config).await.is_err());
        std::fs::remove_dir(&blocked).unwrap();
        let content = open_client_content(&config).await.unwrap();
        content.close().await;
    }
}
