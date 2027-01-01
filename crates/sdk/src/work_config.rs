//! Process-owned paid chain configuration.
use hellas_channel::work_store::{Setups, WorkStoreError};
use hellas_private::StoreLocation;
use hellas_storage::home::HomeDatabase;
use std::path::Path;
mod error;
#[cfg(test)]
mod tests;
pub use error::WorkConfigError;
type Result<T, E = WorkConfigError> = std::result::Result<T, E>;
use hellas_chain::chain_dir::ChainDir;
use hellas_chain::genesis::{ChainProfile, CustomChainFile};

/// One process chain, where its attempts live, and the home database that
/// keeps its channels' openings. How often channels are read and how old a
/// read may be are the channel crate's, derived from the kernel's response
/// window, not settings.
#[derive(Clone, Debug)]
pub struct WorkConfig {
    pub chain: ChainDir,
    pub database: HomeDatabase,
}

impl WorkConfig {
    pub fn for_chain(chain: ChainProfile, root: &StoreLocation) -> Result<Self> {
        Self::from_chain_dir(ChainDir::new(root, &chain), HomeDatabase::at(root))
    }

    pub fn from_chain_dir(chain: ChainDir, database: HomeDatabase) -> Result<Self> {
        Self::validate_profile(&chain)?;
        Ok(Self { chain, database })
    }

    /// The openings of the channels this home buys work on, as side A, or
    /// sells work on, as side B.
    pub fn setups(&self, side: hellas_kernel::Side) -> Setups {
        let chain = self.chain.state_key_bytes();
        Setups::new(self.database.clone(), chain, side)
    }

    pub(crate) async fn save_profile(&self) -> Result<(), WorkStoreError> {
        let profile =
            serde_json::to_string(&self.chain.to_file()).expect("chain profile serializes");
        Setups::update_profile(&self.database, self.chain.state_key_bytes(), &profile).await
    }

    pub(crate) async fn retained(database: &HomeDatabase) -> Result<Vec<Self>> {
        Setups::profiles(database)
            .await?
            .into_iter()
            .map(|json| {
                let profile = ChainProfile::custom(serde_json::from_str(&json)?)?;
                Ok(Self {
                    chain: ChainDir::new(database.home(), &profile),
                    database: database.clone(),
                })
            })
            .collect()
    }

    pub fn network(&self) -> hellas_kernel::NetworkId {
        self.chain.network()
    }

    /// Validate a paid profile without opening a chain home.
    pub fn validate_profile(profile: &ChainProfile) -> Result<()> {
        hellas_chain::proof_verify::ProofVerifier::for_profile(profile).map_err(|_| {
            WorkConfigError::Invalid {
                field: "chain.trust",
                reason: "trusted epoch schedule and consensus digest must be usable",
            }
        })?;
        Ok(())
    }
}

/// One optional custom file; no remote identity discovery.
pub fn load_chain_profile(path: &Path) -> Result<ChainProfile> {
    let bytes = hellas_private::read_bounded_regular_file(path, 4 << 20).map_err(|source| {
        WorkConfigError::Read {
            path: path.to_path_buf(),
            source,
        }
    })?;
    let file: CustomChainFile =
        serde_json::from_slice(&bytes).map_err(|source| WorkConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(ChainProfile::custom(file)?)
}

/// Packs typed funding coins without imposing a provider/client funding policy.
/// Callers retain their nonempty and duplicate-coin checks.
pub fn coin_list(
    ids: &[hellas_kernel::CoinId],
) -> Option<hellas_kernel::List<hellas_kernel::CoinId, { hellas_kernel::MAX_PARTY_INPUTS }>> {
    let slots = std::array::from_fn(|i| {
        ids.get(i)
            .copied()
            .unwrap_or(hellas_kernel::CoinId::from_bytes(
                [0; hellas_kernel::CoinId::LENGTH],
            ))
    });
    hellas_kernel::List::new(slots, ids.len())
}
