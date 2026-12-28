//! A native application's identity, chain directory and execution targets.
use crate::node::{Node, NodeConfig};
use hellas_auth::ProducerSigningKey;
use hellas_auth::authority::PrincipalId;
use hellas_kernel::Secp256k1Signer;
use hellas_private::StoreLocation;

pub struct Home {
    node: Node,
    pub settlement: Secp256k1Signer,
    pub producer: ProducerSigningKey,
    pub home: StoreLocation,
    pub chain: hellas_chain::chain_dir::ChainDir,
    /// The command's runtime; paid work takes children of it.
    pub context: commonware_runtime::tokio::Context,
}

impl Home {
    pub fn new(
        identity: &crate::identity::LocalIdentity,
        owner: Option<&hellas_kernel::SoftPasskey>,
        home: &StoreLocation,
        chain: &hellas_chain::genesis::ChainProfile,
        context: commonware_runtime::tokio::Context,
    ) -> anyhow::Result<Self> {
        let node = Node::open_sync(NodeConfig::from_identity(
            identity,
            owner,
            home,
            chain,
            commonware_runtime::Supervisor::child(&context, "node"),
        )?)?;
        let settlement = node.settlement_signer()?.clone();
        let producer = node.producer()?.as_ref().clone();
        let chain = node.chain().clone();
        Ok(Self {
            node,
            settlement,
            producer,
            home: home.clone(),
            chain,
            context,
        })
    }

    /// The shared native [`Node`] backing this home.
    pub fn node(&self) -> &Node {
        &self.node
    }

    #[cfg(feature = "compute")]
    pub fn local_content(&self) -> &tokio::sync::OnceCell<hellas_store::content::DiskStore> {
        self.node.local_content()
    }

    /// Release command-owned endpoints and local content on every return path.
    pub async fn command(
        &self,
        work: impl std::future::Future<Output = anyhow::Result<()>>,
    ) -> anyhow::Result<()> {
        let result = work.await;
        self.close().await;
        result
    }

    /// Paid and granted work act for the principal, whose home key is
    /// created on first use; local work needs none.
    pub fn owner(&self) -> anyhow::Result<&hellas_kernel::SoftPasskey> {
        Ok(self.node.soft_owner()?)
    }

    pub async fn paid_endpoint(&self) -> anyhow::Result<iroh::Endpoint> {
        Ok(self.node.paid_endpoint().await?)
    }

    /// Load or create the home's identity and principal, then open its chain directory.
    pub fn open(
        location: &StoreLocation,
        chain: &hellas_chain::genesis::ChainProfile,
        context: commonware_runtime::tokio::Context,
    ) -> anyhow::Result<Self> {
        let identity = crate::identity::load_or_create(&location.join("identity"))?;
        let principal = crate::identity::principal(location)?;
        Self::new(&identity, Some(&principal), location, chain, context)
    }

    pub fn principal(&self) -> anyhow::Result<PrincipalId> {
        Ok(self.node.principal()?)
    }

    pub async fn close(&self) {
        let _ = self.node.shutdown().await;
    }
}

#[cfg(test)]
mod tests;
