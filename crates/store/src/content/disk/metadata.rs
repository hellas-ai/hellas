use super::*;
use hellas_storage::{Storage, Transaction};

pub(super) type HubFile = (String, String, String);

#[derive(Clone, Default)]
pub(super) struct Head {
    pub identity: [u8; 16],
    pub generation: u64,
}

pub(super) trait Read {
    async fn head(&mut self) -> Result<Head>;
    async fn work_owned(&mut self) -> Result<bool>;
    async fn pins(&mut self) -> Result<BTreeMap<PinName, PinValue>>;
    async fn declaration_matches(&mut self, name: &PinName, digest: Digest) -> Result<bool>;
    async fn hub_files(&mut self, object: ContentRef) -> Result<Vec<HubFile>>;
}

pub(super) trait Write {
    async fn claim_work(&mut self) -> Result<()>;
    async fn pin(&mut self, name: &PinName, value: Option<&PinValue>) -> Result<()>;
    async fn declare(&mut self, name: &PinName, digest: Digest) -> Result<()>;
    async fn set_generation(&mut self, generation: u64) -> Result<()>;
    async fn hub_file(
        &mut self,
        object: ContentRef,
        repo: &str,
        revision: &str,
        path: &str,
    ) -> Result<()>;
}

#[repr(transparent)]
pub(super) struct Metadata<S>(pub S);

impl<S: Storage> Metadata<S>
where
    for<'a> S::Read<'a>: Read,
    for<'a> S::Write<'a>: Write,
    Error: From<S::Error>,
{
    pub async fn load(
        &self,
        owner_only: bool,
    ) -> Result<(Head, bool, BTreeMap<PinName, PinValue>)> {
        let mut reader = self.0.read().await?;
        let work_owned = reader.work_owned().await?;
        if owner_only && work_owned {
            return Err(Error::WorkOwned);
        }
        Ok((reader.head().await?, work_owned, reader.pins().await?))
    }

    pub async fn declaration_matches(&self, name: &PinName, digest: Digest) -> Result<bool> {
        self.0.read().await?.declaration_matches(name, digest).await
    }

    pub async fn persist(
        &self,
        generation: u64,
        changes: Vec<(PinName, Option<PinValue>)>,
        declaration: Option<(PinName, Digest)>,
    ) -> Result<()> {
        let mut tx = self.0.write().await?;
        for (name, value) in changes {
            tx.pin(&name, value.as_ref()).await?;
        }
        if let Some((name, digest)) = declaration {
            tx.declare(&name, digest).await?;
        }
        tx.set_generation(generation).await?;
        Ok(tx.commit().await?)
    }

    pub async fn claim_work(&self) -> Result<()> {
        let mut tx = self.0.write().await?;
        tx.claim_work().await?;
        Ok(tx.commit().await?)
    }

    pub async fn record_hub_files(
        &self,
        repo: &str,
        revision: &str,
        files: BTreeMap<String, ContentRef>,
    ) -> Result<()> {
        let mut tx = self.0.write().await?;
        for (path, object) in files {
            tx.hub_file(object, repo, revision, &path).await?;
        }
        Ok(tx.commit().await?)
    }

    pub async fn hub_files(&self, object: ContentRef) -> Result<Vec<HubFile>> {
        self.0.read().await?.hub_files(object).await
    }
}
