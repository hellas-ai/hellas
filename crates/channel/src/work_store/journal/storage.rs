use super::*;
use hellas_storage::{Storage, Transaction};

#[derive(Clone)]
pub(super) struct Head {
    pub id: JournalId,
    pub generation: u64,
    pub checkpoint: Option<Vec<u8>>,
}

pub(super) trait Read {
    async fn head(
        &mut self,
        directory: &StoreLocation,
        path: &Path,
    ) -> Result<Option<Head>, JournalError>;
    async fn records(&mut self) -> Result<Vec<Vec<u8>>, JournalError>;
}

pub(super) trait Write {
    async fn initialize(&mut self, id: &JournalId) -> Result<(), JournalError>;
    async fn append(&mut self, payload: &[u8]) -> Result<(), JournalError>;
    async fn rotate(&mut self, checkpoint: &[u8]) -> Result<(), JournalError>;
}

#[derive(Debug)]
#[repr(transparent)]
pub(super) struct Log<S>(pub S);

impl<S: Storage> Log<S>
where
    for<'a> S::Read<'a>: Read,
    for<'a> S::Write<'a>: Write,
    JournalError: From<S::Error>,
{
    pub async fn recover(
        &self,
        directory: &StoreLocation,
        path: &Path,
        id: JournalId,
        create: bool,
    ) -> Result<(u64, Replay), JournalError> {
        if create {
            let mut tx = self.0.write().await?;
            tx.initialize(&id).await?;
            tx.commit().await?;
        }
        let mut reader = self.0.read().await?;
        let head = reader
            .head(directory, path)
            .await?
            .ok_or_else(|| JournalError::Missing {
                directory: directory.to_path_buf(),
            })?;
        if head.id != id {
            return Err(JournalError::HeaderMismatch {
                path: path.into(),
                kind: id.kind,
            });
        }
        Ok((
            head.generation,
            Replay {
                checkpoint: head.checkpoint,
                records: reader.records().await?,
            },
        ))
    }

    pub async fn append(&self, payload: &[u8]) -> Result<(), JournalError> {
        let mut tx = self.0.write().await?;
        tx.append(payload).await?;
        Ok(tx.commit().await?)
    }

    pub async fn rotate(&self, checkpoint: &[u8]) -> Result<(), JournalError> {
        let mut tx = self.0.write().await?;
        tx.rotate(checkpoint).await?;
        Ok(tx.commit().await?)
    }
}
