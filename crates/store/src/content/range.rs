//! Read part of an identified object that this store does not hold.
use super::*;
use futures::StreamExt;

/// Where an identified object can be read. Each source verifies the bytes it
/// returns against the object's content ID.
#[derive(Clone)]
pub enum ObjectSource {
    /// An authenticated Content connection: Read checks the chunks covering the range.
    Connection(Arc<dyn ContentStore>, Path),
    /// A file of an immutable Hub listing: a proved Xet window or its verified download.
    Hub(Arc<crate::hf::PinnedFile>),
}

impl ObjectSource {
    pub async fn read_range(
        &self,
        object: ContentRef,
        range: Range<u64>,
        pool: &Reservations,
    ) -> Result<Bytes> {
        let len = range.end.checked_sub(range.start);
        if len.is_none() || range.end > object.bytes() {
            return Err(Error::Invalid("read range"));
        }
        match self {
            Self::Connection(remote, at) => {
                let mut stream = remote.read(&Scope::Public, at, range).await?;
                if stream.object != object {
                    return Err(Error::Conflict);
                }
                let mut bytes = Vec::new();
                while let Some(part) = stream.bytes.next().await {
                    bytes.extend_from_slice(&part?);
                }
                if Some(bytes.len() as u64) != len {
                    return Err(Error::Invalid("read range length"));
                }
                Ok(bytes.into())
            }
            Self::Hub(file) if file.object != object => Err(Error::Conflict),
            Self::Hub(file) => {
                let (file, pool) = (file.clone(), pool.clone());
                tokio::task::spawn_blocking(move || file.read_range(range, &pool))
                    .await
                    .map_err(std::io::Error::other)?
                    .map_err(acquire::hf_error)
            }
        }
    }
}
