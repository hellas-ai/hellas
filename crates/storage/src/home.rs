//! The one database of a Hellas home. Stores share its file, so a transaction
//! can cover several of them.
use crate::{
    Storage as _,
    sqlite::{self, Database, Read, Write},
};
use hellas_private::{FileLock, StoreLocation};
use std::{fs::TryLockError, path::PathBuf, sync::Arc};
use tokio::sync::OnceCell;

#[derive(Debug, thiserror::Error)]
pub enum DatabaseError {
    #[error("Hellas database failed: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("Hellas database schema failed: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("Hellas database i/o failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("another process holds {path}")]
    Locked { path: PathBuf },
}

/// A handle that opens the database on first use. Clones share one queue of
/// writers; SQLite makes writers in other processes wait their turn.
#[derive(Clone, Debug)]
pub struct HomeDatabase(Arc<Shared>);

/// Handles are equal when they open the same home's database.
impl PartialEq for HomeDatabase {
    fn eq(&self, other: &Self) -> bool {
        self.0.home == other.0.home
    }
}

impl Eq for HomeDatabase {}

#[derive(Debug)]
struct Shared {
    home: StoreLocation,
    database: OnceCell<Database>,
}

impl HomeDatabase {
    pub fn at(home: &StoreLocation) -> Self {
        Self(Arc::new(Shared {
            home: home.clone(),
            database: OnceCell::new(),
        }))
    }

    pub fn home(&self) -> &StoreLocation {
        &self.0.home
    }

    fn path(&self) -> PathBuf {
        self.0.home.join("hellas.sqlite")
    }

    /// A snapshot, or `None` when this home has written nothing yet.
    pub async fn read(&self) -> Result<Option<Read>, DatabaseError> {
        if !self.path().try_exists()? {
            return Ok(None);
        }
        Ok(Some(self.database().await?.read().await?))
    }

    pub async fn write(&self) -> Result<Write<'_>, DatabaseError> {
        Ok(self.database().await?.write().await?)
    }

    /// Claim `name` for one owner, across processes, until the lock is dropped.
    pub fn lease(&self, name: &str) -> Result<FileLock, DatabaseError> {
        let locks = self.0.home.child("locks");
        locks.durability().create_dir_all(&locks)?;
        let path = locks.join(name);
        FileLock::try_acquire(hellas_private::open_lock_beside(&path)?).map_err(|error| match error
        {
            TryLockError::WouldBlock => DatabaseError::Locked { path },
            TryLockError::Error(error) => error.into(),
        })
    }

    /// [`Database::pause_next_commit`] on this home's writer.
    #[cfg(feature = "test-support")]
    pub async fn pause_next_commit(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        self.database().await.unwrap().pause_next_commit().await
    }

    async fn database(&self) -> Result<&Database, DatabaseError> {
        self.0.database.get_or_try_init(|| self.open()).await
    }

    async fn open(&self) -> Result<Database, DatabaseError> {
        let (home, path) = (self.0.home.clone(), self.path());
        // Two first uses at once cannot both switch the new file to WAL or
        // install its schema: SQLite refuses the loser without waiting.
        let opening = tokio::task::spawn_blocking(move || {
            home.durability().create_dir_all(&home)?;
            let opening = FileLock::acquire(hellas_private::open_lock_beside(&path)?)?;
            // It may hold keys that were written in a configuration.
            hellas_private::create_private(&path)?;
            Ok::<_, std::io::Error>(opening)
        })
        .await
        .map_err(std::io::Error::from)??;
        let options = sqlite::options(&self.path(), self.0.home.durability());
        let database = Database::open(options).await?;
        // Avoid the generic Acquire bound in run() so the open future stays Send.
        sqlx::migrate!()
            .run_direct(None, &mut *database.writer().await?, false)
            .await?;
        drop(opening);
        Ok(database)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Transaction as _;

    fn handle(root: &tempfile::TempDir) -> HomeDatabase {
        HomeDatabase::at(&StoreLocation::for_test(&root.path().join("home")))
    }

    /// Separate handles stand in for separate processes: they share nothing
    /// but the files.
    #[tokio::test(flavor = "multi_thread")]
    async fn first_uses_at_the_same_time_all_succeed() {
        for _ in 0..20 {
            let root = tempfile::tempdir().unwrap();
            let start = Arc::new(tokio::sync::Barrier::new(8));
            let opens = (0..8).map(|_| {
                let (database, start) = (handle(&root), start.clone());
                tokio::spawn(async move {
                    start.wait().await;
                    database.write().await?.commit().await?;
                    Ok::<_, DatabaseError>(())
                })
            });
            for open in opens.collect::<Vec<_>>() {
                open.await.unwrap().unwrap();
            }
        }
    }

    #[tokio::test]
    async fn reading_an_unused_home_creates_nothing() {
        let root = tempfile::tempdir().unwrap();
        assert!(handle(&root).read().await.unwrap().is_none());
        assert!(!root.path().join("home").exists());
    }
}
