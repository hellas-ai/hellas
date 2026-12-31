//! WAL readers and a single, long-lived writer.
use super::{Storage, Transaction};
use hellas_private::Durability;
use sqlx::{
    Connection, Error, Executor as _, SqlStr, Sqlite, SqliteConnection, SqlitePool,
    pool::PoolConnection,
    sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
        SqliteTransactionManager,
    },
};
use sqlx_core::transaction::TransactionManager;
use std::{
    ops::{Deref, DerefMut},
    path::Path,
};
use tokio::sync::{MappedMutexGuard, Mutex, MutexGuard};

/// Open the file at `path` so that a commit survives what `durability` promises.
pub fn options(path: &Path, durability: Durability) -> SqliteConnectOptions {
    let options = SqliteConnectOptions::new().filename(path);
    match durability {
        Durability::Crash => options.synchronous(SqliteSynchronous::Normal),
        // On macOS, fsync alone leaves the commit in the drive's cache.
        Durability::Power if cfg!(target_os = "macos") => options
            .synchronous(SqliteSynchronous::Full)
            .pragma("fullfsync", "ON"),
        Durability::Power => options.synchronous(SqliteSynchronous::Full),
    }
}

#[derive(Debug)]
pub struct Database {
    readers: SqlitePool,
    writer: Mutex<Option<SqliteConnection>>,
}

impl Database {
    pub async fn open(options: SqliteConnectOptions) -> Result<Self, Error> {
        let options = options
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true);
        let writer = SqliteConnection::connect_with(&options).await?;
        let readers = SqlitePoolOptions::new()
            // A rollback that failed must not leave its snapshot to the next reader.
            .before_acquire(|reader, _| Box::pin(async { Ok(!reader.is_in_transaction()) }))
            .connect_lazy_with(options.create_if_missing(false).read_only(true));
        Ok(Self {
            readers,
            writer: Mutex::new(Some(writer)),
        })
    }

    /// For migrations and connection maintenance outside a transaction.
    pub async fn writer(&self) -> Result<MappedMutexGuard<'_, SqliteConnection>, Error> {
        MutexGuard::try_map(self.writer.lock().await, Option::as_mut).map_err(|_| Error::PoolClosed)
    }

    pub async fn close(&self) -> Result<(), Error> {
        self.readers.close().await;
        self.close_writer().await
    }

    /// A synchronous owner drop must drain the writer before unlocking the
    /// file. It cannot wait on pool returns scheduled on the same runtime.
    pub async fn close_writer(&self) -> Result<(), Error> {
        if let Some(writer) = self.writer.lock().await.take() {
            writer.close().await?;
        }
        Ok(())
    }
}

#[cfg(feature = "test-support")]
impl Database {
    /// Pause the next commit on SQLite's worker until the sender is dropped.
    /// Tokio's blocking pool does not control sqlx's dedicated SQLite thread.
    pub async fn pause_next_commit(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let mut entered = Some(entered);
        self.writer()
            .await
            .unwrap()
            .lock_handle()
            .await
            .unwrap()
            .set_commit_hook(move || {
                if let Some(entered) = entered.take() {
                    let _ = entered.send(());
                    let _ = blocked.recv();
                }
                true
            });
        (started, release)
    }
}

/// One snapshot of the database, taken when the handle was opened. Dropping
/// it ends the read transaction before the connection returns to the pool.
/// Hold it briefly: an open snapshot keeps the WAL from being truncated.
pub struct Read(PoolConnection<Sqlite>);

impl Deref for Read {
    type Target = SqliteConnection;

    fn deref(&self) -> &SqliteConnection {
        &self.0
    }
}

impl DerefMut for Read {
    fn deref_mut(&mut self) -> &mut SqliteConnection {
        &mut self.0
    }
}

impl Drop for Read {
    fn drop(&mut self) {
        // Queued ahead of the pool's own check of the returned connection.
        // Without an open transaction this does nothing.
        SqliteTransactionManager::start_rollback(&mut self.0);
    }
}

// SQLx's borrowed Transaction cannot own the mutex guard. Keep the guard
// through commit or rollback, including the rollback queued on cancellation.
pub struct Write<'a> {
    writer: MappedMutexGuard<'a, SqliteConnection>,
    open: bool,
}

impl Write<'_> {
    pub fn connection(&mut self) -> &mut SqliteConnection {
        &mut self.writer
    }
}

impl Storage for Database {
    type Error = Error;
    type Read<'a> = Read;
    type Write<'a> = Write<'a>;

    async fn read(&self) -> Result<Read, Error> {
        // Own the connection first, so an error or a cancelled call rolls back too.
        let mut reader = Read(self.readers.acquire().await?);
        SqliteTransactionManager::begin(&mut reader, Some(SqlStr::from_static("BEGIN DEFERRED")))
            .await?;
        // A deferred transaction takes its snapshot at the first read, not at BEGIN.
        reader
            .execute("SELECT 1 FROM sqlite_schema LIMIT 1")
            .await?;
        Ok(reader)
    }

    async fn write(&self) -> Result<Write<'_>, Error> {
        let mut writer = self.writer().await?;
        SqliteTransactionManager::begin(&mut writer, Some(SqlStr::from_static("BEGIN IMMEDIATE")))
            .await?;
        Ok(Write { writer, open: true })
    }
}

impl Transaction for Write<'_> {
    type Error = Error;

    async fn commit(mut self) -> Result<(), Error> {
        SqliteTransactionManager::commit(&mut self.writer).await?;
        self.open = false;
        Ok(())
    }

    async fn rollback(mut self) -> Result<(), Error> {
        SqliteTransactionManager::rollback(&mut self.writer).await?;
        self.open = false;
        Ok(())
    }
}

impl Drop for Write<'_> {
    fn drop(&mut self) {
        if self.open {
            SqliteTransactionManager::start_rollback(&mut self.writer);
        }
    }
}
