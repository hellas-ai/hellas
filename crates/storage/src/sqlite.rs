//! WAL readers and a single, long-lived writer.
use super::{Storage, Transaction};
use sqlx::{
    Connection, Error, SqlStr, Sqlite, SqliteConnection, SqlitePool,
    pool::PoolConnection,
    sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteTransactionManager,
    },
};
use sqlx_core::transaction::TransactionManager;
use tokio::sync::{MappedMutexGuard, Mutex, MutexGuard};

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

pub type Read = PoolConnection<Sqlite>;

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
        self.readers.acquire().await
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
