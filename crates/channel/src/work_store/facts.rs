//! Shared SQLite transaction and writer discipline. Paid stores lock individual
//! books in a shared root. Grant owners lock their independent database files.

use hellas_private::{Durability, FileLock, StoreLocation};
use sqlx::{
    Connection, Sqlite, SqliteConnection, Transaction,
    migrate::{Migrate, Migrator},
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
};
use std::{
    cell::Cell,
    collections::BTreeMap,
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::{Mutex as AsyncMutex, MutexGuard};

pub(crate) const DATABASE: &str = "paid.sqlite";
static SCHEMA: Migrator = sqlx::migrate!();

/// Only a known refusal permits continuing on the same writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageOutcome {
    Rejected,
    Unavailable,
    Uncertain,
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("initialized store is missing from {directory}")]
    Missing { directory: PathBuf },
    #[error("store I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("database operation failed: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("incompatible store at {path}")]
    Incompatible { path: PathBuf },
    #[error("schema migration failed: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("store generation exhausted")]
    GenerationExhausted,
    #[error("another writer owns {path}")]
    Locked { path: PathBuf },
    #[error("inconsistent stored facts")]
    Invalid,
    #[error("write outcome unknown, reopen and reconcile the same operation")]
    Poisoned,
    #[error("insufficient storage capacity for new obligations")]
    Capacity,
}

impl StorageError {
    pub fn outcome(&self) -> StorageOutcome {
        match self {
            Self::Io(_) | Self::Sqlx(_) | Self::Poisoned => StorageOutcome::Uncertain,
            Self::Locked { .. }
            | Self::Missing { .. }
            | Self::Incompatible { .. }
            | Self::Migration(_)
            | Self::Invalid => StorageOutcome::Unavailable,
            Self::GenerationExhausted | Self::Capacity => StorageOutcome::Rejected,
        }
    }
}

pub fn uint(bytes: &[u8]) -> Result<u64, StorageError> {
    Ok(u64::from_be_bytes(
        bytes.try_into().map_err(|_| StorageError::Invalid)?,
    ))
}

/// State before running a migrator, inspected under the database's opening lock.
pub enum Baseline {
    Empty,
    Installed,
    Foreign,
}

pub async fn baseline(
    conn: &mut SqliteConnection,
    migrations: &Migrator,
) -> Result<Baseline, sqlx::Error> {
    let schema = sqlx::query_file!("queries/schema.sql")
        .fetch_one(&mut *conn)
        .await?;
    if schema.application != 0 {
        return Ok(Baseline::Foreign);
    }
    if schema.objects == 0 {
        return Ok(Baseline::Empty);
    }
    let table = &migrations.table_name;
    if schema.managed == 0 || conn.dirty_version(table).await?.is_some() {
        return Ok(Baseline::Foreign);
    }
    let applied = conn.list_applied_migrations(table).await?;
    // A crash can leave SQLx's empty bookkeeping table, but no other objects.
    Ok(if applied.is_empty() && schema.objects == 1 {
        Baseline::Empty
    } else if applied
        .iter()
        .map(|m| (m.version, &m.checksum))
        .eq(migrations.iter().map(|m| (m.version, &m.checksum)))
    {
        Baseline::Installed
    } else {
        Baseline::Foreign
    })
}

async fn compatible(
    conn: &mut SqliteConnection,
    path: &Path,
    initialize: Option<&mut bool>,
    migrations: &Migrator,
    whole_db: bool,
) -> Result<(), StorageError> {
    match (baseline(conn, migrations).await?, initialize) {
        (Baseline::Installed, _) => {}
        (Baseline::Empty, Some(migrating)) => {
            // DDL and bookkeeping share the caller's IMMEDIATE transaction.
            *migrating = true;
            migrations.run_direct(None, conn, false).await?;
        }
        _ => {
            return Err(StorageError::Incompatible {
                path: path.to_owned(),
            });
        }
    }
    // Discovery must see every orphan. Individual paid writers verify only
    // their own book so damage elsewhere cannot prevent settlement.
    if whole_db
        && sqlx::query_file!("queries/paid_invalid.sql")
            .fetch_one(conn)
            .await?
            .violations
            != 0
    {
        return Err(StorageError::Invalid);
    }
    Ok(())
}

// SQLite has one writer per database. Queue before connecting (including
// the WAL pragma on first open) and before each BEGIN to avoid racing busy
// timeouts on unrelated books. File locks still exclude other processes.
struct Writers {
    path: PathBuf,
    queue: AsyncMutex<()>,
}

impl Writers {
    fn for_path(path: PathBuf) -> Arc<Self> {
        static ROOTS: Mutex<BTreeMap<PathBuf, Weak<Writers>>> = Mutex::new(BTreeMap::new());
        let mut roots = ROOTS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(writers) = roots.get(&path).and_then(Weak::upgrade) {
            return writers;
        }
        roots.retain(|_, weak| weak.strong_count() > 0);
        let writers = Arc::new(Self {
            path,
            queue: AsyncMutex::new(()),
        });
        roots.insert(writers.path.clone(), Arc::downgrade(&writers));
        writers
    }

    async fn begin<'a>(
        &self,
        db: &'a mut SqliteConnection,
    ) -> Result<Transaction<'a, Sqlite>, StorageError> {
        db.begin_with("BEGIN IMMEDIATE").await.map_err(|error| {
            // Only BEGIN can prove that no statement ran. Extended SQLite
            // codes retain SQLITE_BUSY or SQLITE_LOCKED in the low byte.
            match error
                .as_database_error()
                .and_then(|e| e.code()?.parse::<u32>().ok())
            {
                Some(code) if matches!(code & 0xff, 5 | 6) => StorageError::Locked {
                    path: self.path.clone(),
                },
                _ => StorageError::Sqlx(error),
            }
        })
    }
}

tokio::task_local! {
    static INTERRUPTED: Cell<bool>;
}

/// A cancelled operation cannot return its storage error. Keep its interrupted
/// write visible to the deadline that dropped it, including nested deadlines.
pub async fn watch_writes<T>(operation: impl Future<Output = T>) -> (T, bool) {
    let watched = async { (operation.await, INTERRUPTED.with(Cell::get)) };
    if INTERRUPTED.try_with(|_| ()).is_ok() {
        watched.await
    } else {
        INTERRUPTED.scope(Cell::new(false), watched).await
    }
}

struct Pending<'a>(&'a mut bool);

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if *self.0 {
            let _ = INTERRUPTED.try_with(|flag| flag.set(true));
        }
    }
}

/// Observe cancellation while a separate SQLite owner commits its transaction.
/// Dropping the commit future does not stop SQLite's worker thread.
pub async fn commit_watched(transaction: Transaction<'_, Sqlite>) -> Result<(), sqlx::Error> {
    let mut in_flight = true;
    let pending = Pending(&mut in_flight);
    transaction.commit().await?;
    *pending.0 = false;
    Ok(())
}

/// Single writer for a local SQLite schema. The caller supplies the ownership scope.
pub struct Facts {
    writers: Arc<Writers>,
    db: Option<SqliteConnection>,
    ownership: Option<FileLock>,
    poisoned: bool,
}

impl std::fmt::Debug for Facts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Facts")
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl Facts {
    pub(super) async fn inspect(
        root: &StoreLocation,
    ) -> Result<Option<SqliteConnection>, StorageError> {
        let path = root.join(DATABASE);
        if !path.try_exists()? {
            return Ok(None);
        }
        Self::inspect_schema(&path, &SCHEMA).await.map(Some)
    }

    /// Open read-only without taking writer ownership. SQLite may still create
    /// WAL and shared-memory files, so the directory must be writable.
    pub async fn inspect_schema(
        path: &Path,
        schema: &Migrator,
    ) -> Result<SqliteConnection, StorageError> {
        let options = SqliteConnectOptions::new().filename(path).read_only(true);
        let mut db = SqliteConnection::connect_with(&options).await?;
        compatible(&mut db, path, None, schema, true).await?;
        Ok(db)
    }

    pub(super) async fn open(
        root: &StoreLocation,
        stem: &str,
        create: bool,
    ) -> Result<Self, StorageError> {
        Self::open_schema(root, stem, DATABASE, &SCHEMA, create).await
    }

    /// The lock stem identifies a book, or the file itself for a single-owner
    /// grant database. The latter keeps initialization evidence on its lock.
    pub async fn open_schema(
        root: &StoreLocation,
        stem: &str,
        filename: &str,
        schema: &Migrator,
        create: bool,
    ) -> Result<Self, StorageError> {
        let path = root.join(filename);
        if !create && !path.try_exists()? {
            return Err(StorageError::Missing {
                directory: root.to_path_buf(),
            });
        }
        let durability = root.durability();
        durability.create_dir_all(root)?;
        let lock = hellas_private::open_lock_beside(&root.join(stem))?;
        let marker = (stem == filename).then(|| lock.try_clone()).transpose()?;
        let ownership = FileLock::try_exclusive(lock).map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => StorageError::Locked {
                path: root.join(format!("{stem}.lock")),
            },
            std::fs::TryLockError::Error(e) => e.into(),
        })?;
        let initialized = marker
            .as_ref()
            .map(|f| f.metadata())
            .transpose()?
            .is_some_and(|m| m.len() != 0);
        if initialized && !path.try_exists()? {
            return Err(StorageError::Missing {
                directory: root.to_path_buf(),
            });
        }
        let create = create && !initialized;
        let writers = Writers::for_path(root.canonicalize()?.join(filename));
        let opening = writers.queue.lock().await;
        let options = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(create)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(match durability {
                Durability::Crash => SqliteSynchronous::Normal,
                Durability::Power => SqliteSynchronous::Full,
            })
            .pragma("secure_delete", "ON")
            .pragma("temp_store", "MEMORY");
        #[cfg(target_os = "macos")]
        let options = options.pragma(
            "fullfsync",
            if durability == Durability::Power {
                "ON"
            } else {
                "OFF"
            },
        );
        let mut db = SqliteConnection::connect_with(&options).await?;
        let mut tx = writers.begin(&mut db).await?;
        // WAL setup can leave a full SQLite header without any tables. Decide
        // whether this is a first schema under BEGIN IMMEDIATE, before any DDL.
        let mut migrating = false;
        let pending = Pending(&mut migrating);
        compatible(
            &mut tx,
            &path,
            create.then_some(&mut *pending.0),
            schema,
            filename != DATABASE,
        )
        .await?;
        tx.commit().await?;
        *pending.0 = false;
        if !initialized && let Some(marker) = marker {
            marker.set_len(1)?;
            durability.sync_file(&marker)?;
        }
        durability.sync_directory(root)?;
        drop(opening);
        Ok(Self {
            writers,
            db: Some(db),
            ownership: Some(ownership),
            poisoned: false,
        })
    }

    pub fn connection(&mut self) -> Result<&mut SqliteConnection, StorageError> {
        self.db.as_mut().ok_or(StorageError::Poisoned)
    }

    pub fn check_authority(&self) -> Result<(), StorageError> {
        if self.poisoned || self.db.is_none() {
            return Err(StorageError::Poisoned);
        }
        Ok(())
    }

    pub async fn begin(&mut self) -> Result<Write<'_>, StorageError> {
        self.check_authority()?;
        let queue = self.writers.queue.lock().await;
        self.poisoned = true;
        let pending = Pending(&mut self.poisoned);
        let db = self.db.as_mut().ok_or(StorageError::Poisoned)?;
        let tx = match self.writers.begin(db).await {
            Err(locked @ StorageError::Locked { .. }) => {
                *pending.0 = false;
                return Err(locked);
            }
            result => result?,
        };
        #[cfg(test)]
        let tx = {
            let mut tx = tx;
            super::crash::before_write(&mut tx).await?;
            tx
        };
        Ok(Write {
            tx,
            pending,
            _queue: queue,
        })
    }

    pub async fn close(&mut self) {
        if let Some(db) = self.db.take() {
            let _ = db.close().await;
        }
        self.ownership = None;
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::unwrap_used)]
    pub(super) async fn synchronous_for_test(&mut self) -> i64 {
        #[expect(clippy::disallowed_methods, reason = "connection-local test PRAGMA")]
        sqlx::query_scalar("PRAGMA synchronous")
            .fetch_one(self.connection().unwrap())
            .await
            .unwrap()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::unwrap_used)]
    pub async fn pause_next_statement(
        &mut self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        Self::pause_next_commit(self.connection().unwrap()).await
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::unwrap_used)]
    pub async fn pause_next_commit(
        connection: &mut SqliteConnection,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let mut entered = Some(entered);
        connection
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

    #[cfg(test)]
    pub(super) async fn cancel_write(&mut self) {
        let (started, release) = self.pause_next_statement().await;
        let mut tx = self.begin().await.unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "make SQLite dirty without changing the book"
        )]
        sqlx::query("PRAGMA user_version = 11")
            .execute(&mut *tx)
            .await
            .unwrap();
        tokio::select! {
            entered = started => entered.unwrap(),
            result = tx.commit() => panic!("unexpected commit result: {result:?}"),
        }
        drop(release);
        self.connection()
            .unwrap()
            .lock_handle()
            .await
            .unwrap()
            .remove_commit_hook();
        assert!(matches!(
            self.check_authority(),
            Err(StorageError::Poisoned)
        ));
    }
}

impl Drop for Facts {
    fn drop(&mut self) {
        // Drain the SQLite worker, including any cancelled write, before
        // allowing another handle to recover the same book.
        if let Some(db) = self.db.take() {
            let _ = futures::executor::block_on(db.close());
        }
    }
}

pub struct Write<'a> {
    tx: Transaction<'a, Sqlite>,
    pending: Pending<'a>,
    _queue: MutexGuard<'a, ()>,
}

impl Deref for Write<'_> {
    type Target = SqliteConnection;
    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

impl DerefMut for Write<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.tx
    }
}

impl Write<'_> {
    /// A deliberate refusal is safe only after SQLite confirms the rollback.
    pub async fn rollback(self) -> Result<(), StorageError> {
        self.tx.rollback().await?;
        *self.pending.0 = false;
        Ok(())
    }

    pub async fn commit(self) -> Result<(), StorageError> {
        #[cfg(any(test, feature = "test-support"))]
        crate::test_support::crash::pause("before-commit");
        self.tx.commit().await?;
        #[cfg(any(test, feature = "test-support"))]
        crate::test_support::crash::pause("after-commit");
        *self.pending.0 = false;
        Ok(())
    }
}

#[cfg(test)]
#[tokio::test]
async fn lock_timeout_before_a_write_does_not_poison_the_book() {
    let dir = tempfile::tempdir().unwrap();
    let root = StoreLocation::for_test(dir.path());
    let mut holder = Facts::open(&root, "a", true).await.unwrap();
    let mut other = Facts::open(&root, "b", false).await.unwrap();
    #[expect(clippy::disallowed_methods, reason = "connection-local test timeout")]
    sqlx::query("PRAGMA busy_timeout = 0")
        .execute(other.connection().unwrap())
        .await
        .unwrap();
    // Bypass the in-process queue as an unrelated SQLite process would.
    let writing = holder
        .connection()
        .unwrap()
        .begin_with("BEGIN IMMEDIATE")
        .await
        .unwrap();
    let error = other.begin().await.err().unwrap();
    assert_eq!(error.outcome(), StorageOutcome::Unavailable);
    assert!(matches!(error, StorageError::Locked { .. }));
    writing.rollback().await.unwrap();
    other.begin().await.unwrap().commit().await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn a_hundred_books_can_open_and_commit_together() {
    let dir = tempfile::tempdir().unwrap();
    let root = StoreLocation::from_home(dir.path(), Durability::Power);
    let ready = tokio::sync::Barrier::new(100);
    let (root, ready) = (&root, &ready);
    let tasks = (0..100).map(|id| async move {
        let mut book = Facts::open(root, &format!("book-{id}"), true)
            .await
            .unwrap();
        // Any contention would fail immediately without the fair queue.
        #[expect(clippy::disallowed_methods, reason = "connection-local test timeout")]
        sqlx::query("PRAGMA busy_timeout = 0")
            .execute(book.connection().unwrap())
            .await
            .unwrap();
        ready.wait().await;
        let mut tx = book.begin().await.unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "small durable write to the shared database"
        )]
        sqlx::query("PRAGMA user_version = 12")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        book.check_authority().unwrap();
    });
    futures::future::join_all(tasks).await;
}
