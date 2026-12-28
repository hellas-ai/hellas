//! Independent owner files, schemas and writer locks. Only the SQLite
//! transaction and poisoning rules are shared with paid books.
use super::NodeStoreError;
use hellas_channel::work_store::{StorageError, facts::Facts};
use hellas_private::StoreLocation;
use sqlx::{SqliteConnection, migrate::Migrator};
use std::{
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
};

pub(super) const CAPACITY: u64 = 64 * 1024 * 1024;
pub(super) const ADMISSION_LIMIT: u64 = CAPACITY - 16 * 1024 * 1024;

static PROVIDER: Migrator = sqlx::migrate!();
static CLIENT: Migrator = sqlx::migrate!("./client_migrations");

// Every grant write targets exactly one fact. A failed revision or identity
// predicate means this writer no longer owns the state it tried to advance.
macro_rules! write_one {
    ($db:expr, $sql:literal, $($arg:expr),+ $(,)?) => {
        let result = sqlx::query_file!($sql, $($arg),+).execute(&mut *$db).await?;
        if result.rows_affected() != 1 {
            return Err(hellas_channel::work_store::StorageError::Poisoned.into());
        }
    };
}
pub(super) use write_one;

impl From<sqlx::Error> for NodeStoreError {
    fn from(error: sqlx::Error) -> Self {
        StorageError::from(error).into()
    }
}

pub(super) fn uint(bytes: &[u8]) -> Result<u64, NodeStoreError> {
    Ok(hellas_channel::work_store::facts::uint(bytes)?)
}

#[derive(Clone, Copy)]
pub(crate) enum Owner {
    Provider,
    Client,
}
impl Owner {
    fn schema(self) -> (&'static str, &'static Migrator) {
        match self {
            Self::Provider => ("authority.sqlite", &PROVIDER),
            Self::Client => ("grant-client.sqlite", &CLIENT),
        }
    }
}

pub(crate) struct Database {
    path: PathBuf,
    writer: Facts,
}

impl Deref for Database {
    type Target = Facts;
    fn deref(&self) -> &Facts {
        &self.writer
    }
}
impl DerefMut for Database {
    fn deref_mut(&mut self) -> &mut Facts {
        &mut self.writer
    }
}

impl Database {
    pub(crate) fn path(root: &StoreLocation, owner: Owner) -> PathBuf {
        root.join(owner.schema().0)
    }

    pub(crate) fn path_ref(&self) -> &Path {
        &self.path
    }

    pub(crate) async fn open(
        root: &StoreLocation,
        owner: Owner,
        create: bool,
    ) -> Result<Self, NodeStoreError> {
        let (name, schema) = owner.schema();
        let writer = Facts::open_schema(root, name, name, schema, create).await?;
        Ok(Self {
            path: Self::path(root, owner),
            writer,
        })
    }

    pub(crate) async fn inspect(
        root: &StoreLocation,
        owner: Owner,
    ) -> Result<SqliteConnection, NodeStoreError> {
        let path = Self::path(root, owner);
        if !path.try_exists()? {
            return Err(StorageError::Missing {
                directory: root.to_path_buf(),
            }
            .into());
        }
        Ok(Facts::inspect_schema(&path, owner.schema().1).await?)
    }

    // A pinned WAL can make a truncating checkpoint wait for the full
    // busy timeout. Only new admissions must wait for it and verify that
    // the WAL shrank. Revocations and discharge use the reserve directly.
    pub(super) async fn ensure_headroom(&mut self, admission: bool) -> Result<(), NodeStoreError> {
        if admission && self.bytes()? >= ADMISSION_LIMIT {
            self.truncate().await?;
            if self.bytes()? > allocated(self.connection()?).await? {
                return Err(crate::model::grant::records::GrantError::StateCapacity.into());
            }
        }
        Ok(())
    }

    pub(crate) fn bytes(&self) -> Result<u64, NodeStoreError> {
        Self::physical(&self.path)
    }

    pub(crate) fn physical(path: &Path) -> Result<u64, NodeStoreError> {
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        let extra = match std::fs::metadata(wal) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(StorageError::Io(e).into()),
        };
        Ok(std::fs::metadata(path)
            .map_err(StorageError::Io)?
            .len()
            .saturating_add(extra))
    }

    pub(crate) async fn truncate(&mut self) -> Result<(), NodeStoreError> {
        type WalCounter = i64;
        sqlx::query_file!("queries/truncate.sql")
            .fetch_one(self.connection()?)
            .await?;
        Ok(())
    }
    #[cfg(test)]
    pub(crate) async fn resume_statements(&mut self, release: std::sync::mpsc::Sender<()>) {
        drop(release);
        self.connection()
            .unwrap()
            .lock_handle()
            .await
            .unwrap()
            .remove_commit_hook();
    }

    #[cfg(test)]
    pub(crate) async fn refuse(&mut self, operation: &str, table: &str) {
        #[expect(clippy::disallowed_methods,reason="test-only table and operation identifiers cannot be bound")]
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE TEMP TRIGGER refuse_{operation}_{table} BEFORE {operation} ON {table} BEGIN SELECT RAISE(ABORT, 'refused'); END"
        ))).execute(self.connection().unwrap()).await.unwrap();
    }
}

pub(super) async fn allocated(db: &mut SqliteConnection) -> Result<u64, NodeStoreError> {
    Ok(sqlx::query_file_scalar!("queries/allocated.sql")
        .fetch_one(db)
        .await? as u64)
}

#[cfg(feature = "test-support")]
pub use hooks::CommitHook;
#[cfg(feature = "test-support")]
pub(super) use hooks::after_commit;
#[cfg(feature = "test-support")]
#[allow(clippy::unwrap_used)]
mod hooks {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, OnceLock};

    type Hook = Arc<dyn Fn(&'static str) -> futures::future::BoxFuture<'static, ()> + Send + Sync>;
    static HOOKS: OnceLock<Mutex<BTreeMap<PathBuf, Hook>>> = OnceLock::new();

    /// Delay publication of a named transition after its SQLite commit.
    pub struct CommitHook(PathBuf);
    impl CommitHook {
        pub fn new(
            directory: &Path,
            hook: impl Fn(&'static str) -> futures::future::BoxFuture<'static, ()>
            + Send
            + Sync
            + 'static,
        ) -> Self {
            let path = directory.to_path_buf();
            let previous = HOOKS
                .get_or_init(Default::default)
                .lock()
                .unwrap()
                .insert(path.clone(), Arc::new(hook));
            assert!(previous.is_none(), "commit hook already installed");
            Self(path)
        }
    }
    impl Drop for CommitHook {
        fn drop(&mut self) {
            HOOKS.get().unwrap().lock().unwrap().remove(&self.0);
        }
    }
    pub(crate) async fn after_commit(path: &Path, payload: &'static str) {
        let hook = HOOKS.get().and_then(|hooks| {
            hooks
                .lock()
                .unwrap()
                .iter()
                .find(|(directory, _)| path.starts_with(directory))
                .map(|(_, hook)| hook.clone())
        });
        if let Some(hook) = hook {
            hook(payload).await;
        }
    }
}
