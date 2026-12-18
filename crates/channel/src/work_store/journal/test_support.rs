use super::*;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

type Hook = Arc<dyn Fn(&[u8]) -> futures::future::BoxFuture<'static, ()> + Send + Sync>;
static APPEND_HOOKS: OnceLock<Mutex<BTreeMap<PathBuf, Hook>>> = OnceLock::new();

/// A directory-scoped delay at the durable append boundary. Other tests' journals
/// are unaffected. Dropping this guard removes the hook, including on panic.
pub struct AppendHook(PathBuf);
impl AppendHook {
    /// Run after the real SQL commit, before the caller may acknowledge it.
    /// The hook receives the actual frame so tests can select transitions rather
    /// than depending on how many intervening clock writes happen to coalesce.
    pub fn new(
        directory: &Path,
        hook: impl Fn(&[u8]) -> futures::future::BoxFuture<'static, ()> + Send + Sync + 'static,
    ) -> Self {
        let path = directory.to_path_buf();
        let previous = APPEND_HOOKS
            .get_or_init(Default::default)
            .lock()
            .unwrap()
            .insert(path.clone(), Arc::new(hook));
        assert!(previous.is_none(), "journal hook already installed");
        Self(path)
    }
}
impl Drop for AppendHook {
    fn drop(&mut self) {
        APPEND_HOOKS.get().unwrap().lock().unwrap().remove(&self.0);
    }
}
pub(super) async fn after_append(path: &Path, payload: &[u8]) {
    let hook = APPEND_HOOKS.get().and_then(|hooks| {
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

impl Journal {
    async fn writer(&self) -> tokio::sync::MappedMutexGuard<'_, sqlx::SqliteConnection> {
        self.log.as_ref().unwrap().0.writer().await.unwrap()
    }

    /// Query the synchronous mode of the connection that owns this journal.
    pub async fn synchronous_for_test(&mut self) -> i64 {
        #[expect(clippy::disallowed_methods, reason = "read the connection PRAGMA")]
        let query = sqlx::query_scalar("PRAGMA synchronous");
        query.fetch_one(&mut *self.writer().await).await.unwrap()
    }

    /// Pause the next commit on SQLite's worker until the sender is dropped.
    /// Tokio's blocking pool does not control sqlx's dedicated SQLite thread.
    pub async fn pause_next_statement(
        &mut self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let mut entered = Some(entered);
        self.writer()
            .await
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

    /// Release the paused statement and remove its one-shot test hook.
    pub async fn resume_statements(&mut self, release: std::sync::mpsc::Sender<()>) {
        drop(release);
        self.writer()
            .await
            .lock_handle()
            .await
            .unwrap()
            .remove_commit_hook();
    }

    /// Makes the database itself refuse every `operation` on `table`,
    /// the way a full disk or an I/O error would.
    pub async fn refuse(&mut self, operation: &str, table: &str) {
        #[expect(
            clippy::disallowed_methods,
            reason = "SQLite trigger operations and table names cannot be bound"
        )]
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE TEMP TRIGGER refuse_{operation}_{table} BEFORE {operation} ON {table} \
             BEGIN SELECT RAISE(ABORT, 'refused'); END"
        )))
        .execute(&mut *self.writer().await)
        .await
        .unwrap();
    }
}

struct CloseDelay {
    released: Mutex<bool>,
    ready: std::sync::Condvar,
    workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
}
static CLOSE_DELAYS: OnceLock<Mutex<BTreeMap<PathBuf, Arc<CloseDelay>>>> = OnceLock::new();

/// Hold an unawaited Drop's real database owner until this guard is released.
/// Explicit close has already consumed the connection and cannot be deferred.
pub struct DelayDropClose(PathBuf, Arc<CloseDelay>);
impl DelayDropClose {
    pub fn new(directory: &Path) -> Self {
        let delay = Arc::new(CloseDelay {
            released: Mutex::new(false),
            ready: std::sync::Condvar::new(),
            workers: Mutex::new(Vec::new()),
        });
        let path = directory.to_path_buf();
        assert!(
            CLOSE_DELAYS
                .get_or_init(Default::default)
                .lock()
                .unwrap()
                .insert(path.clone(), delay.clone())
                .is_none()
        );
        Self(path, delay)
    }
}
impl Drop for DelayDropClose {
    fn drop(&mut self) {
        CLOSE_DELAYS.get().unwrap().lock().unwrap().remove(&self.0);
        *self.1.released.lock().unwrap() = true;
        self.1.ready.notify_all();
        for worker in self.1.workers.lock().unwrap().drain(..) {
            worker.join().unwrap();
        }
    }
}
pub(super) fn defer_drop(journal: &mut Journal) -> bool {
    if journal.log.is_none() {
        return false;
    }
    let delay = CLOSE_DELAYS.get().and_then(|delays| {
        delays
            .lock()
            .unwrap()
            .iter()
            .find(|(path, _)| journal.test_path.starts_with(path))
            .map(|(_, delay)| delay.clone())
    });
    let Some(delay) = delay else {
        return false;
    };
    let log = journal.log.take().unwrap();
    let ownership = journal.ownership.take();
    let waiting = delay.clone();
    let worker = std::thread::spawn(move || {
        let mut released = waiting.released.lock().unwrap();
        while !*released {
            released = waiting.ready.wait(released).unwrap();
        }
        drop(released);
        let _ = futures::executor::block_on(log.0.close_writer());
        drop(ownership);
    });
    delay.workers.lock().unwrap().push(worker);
    true
}

/// Simulate a file written with an earlier journal format.
pub async fn set_kind(path: &Path, kind: i64) {
    use sqlx::Connection as _;
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(path);
    let mut connection = sqlx::SqliteConnection::connect_with(&options)
        .await
        .unwrap();
    sqlx::query_file!("queries/test_kind.sql", kind)
        .execute(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
}

pub use super::sqlite::truncate_wal;

/// Enumerate every table when testing copies of a node's SQLite files.
pub async fn table_names(conn: &mut sqlx::SqliteConnection) -> Vec<String> {
    sqlx::query_file!("queries/test_tables.sql")
        .fetch_all(conn)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.name)
        .collect()
}
