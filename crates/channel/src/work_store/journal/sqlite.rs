use super::{
    storage::{Head, Read, Write},
    *,
};
use hellas_storage::sqlite::{self, Database, Read as Reader, Write as Writer};
use sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};

pub(super) async fn open(
    path: &Path,
    durability: hellas_private::Durability,
    create: bool,
) -> Result<Database, JournalError> {
    let options = sqlite::options(path, durability)
        .create_if_missing(create)
        // A rotation deletes records a channel journal may hold payloads
        // in; zero them rather than leave them in free pages.
        .pragma("secure_delete", "ON")
        // The OS lock already excludes another Hellas journal owner.
        .busy_timeout(SQLITE_BUSY_TIMEOUT);
    let db = Database::open(options)
        .await
        .map_err(|error| JournalError::from_sqlx(error, path))?;
    {
        let mut writer = db.writer().await?;
        // Avoid the generic Acquire bound in run() so the open future stays Send.
        sqlx::migrate!()
            .run_direct(None, &mut *writer, false)
            .await?;
    }
    Ok(db)
}

pub(super) async fn inspect(path: &Path) -> Result<(JournalId, Replay), JournalError> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .busy_timeout(SQLITE_BUSY_TIMEOUT);
    let mut conn = SqliteConnection::connect_with(&options)
        .await
        .map_err(|error| JournalError::from_sqlx(error, path))?;
    let result: Result<_, JournalError> = async {
        let head = read_head(&mut conn, path)
            .await?
            .ok_or_else(|| JournalError::NotAJournal { path: path.into() })?;
        Ok((
            head.id,
            Replay {
                checkpoint: head.checkpoint,
                records: read_records(&mut conn).await?,
            },
        ))
    }
    .await;
    let closed = conn.close().await;
    let replay = result?;
    closed?;
    Ok(replay)
}

pub(super) async fn truncate(db: &Database) -> Result<(), sqlx::Error> {
    truncate_wal(&mut *db.writer().await?).await
}

pub async fn truncate_wal(conn: &mut SqliteConnection) -> Result<(), sqlx::Error> {
    type WalCounter = i64;
    let status = sqlx::query_file!("queries/truncate.sql")
        .fetch_one(conn)
        .await?;
    if status.busy == Some(1) {
        tracing::warn!(target: TARGET, "SQLite could not truncate the WAL while busy");
    }
    Ok(())
}

struct HeaderRow {
    key: Vec<u8>,
    kind: i64,
    role: i64,
    generation: i64,
    checkpoint: Option<Vec<u8>>,
}

impl TryFrom<(HeaderRow, &Path)> for Head {
    type Error = JournalError;

    fn try_from((row, path): (HeaderRow, &Path)) -> Result<Self, Self::Error> {
        let not_a_journal = || JournalError::NotAJournal { path: path.into() };
        use JournalKind::*;
        let kind = [Channel, Grant].into_iter().find(|k| *k as i64 == row.kind);
        let side = hellas_kernel::Side::ALL
            .into_iter()
            .find(|r| *r as i64 == row.role);
        let key = <[u8; 32]>::try_from(row.key).ok();
        let generation = u64::try_from(row.generation).ok();
        let (Some(kind), Some(side), Some(key), Some(generation)) = (kind, side, key, generation)
        else {
            return Err(not_a_journal());
        };
        Ok(Self {
            id: JournalId { kind, side, key },
            generation,
            checkpoint: row.checkpoint,
        })
    }
}

async fn read_head(conn: &mut SqliteConnection, path: &Path) -> Result<Option<Head>, JournalError> {
    sqlx::query_file_as!(HeaderRow, "queries/head.sql")
        .fetch_optional(conn)
        .await
        .map_err(|error| match JournalError::from_sqlx(error, path) {
            JournalError::Sqlx(sqlx::Error::Database(_)) => {
                JournalError::NotAJournal { path: path.into() }
            }
            error => error,
        })?
        .map(|row| Head::try_from((row, path)))
        .transpose()
}

pub(super) async fn read_records(
    conn: &mut SqliteConnection,
) -> Result<Vec<Vec<u8>>, JournalError> {
    let rows = sqlx::query_file!("queries/records.sql")
        .fetch_all(conn)
        .await?;
    Ok(rows.into_iter().map(|row| row.payload).collect())
}

impl Read for Reader {
    async fn head(&mut self, path: &Path) -> Result<Option<Head>, JournalError> {
        read_head(self, path).await
    }
    async fn records(&mut self) -> Result<Vec<Vec<u8>>, JournalError> {
        read_records(self).await
    }
}

struct Identity<'a> {
    key: &'a [u8],
    kind: i64,
    role: i64,
}

impl<'a> From<&'a JournalId> for Identity<'a> {
    fn from(id: &'a JournalId) -> Self {
        Self {
            key: &id.key,
            kind: id.kind as i64,
            role: id.side as i64,
        }
    }
}

impl Write for Writer<'_> {
    async fn initialize(&mut self, id: &JournalId) -> Result<(), JournalError> {
        let row = Identity::from(id);
        sqlx::query_file!("queries/init.sql", row.key, row.kind, row.role)
            .execute(self.connection())
            .await?;
        Ok(())
    }
    async fn append(&mut self, payload: &[u8]) -> Result<(), JournalError> {
        sqlx::query_file!("queries/append.sql", payload)
            .execute(self.connection())
            .await?;
        Ok(())
    }
    async fn rotate(&mut self, checkpoint: &[u8]) -> Result<(), JournalError> {
        sqlx::query_file!("queries/rotate.sql", checkpoint)
            .execute(self.connection())
            .await?;
        sqlx::query_file!("queries/clear.sql")
            .execute(self.connection())
            .await?;
        Ok(())
    }
}
