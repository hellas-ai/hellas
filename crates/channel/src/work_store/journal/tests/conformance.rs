use super::{
    storage::{Head, Read, Write},
    *,
};
use hellas_storage::{Storage, memory, sqlite::Database};
use std::convert::Infallible;

#[derive(Clone, Default)]
struct State {
    head: Option<Head>,
    records: Vec<Vec<u8>>,
}

impl From<Infallible> for JournalError {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

impl Read for State {
    async fn head(&mut self, _: &StoreLocation, _: &Path) -> Result<Option<Head>, JournalError> {
        Ok(self.head.clone())
    }

    async fn records(&mut self) -> Result<Vec<Vec<u8>>, JournalError> {
        Ok(self.records.clone())
    }
}

impl Write for memory::Write<'_, State> {
    async fn initialize(&mut self, id: &JournalId) -> Result<(), JournalError> {
        self.staged.head.get_or_insert(Head {
            id: *id,
            generation: 0,
            checkpoint: None,
        });
        Ok(())
    }

    async fn append(&mut self, payload: &[u8]) -> Result<(), JournalError> {
        self.staged.records.push(payload.to_vec());
        Ok(())
    }

    async fn rotate(&mut self, checkpoint: &[u8]) -> Result<(), JournalError> {
        let head = self.staged.head.as_mut().unwrap();
        head.generation += 1;
        head.checkpoint = Some(checkpoint.to_vec());
        self.staged.records.clear();
        Ok(())
    }
}

async fn conformance<S: Storage>(log: &Log<S>)
where
    S::Error: std::fmt::Debug,
    JournalError: From<S::Error>,
    for<'a> S::Read<'a>: Read,
    for<'a> S::Write<'a>: Write,
{
    let path = Path::new("duty.sqlite");
    let directory = StoreLocation::for_test(Path::new("."));
    log.recover(&directory, path, id(), true).await.unwrap();
    hellas_storage::check_transactions!(log.0, |tx| tx.append(b"one").await.unwrap(), |reader| {
        !reader.records().await.unwrap().is_empty()
    });
    log.append(b"two").await.unwrap();
    let (generation, replay) = log.recover(&directory, path, id(), true).await.unwrap();
    assert_eq!(generation, 0);
    assert_eq!(replay.records, [b"one", b"two"]);
    log.rotate(CHECKPOINT).await.unwrap();
    log.append(b"after").await.unwrap();
    let (generation, replay) = log.recover(&directory, path, id(), false).await.unwrap();
    assert_eq!(generation, 1);
    assert_eq!(replay.checkpoint.as_deref(), Some(CHECKPOINT));
    assert_eq!(replay.records, [b"after"]);
}

#[tokio::test]
async fn memory_journal() {
    conformance(&Log(memory::Memory::<State>::default())).await;
}

#[sqlx::test]
async fn sqlite_journal(
    _: sqlx::sqlite::SqlitePoolOptions,
    options: sqlx::sqlite::SqliteConnectOptions,
) {
    let log = Log(Database::open(options).await.unwrap());
    conformance(&log).await;
    log.0.close().await.unwrap();
}
