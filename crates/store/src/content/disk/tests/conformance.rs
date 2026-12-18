use super::{
    metadata::{Head, HubFile, Read, Write},
    *,
};
use hellas_storage::memory;
use std::{collections::BTreeSet, convert::Infallible};

#[derive(Clone, Default)]
struct State {
    head: Head,
    owned: bool,
    pins: BTreeMap<PinName, PinValue>,
    declarations: BTreeMap<PinName, Digest>,
    files: BTreeMap<ContentRef, BTreeSet<HubFile>>,
}

impl From<Infallible> for Error {
    fn from(never: Infallible) -> Self {
        match never {}
    }
}

impl Read for State {
    async fn head(&mut self) -> Result<Head> {
        Ok(self.head.clone())
    }

    async fn work_owned(&mut self) -> Result<bool> {
        Ok(self.owned)
    }

    async fn pins(&mut self) -> Result<BTreeMap<PinName, PinValue>> {
        Ok(self.pins.clone())
    }

    async fn declaration_matches(&mut self, name: &PinName, digest: Digest) -> Result<bool> {
        Ok(self.declarations.get(name) == Some(&digest))
    }

    async fn hub_files(&mut self, object: ContentRef) -> Result<Vec<HubFile>> {
        Ok(self
            .files
            .get(&object)
            .into_iter()
            .flatten()
            .cloned()
            .collect())
    }
}

impl Write for memory::Write<'_, State> {
    async fn claim_work(&mut self) -> Result<()> {
        self.staged.owned = true;
        Ok(())
    }

    async fn pin(&mut self, name: &PinName, value: Option<&PinValue>) -> Result<()> {
        self.staged.declarations.remove(name);
        if let Some(value) = value {
            self.staged.pins.insert(name.clone(), value.clone());
        } else {
            self.staged.pins.remove(name);
        }
        Ok(())
    }

    async fn declare(&mut self, name: &PinName, digest: Digest) -> Result<()> {
        if !self.staged.pins.contains_key(name) {
            return Err(Error::Missing);
        }
        self.staged.declarations.insert(name.clone(), digest);
        Ok(())
    }

    async fn set_generation(&mut self, generation: u64) -> Result<()> {
        self.staged.head.generation = generation;
        Ok(())
    }

    async fn hub_file(
        &mut self,
        object: ContentRef,
        repo: &str,
        revision: &str,
        path: &str,
    ) -> Result<()> {
        self.staged.files.entry(object).or_default().insert((
            repo.into(),
            revision.into(),
            path.into(),
        ));
        Ok(())
    }
}

async fn conformance<S: Storage>(db: &Metadata<S>)
where
    S::Error: std::fmt::Debug,
    Error: From<S::Error>,
    for<'a> S::Read<'a>: Read,
    for<'a> S::Write<'a>: Write,
{
    let name = pin("model").name;
    let object = ContentRef::for_bytes(b"model");
    let value = PinValue {
        target: Target::Object(object),
        policy: PinPolicy::Public,
        expires: None,
    };
    let digest = Digest::hash(b"declaration");
    hellas_storage::check_transactions!(
        db.0,
        |tx| tx.pin(&name, Some(&value)).await.unwrap(),
        |reader| reader.pins().await.unwrap().contains_key(&name)
    );

    db.persist(1, vec![], Some((name.clone(), digest)))
        .await
        .unwrap();
    assert!(db.declaration_matches(&name, digest).await.unwrap());
    db.persist(u64::MAX, vec![(name.clone(), None)], None)
        .await
        .unwrap();
    assert!(!db.declaration_matches(&name, digest).await.unwrap());
    let (head, owned, pins) = db.load(true).await.unwrap();
    assert_eq!(head.generation, u64::MAX);
    assert!(pins.is_empty());
    assert!(!owned);
    for _ in 0..2 {
        db.claim_work().await.unwrap();
        db.record_hub_files("repo", "rev", BTreeMap::from([("file".into(), object)]))
            .await
            .unwrap();
    }
    assert!(matches!(db.load(true).await, Err(Error::WorkOwned)));
    assert_eq!(
        db.hub_files(object).await.unwrap(),
        [("repo".into(), "rev".into(), "file".into())]
    );
}

#[tokio::test]
async fn memory_content() {
    conformance(&Metadata(memory::Memory::<State>::default())).await;
}

#[sqlx::test]
async fn sqlite_content(
    _: sqlx::sqlite::SqlitePoolOptions,
    options: sqlx::sqlite::SqliteConnectOptions,
) {
    let db = Metadata(Database::open(options).await.unwrap());
    conformance(&db).await;
    db.0.close().await.unwrap();
}
