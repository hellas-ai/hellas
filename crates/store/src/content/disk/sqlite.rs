use super::{
    metadata::{Head, HubFile, Read, Write},
    *,
};
use hellas_storage::sqlite::{Database, Read as Reader, Write as Writer};
use prost::Message;
use sqlx::sqlite::{SqliteConnectOptions, SqliteSynchronous};

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        let code = error
            .as_database_error()
            .and_then(|error| error.code()?.parse::<i32>().ok());
        if code.is_some_and(|code| matches!(code & 0xff, 5 | 6)) {
            Self::Locked
        } else {
            Self::Database(error)
        }
    }
}

pub(super) async fn open(root: &StoreLocation) -> Result<Database> {
    let durability = root.durability();
    let options = SqliteConnectOptions::new()
        .filename(root.join("content.sqlite"))
        .create_if_missing(true)
        .synchronous(match durability {
            Durability::Crash => SqliteSynchronous::Normal,
            Durability::Power => SqliteSynchronous::Full,
        })
        .pragma(
            "fullfsync",
            if cfg!(target_os = "macos") && durability == Durability::Power {
                "ON"
            } else {
                "OFF"
            },
        )
        .busy_timeout(SQLITE_BUSY_TIMEOUT);
    let db = Database::open(options).await?;
    {
        let mut writer = db.writer().await?;
        let schema = sqlx::query_file!("queries/schema.sql")
            .fetch_one(&mut *writer)
            .await?;
        if schema.tables > 0 && schema.managed == 0 {
            return Err(Error::Incompatible);
        }
        // Avoid the generic Acquire bound in run() so the open future stays Send.
        sqlx::migrate!()
            .run_direct(None, &mut *writer, false)
            .await?;
    }
    Ok(db)
}

struct HeadRow {
    identity: Vec<u8>,
    generation: Vec<u8>,
}

impl TryFrom<HeadRow> for Head {
    type Error = Error;

    fn try_from(row: HeadRow) -> Result<Self> {
        Ok(Self {
            identity: row
                .identity
                .try_into()
                .map_err(|_| Error::Invalid("content store identity"))?,
            generation: u64::from_be_bytes(
                row.generation
                    .try_into()
                    .map_err(|_| Error::Invalid("content generation"))?,
            ),
        })
    }
}

struct PinRow {
    name: String,
    value: Vec<u8>,
}

impl TryFrom<PinRow> for (PinName, PinValue) {
    type Error = Error;

    fn try_from(row: PinRow) -> Result<Self> {
        let value = hellas_rpc::pb::content::PinValue::decode(row.value.as_slice())
            .map_err(Error::StoredPin)?;
        Ok((PinName::new(row.name)?, wire::value_from(value)?))
    }
}

struct HubRow {
    repo: String,
    revision: String,
    path: String,
}

impl From<HubRow> for HubFile {
    fn from(row: HubRow) -> Self {
        (row.repo, row.revision, row.path)
    }
}

struct ObjectKey {
    object: [u8; 32],
    size: i64,
}

impl TryFrom<ContentRef> for ObjectKey {
    type Error = Error;

    fn try_from(object: ContentRef) -> Result<Self> {
        Ok(Self {
            object: *object.id().as_bytes(),
            size: i64::try_from(object.bytes()).map_err(|_| Error::Capacity)?,
        })
    }
}

impl Read for Reader {
    async fn head(&mut self) -> Result<Head> {
        sqlx::query_file_as!(HeadRow, "queries/head.sql")
            .fetch_one(&mut **self)
            .await?
            .try_into()
    }

    async fn work_owned(&mut self) -> Result<bool> {
        let row = sqlx::query_file!("queries/work_owned.sql")
            .fetch_one(&mut **self)
            .await?;
        Ok(row.owned != 0)
    }

    async fn pins(&mut self) -> Result<BTreeMap<PinName, PinValue>> {
        sqlx::query_file_as!(PinRow, "queries/pins.sql")
            .fetch_all(&mut **self)
            .await?
            .into_iter()
            .map(TryInto::try_into)
            .collect()
    }

    async fn declaration_matches(&mut self, name: &PinName, digest: Digest) -> Result<bool> {
        let (name, digest) = (name.as_str(), digest.as_bytes().as_slice());
        let row = sqlx::query_file!("queries/declaration.sql", name, digest)
            .fetch_one(&mut **self)
            .await?;
        Ok(row.matches != 0)
    }

    async fn hub_files(&mut self, object: ContentRef) -> Result<Vec<HubFile>> {
        let key = ObjectKey::try_from(object)?;
        let hash = key.object.as_slice();
        let rows = sqlx::query_file_as!(HubRow, "queries/hub_files.sql", hash, key.size)
            .fetch_all(&mut **self)
            .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
}

struct PinParams<'a> {
    name: &'a str,
    value: Vec<u8>,
}

impl<'a> From<(&'a PinName, &PinValue)> for PinParams<'a> {
    fn from((name, value): (&'a PinName, &PinValue)) -> Self {
        Self {
            name: name.as_str(),
            value: wire::pin_value(value).encode_to_vec(),
        }
    }
}

impl Write for Writer<'_> {
    async fn claim_work(&mut self) -> Result<()> {
        sqlx::query_file!("queries/claim_work.sql")
            .execute(self.connection())
            .await?;
        Ok(())
    }

    async fn pin(&mut self, name: &PinName, value: Option<&PinValue>) -> Result<()> {
        if let Some(value) = value {
            let pin = PinParams::from((name, value));
            sqlx::query_file!("queries/forget.sql", pin.name)
                .execute(self.connection())
                .await?;
            sqlx::query_file!("queries/pin.sql", pin.name, pin.value)
                .execute(self.connection())
                .await?;
        } else {
            let name = name.as_str();
            sqlx::query_file!("queries/unpin.sql", name)
                .execute(self.connection())
                .await?;
        }
        Ok(())
    }

    async fn declare(&mut self, name: &PinName, digest: Digest) -> Result<()> {
        let (name, digest) = (name.as_str(), digest.as_bytes().as_slice());
        sqlx::query_file!("queries/declare.sql", name, digest)
            .execute(self.connection())
            .await?;
        Ok(())
    }

    async fn set_generation(&mut self, generation: u64) -> Result<()> {
        let bytes = generation.to_be_bytes();
        let value = bytes.as_slice();
        sqlx::query_file!("queries/generation.sql", value)
            .execute(self.connection())
            .await?;
        Ok(())
    }

    async fn hub_file(
        &mut self,
        object: ContentRef,
        repo: &str,
        revision: &str,
        path: &str,
    ) -> Result<()> {
        let key = ObjectKey::try_from(object)?;
        let hash = key.object.as_slice();
        sqlx::query_file!("queries/hub_file.sql", hash, key.size, repo, revision, path)
            .execute(self.connection())
            .await?;
        Ok(())
    }
}
