//! Generic verified objects, trees, pins and scoped content operations.
use hellas_private::{Durability, StoreLocation};

mod acquire;
pub mod config;
mod core;
mod disk;
mod hints;
mod local;
mod locator;
mod memory;
mod page;
mod policy;
mod range;
mod remote;
pub(crate) mod reservation;
mod server;
mod storage;
#[cfg(test)]
pub(crate) mod testing;
pub(crate) mod tree;
mod upload;
mod wire;

use std::{collections::BTreeMap, ops::Range, pin::Pin, sync::Arc};

use bytes::Bytes;
use futures_core::Stream;
use hellas_auth::{Digest, authority::UnixMillis};
use hellas_rpc::{ContentId, ContentRef};
use hellas_xet::Chunk;

pub(crate) use disk::BadBacking;
pub(crate) use storage::charged;

/// The content reference of one regular file, hashed in one pass; a file
/// that changes while it is read is an error, never a wrong identity.
pub fn file_content(path: &std::path::Path) -> std::io::Result<ContentRef> {
    file_content_with_range(path, |_| Ok(((), 0..0))).map(|(object, _, _)| object)
}

/// Select a bounded range using the open file's header and retain those
/// bytes from the same stream that determines the content reference.
pub fn file_content_with_range<T>(
    path: &std::path::Path,
    select: impl FnOnce(&mut std::fs::File) -> std::io::Result<(T, Range<u64>)>,
) -> std::io::Result<(ContentRef, T, Vec<u8>)> {
    use std::io::{Error, ErrorKind, Seek};
    let mut file = crate::open_regular_file(path)?;
    let stat = file.metadata()?;
    let (value, range) = select(&mut file)?;
    if range.start > range.end || range.end > stat.len() {
        return Err(Error::new(ErrorKind::InvalidInput, "invalid file range"));
    }
    file.rewind()?;
    let mut bytes = Vec::new();
    let mut offset = 0;
    let indexed = crate::index_stream(&mut file, stat.len(), None, |chunk| {
        let start = range.start.saturating_sub(offset);
        let end = range.end.saturating_sub(offset).min(chunk.len() as u64);
        if start < end {
            bytes.extend_from_slice(&chunk[start as usize..end as usize]);
        }
        offset += chunk.len() as u64;
        Ok(())
    })?
    .ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} changed while hashing", path.display()),
        )
    })?;
    crate::still_the_file_that_was_read(path, crate::fastresume::FileIdentity::of(&stat), &file)
        .map_err(|error| match error {
            crate::StoreError::Read { source, .. } => source,
            error => std::io::Error::new(std::io::ErrorKind::InvalidData, error),
        })?;
    Ok((indexed.object(), value, bytes))
}
pub(crate) use acquire::Publication;
pub use acquire::validate_https;
pub use disk::{DiskStore, IndexMode};
pub use hints::SourceHints;
pub use local::{JobContent, LocalStore, VerifiedReader};
pub use locator::{Locator, LocatorError, LocatorKind};
pub use memory::MemoryStore;
pub use page::{body_limit, chunk_page};
pub use policy::{Allowed, HintCaller, HintPolicy, Miss, MissPolicy, OnMiss, StoreStats};
pub use range::ObjectSource;
pub use remote::RemoteStore;
pub use reservation::Reservations;
pub use server::{ContentService, UploadRequests};
pub use tree::{MAX_NAME_BYTES, MAX_PATH_BYTES, MAX_TREE_BYTES, MAX_TREE_ENTRIES, PinName, Tree};
pub use upload::UploadSession;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("another process holds the content database")]
    Locked,
    #[error("legacy content database; move the Hellas home aside and start again")]
    Legacy,
    #[error("content database failed: {0}")]
    Database(#[source] sqlx::Error),
    #[error("content migration failed: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("invalid stored pin: {0}")]
    StoredPin(#[source] prost::DecodeError),
    #[error("invalid content: {0}")]
    Invalid(&'static str),
    #[error("remote content operation failed ({0:?})")]
    Remote(hellas_wire::WireCode),
    #[error("content access denied")]
    Denied,
    #[error("this store is owned by a node with paid work; run the command against the daemon")]
    WorkOwned,
    #[error("content is missing")]
    Missing,
    #[error("HF repository or revision not found: {0}")]
    HfNotFound(String),
    #[error(
        "HF authorization failed for {0}; pass --hf-token-file naming a token with repository access"
    )]
    HfUnauthorized(String),
    #[error("pin or cursor changed")]
    Conflict,
    #[error("content reservation exhausted")]
    Capacity,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    Object(ContentRef),
    Tree(ContentRef),
}
impl Target {
    pub fn object(self) -> ContentRef {
        match self {
            Self::Object(object) | Self::Tree(object) => object,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinPolicy {
    Owner,
    Jobs,
    Channel(Digest),
    Granted,
    Public,
}

impl std::fmt::Display for PinPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Owner => f.write_str("owner"),
            Self::Jobs => f.write_str("jobs"),
            Self::Granted => f.write_str("granted"),
            Self::Public => f.write_str("public"),
            Self::Channel(channel) => write!(f, "channel:{channel}"),
        }
    }
}
impl serde::Serialize for PinPolicy {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
impl<'de> serde::Deserialize<'de> for PinPolicy {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl std::str::FromStr for PinPolicy {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        Ok(match value {
            "owner" => Self::Owner,
            "jobs" => Self::Jobs,
            "granted" => Self::Granted,
            "public" => Self::Public,
            other => Self::Channel(
                other
                    .strip_prefix("channel:")
                    .ok_or(Error::Invalid("pin policy"))?
                    .parse()
                    .map_err(|_| Error::Invalid("channel pin policy"))?,
            ),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinValue {
    pub target: Target,
    pub policy: PinPolicy,
    pub expires: Option<UnixMillis>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinTarget {
    pub name: PinName,
    pub policy: PinPolicy,
}
impl PinTarget {
    pub fn model_object(object: ContentRef) -> Result<Self> {
        Ok(Self {
            name: PinName::new(format!("models/{}", object.id()))?,
            policy: PinPolicy::Jobs,
        })
    }
    pub async fn holds(&self, store: &dyn ContentStore, target: Target) -> Result<bool> {
        Ok(owner_pin(store, &self.name).await?
            == Some(PinValue {
                target,
                policy: self.policy.clone(),
                expires: None,
            }))
    }
}

impl From<PinTarget> for Roots {
    fn from(pin: PinTarget) -> Self {
        Self {
            policy: Some(pin.policy),
            alias: Some(pin.name),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    pub pin: PinName,
    pub path: String,
}
impl Path {
    pub fn new(pin: PinName, path: String) -> Result<Self> {
        tree::validate_path(&path, true)?;
        Ok(Self { pin, path })
    }
    pub fn object(id: ContentId) -> Self {
        Self {
            pin: PinName::object(id),
            path: String::new(),
        }
    }
}

/// The authenticated channel and work identifier, never supplied as authority by a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct JobId {
    pub channel: Digest,
    pub id: Digest,
}

pub type Closure = Vec<ContentRef>;
pub type ReservationId = u64;

type AuthorityGuard = Box<dyn Fn() -> Result<()> + Send>;
struct LiveAuthority {
    acquire:
        Box<dyn Fn() -> futures::future::BoxFuture<'static, Result<AuthorityGuard>> + Send + Sync>,
    ended: Box<dyn Fn() -> futures::future::BoxFuture<'static, ()> + Send + Sync>,
}

#[derive(Clone)]
pub struct Scope {
    pub kind: ScopeKind,
    live: Option<Arc<LiveAuthority>>,
}
impl std::fmt::Debug for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scope")
            .field("kind", &self.kind)
            .field("bound", &self.live.is_some())
            .finish()
    }
}
impl Scope {
    #[allow(non_upper_case_globals)]
    pub const Owner: Self = Self {
        kind: ScopeKind::Owner,
        live: None,
    };
    #[allow(non_upper_case_globals)]
    pub const Public: Self = Self {
        kind: ScopeKind::Public,
        live: None,
    };
    pub fn grant(roots: impl IntoIterator<Item = ContentId>) -> Self {
        Self {
            kind: ScopeKind::Grant(roots.into_iter().collect()),
            live: None,
        }
    }
    pub fn work(job: JobId, closure: Closure, reservation: ReservationId) -> Self {
        Self {
            kind: ScopeKind::Work {
                job,
                closure,
                reservation,
            },
            live: None,
        }
    }
    /// The concrete host returns a fresh-check closure owning its authority writer.
    /// Keeping that closure alive keeps the writer alive through the local commit.
    pub fn bind<F, Fut, G, E, End>(mut self, acquire: F, ended: E) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<G>> + Send + 'static,
        G: Fn() -> Result<()> + Send + 'static,
        E: Fn() -> End + Send + Sync + 'static,
        End: std::future::Future<Output = ()> + Send + 'static,
    {
        use futures::FutureExt;
        self.live = Some(Arc::new(LiveAuthority {
            acquire: Box::new(move || {
                let future = acquire();
                Box::pin(async move { Ok(Box::new(future.await?) as AuthorityGuard) })
            }),
            ended: Box::new(move || ended().boxed()),
        }));
        self
    }
    // Each waiter owns its monitor so dropping a select branch also cancels any
    // queued authority-writer acquisition before the carrier writes its response.
    pub async fn ended(&self) {
        match &self.live {
            Some(live) => (live.ended)().await,
            None => std::future::pending().await,
        }
    }
}
#[derive(Clone, Debug)]
pub enum ScopeKind {
    Owner,
    /// The authenticated grant names this immutable closure root.
    Grant(std::collections::BTreeSet<ContentId>),
    Work {
        job: JobId,
        closure: Closure,
        reservation: ReservationId,
    },
    Public,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    pub offset: u64,
    pub object: Option<ContentRef>,
    pub generation: u64,
    pub after: Option<PinName>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub target: Target,
}

#[derive(Clone, Debug)]
pub struct ChunkPage {
    pub object: ContentRef,
    pub chunks: Vec<Chunk>,
    pub next: Option<Cursor>,
}

pub struct ByteStream {
    pub object: ContentRef,
    pub bytes: Pin<Box<dyn Stream<Item = Result<Bytes>> + Send>>,
}

#[derive(Clone, Debug)]
pub struct Acquisition {
    pub object: ContentRef,
    pub target: Target,
    pub root: PinName,
    pub hub_alias: Option<PinName>,
    pub commit: Option<String>,
}

/// An acquisition is rooted at `object/ID`, plus `hf/ORG/REPO@SHA` for a
/// whole Hub tree and an optional caller alias. New roots get `policy`
/// (default owner); an existing root keeps its own.
#[derive(Clone, Debug, Default)]
pub struct Roots {
    pub policy: Option<PinPolicy>,
    pub alias: Option<PinName>,
}

#[derive(Clone, Debug)]
pub struct PinPage {
    pub cursor: Cursor,
    pub pins: Vec<(PinName, PinValue)>,
    pub next: Option<Cursor>,
}

#[derive(Clone, Debug)]
pub enum PinEvent {
    Set {
        cursor: Cursor,
        name: PinName,
        value: Option<PinValue>,
    },
    Resync {
        cursor: Cursor,
    },
}
pub type PinEvents = Pin<Box<dyn Stream<Item = Result<PinEvent>> + Send>>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Collected {
    pub objects: u64,
    pub bytes: u64,
}

#[async_trait::async_trait]
pub trait ContentStore: Send + Sync {
    async fn stat(&self, s: &Scope, at: &Path) -> Result<Option<Stat>>;
    async fn chunks(&self, s: &Scope, at: &Path, page: Cursor) -> Result<ChunkPage>;
    async fn read(&self, s: &Scope, at: &Path, range: Range<u64>) -> Result<ByteStream>;
    async fn upload(
        &self,
        s: &Scope,
        object: ContentRef,
        pin: Option<PinTarget>,
    ) -> Result<UploadSession>;
    async fn acquire(
        &self,
        s: &Scope,
        source: Locator,
        expect: Option<ContentRef>,
        roots: Roots,
    ) -> Result<Acquisition>;
    async fn set_pin(
        &self,
        s: &Scope,
        name: &PinName,
        expected: Option<&PinValue>,
        new: Option<PinValue>,
    ) -> Result<()>;
    async fn pins(&self, s: &Scope, prefix: &str, page: Cursor) -> Result<PinPage>;
    async fn watch(&self, s: &Scope, prefix: &str, from: Cursor) -> Result<PinEvents>;
    async fn collect(&self, s: &Scope) -> Result<Collected>;
}

// Both local backends execute one implementation of every scoped operation.
macro_rules! impl_local_content {
    ($backend:ty, $($access:tt)+) => {
        #[async_trait::async_trait]
        impl ContentStore for $backend {
            async fn stat(&self, s: &Scope, at: &Path) -> Result<Option<Stat>> {
                self.$($access)+.stat(s, at).await
            }
            async fn chunks(&self, s: &Scope, at: &Path, page: Cursor) -> Result<ChunkPage> {
                self.$($access)+.chunks(s, at, page).await
            }
            async fn read(&self, s: &Scope, at: &Path, range: Range<u64>) -> Result<ByteStream> {
                self.$($access)+.read(s, at, range).await
            }
            async fn upload(
                &self,
                s: &Scope,
                object: ContentRef,
                pin: Option<PinTarget>,
            ) -> Result<UploadSession> {
                self.$($access)+.upload(s, object, pin).await
            }
            async fn acquire(
                &self,
                s: &Scope,
                source: Locator,
                expect: Option<ContentRef>,
                roots: Roots,
            ) -> Result<Acquisition> {
                self.$($access)+.acquire(s, source, expect, roots).await
            }
            async fn set_pin(
                &self,
                s: &Scope,
                name: &PinName,
                expected: Option<&PinValue>,
                new: Option<PinValue>,
            ) -> Result<()> {
                self.$($access)+.set_pin(s, name, expected, new).await
            }
            async fn pins(&self, s: &Scope, prefix: &str, page: Cursor) -> Result<PinPage> {
                self.$($access)+.pins(s, prefix, page).await
            }
            async fn watch(&self, s: &Scope, prefix: &str, from: Cursor) -> Result<PinEvents> {
                self.$($access)+.watch(s, prefix, from).await
            }
            async fn collect(&self, s: &Scope) -> Result<Collected> {
                self.$($access)+.collect(s).await
            }
        }
    };
}
impl_local_content!(LocalStore, core());
impl_local_content!(MemoryStore, core);

impl_local_content!(DiskStore, core);

pub async fn owner_pin(store: &dyn ContentStore, name: &PinName) -> Result<Option<PinValue>> {
    let page = store
        .pins(&Scope::Owner, name.as_str(), Cursor::default())
        .await?;
    Ok(page
        .pins
        .into_iter()
        .find_map(|(key, value)| (key == *name).then_some(value)))
}

pub async fn owner_pins(
    store: &dyn ContentStore,
    prefix: &str,
) -> Result<BTreeMap<PinName, PinValue>> {
    let mut cursor = Cursor::default();
    let mut pins = BTreeMap::new();
    loop {
        let page = store.pins(&Scope::Owner, prefix, cursor).await?;
        pins.extend(page.pins);
        match page.next {
            Some(next) => cursor = next,
            None => return Ok(pins),
        }
    }
}
#[cfg(test)]
mod conformance;
