//! The buyer's catalog: which operation a caller means, and what became of it.
//!
//! An [`OperationId`] is reserved before anything is proposed, so a retry of
//! one ID can only continue it, while buying the same job again needs a new
//! one. The channel remains the authority for its own signed records.
//! This catalog records the intent to propose first, then reconciles the
//! outcome by the exact request it bound.
use super::{Error, GrantTarget, Node, PaidTarget, ProviderAddress};
use crate::execution::ExecutionError;
use crate::job::Job;
use crate::transact::PurchaseError;
use commonware_runtime::Clock;
use hellas_auth::authority::{GrantId, NodeKey, PrincipalId, ResourceId};
use hellas_channel::work_store::facts::{Baseline, baseline, commit_watched};
use hellas_client::grant::{GrantClientError, GrantSessionOptions};
use hellas_kernel::NetworkId;
use hellas_private::{Durability, StoreLocation};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection, SqliteSynchronous};
use sqlx::{Connection as _, query_file, query_file_as, query_file_scalar};
use std::collections::BTreeMap;
use std::path::Path;
use tokio::sync::{Mutex, MutexGuard};

type Result<T> = std::result::Result<T, PurchaseError>;

const DATABASE: &str = "operations.sqlite";
/// How long a passive lookup waits for a writer that is mid-commit.
const SNAPSHOT_RETRY: std::time::Duration = std::time::Duration::from_millis(20);

/// One deliberate purchase or grant attempt, printed as 32 lowercase hex digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OperationId([u8; 16]);

impl OperationId {
    pub fn generate() -> super::Result<Self> {
        use rand::TryRng as _;
        let mut id = [0; 16];
        rand::rngs::SysRng
            .try_fill_bytes(&mut id)
            .map_err(|error| Error::Unavailable(error.to_string()))?;
        Ok(Self(id))
    }

    pub const fn from_bytes(id: [u8; 16]) -> Self {
        Self(id)
    }

    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }
}

impl std::fmt::Display for OperationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl std::str::FromStr for OperationId {
    type Err = Error;

    fn from_str(text: &str) -> super::Result<Self> {
        let mut id = [0; 16];
        if hex::decode_to_slice(text, &mut id).is_err()
            || text.bytes().any(|byte| byte.is_ascii_uppercase())
        {
            return Err(Error::Invalid(
                "an operation ID is 32 lowercase hexadecimal digits".into(),
            ));
        }
        Ok(Self(id))
    }
}

/// Whether a caller without an ID wants its last purchase of a job or another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurchaseIntent {
    ContinueOrStart,
    BuyAgain,
}

impl Node {
    /// Select the operation for `job` at `target`, reserving one if needed.
    /// The choice is durable before this returns, and nothing is proposed.
    pub async fn select_paid(
        &self,
        target: &PaidTarget,
        job: &Job,
        intent: PurchaseIntent,
    ) -> super::Result<OperationId> {
        self.until_shutdown(async {
            let row = self.paid_row(target, job, OperationId::generate()?)?;
            Ok(select_paid(self.chain(), row, job, intent).await?)
        })
        .await
    }

    /// The purchase of `job` at `target` that `id` names on this node.
    pub(crate) fn paid_row(
        &self,
        target: &PaidTarget,
        job: &Job,
        id: OperationId,
    ) -> super::Result<Row> {
        // A gateway's channel may fund for another request before this binds.
        let super::PaidTargetState::Lazy(lazy) = &target.state else {
            return Err(Error::Invalid(
                "a resident target cannot track a purchase".into(),
            ));
        };
        let chain = self.chain();
        // Another home's node can resolve this chain, but would buy as its owner.
        if lazy.node()?.0.home.as_path() != self.0.home.as_path()
            || target.durable_chain().as_path() != chain.as_path()
            || target.durable_chain().network() != chain.network()
        {
            return Err(foreign_target());
        }
        if job.price() > target.max_price() {
            return Err(Error::Identity("the job exceeds the target's price".into()));
        }
        // Only a purchase this node could make may create its owner.
        let owner = self.purchase_principal()?;
        if owner != target.principal()? {
            return Err(foreign_target());
        }
        let provider = target.provider();
        Ok(Row::purchase(chain.network(), owner, provider, id, job))
    }

    /// A fresh home may create an owner. Existing work always needs its key.
    pub(super) fn purchase_principal(&self) -> super::Result<PrincipalId> {
        let client = self.chain().client();
        if client.join(DATABASE).try_exists()? {
            self.existing_principal()
        } else {
            self.principal()
        }
    }

    /// Select the operation for `job` on this grant, reserving one if needed.
    /// `file` holds the ID of an operation the caller names itself.
    pub async fn select_grant(
        &self,
        target: &GrantTarget,
        job: &Job,
        file: Option<&Path>,
    ) -> super::Result<OperationId> {
        self.until_shutdown(async {
            let row = self.grant_row(target, job, OperationId::generate()?)?;
            Ok(select_grant(&target.options.journal_root, row, job, file).await?)
        })
        .await
    }

    /// Where this node keeps `owner`'s grant channels and their catalog.
    pub(super) fn grant_journals(&self, owner: &PrincipalId) -> super::Result<StoreLocation> {
        let home = &self.0.home;
        let root = hellas_client::grant::data_root(home, owner)?;
        Ok(home.child(root).child("channels"))
    }

    pub(crate) fn grant_row(
        &self,
        target: &GrantTarget,
        job: &Job,
        id: OperationId,
    ) -> super::Result<Row> {
        let principal = target.options.principal;
        if target.options.journal_root.as_path() != self.grant_journals(&principal)?.as_path()
            || self.existing_principal()? != principal
        {
            return Err(foreign_target());
        }
        Ok(Row::grant(
            &target.options,
            target.policy.resource,
            id,
            job,
        )?)
    }

    /// Find the purchase of `job` that [`Self::select_paid`] would continue, at
    /// any provider on this chain. This never reserves an operation.
    pub async fn find_paid(
        &self,
        job: &Job,
    ) -> super::Result<Option<(OperationId, ProviderAddress)>> {
        let _open = self.enter_open().await?;
        let client = self.chain().client();
        let path = client.join(DATABASE);
        if !path.try_exists()? {
            return Ok(None);
        }
        let owner = self.existing_principal()?;
        let network = self.chain().network();
        let query = Query::Job(network.as_str(), job);
        let rows = snapshot(self.context(), &path, owner.as_bytes(), query).await?;
        let mut providers = BTreeMap::<_, Vec<_>>::new();
        for (row, _) in &rows {
            providers.entry(&row.provider).or_default().push(row);
        }
        let mut found = None;
        for rows in providers.into_values() {
            let provider = rows[0].provider()?;
            let journals = self.chain().client_journals(&provider.to_string());
            if let Some(id) = current(&rows, job, &journals)?
                && found.replace((id, provider)).is_some()
            {
                return Err(PurchaseError::Ambiguous.into());
            }
        }
        Ok(found)
    }
}

/// This owner's operations named `id` in the catalog in `directory`, and what
/// each completed, without writing there.
pub(super) async fn find(
    clock: &impl Clock,
    directory: &StoreLocation,
    owner: &[u8],
    id: OperationId,
) -> Result<Vec<(Row, Option<Completion>)>> {
    let path = directory.join(DATABASE);
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    snapshot(clock, &path, owner, Query::Id(id)).await
}

impl From<PurchaseError> for Error {
    fn from(error: PurchaseError) -> Self {
        ExecutionError::from(error).into()
    }
}

/// The selected purchase among one provider's `rows` for `job`, unless it
/// provably expired before acceptance.
fn current(rows: &[&Row], job: &Job, journals: &StoreLocation) -> Result<Option<OperationId>> {
    if rows.is_empty() {
        return Ok(None);
    }
    let digest = job.digest();
    let mut selected = rows.iter().filter(|row| row.selector.is_some());
    let row = selected.next().ok_or(PurchaseError::Unselected)?;
    if selected.next().is_some() || row.selector.as_ref() != Some(&digest.to_string()) {
        return Err(PurchaseError::Unselected);
    }
    let input = job.input().tracking_digest();
    if rows.iter().any(|held| {
        held.job.as_deref() != Some(digest.as_bytes())
            || held.price.as_deref() != Some(&job.price().to_be_bytes())
            || held.input != input.as_bytes()
    }) {
        return Err(PurchaseError::Identity);
    }
    if row.expired_before_acceptance(journals)? {
        return Ok(None);
    }
    row.id().map(Some)
}

fn foreign_target() -> Error {
    Error::Identity("the target belongs to another node".into())
}

/// Choose `job`'s purchase in `row`'s scope and publish the choice in one
/// transaction, so simultaneous callers agree and a crash leaves it to be
/// continued. `row` is the purchase to reserve if none can be.
pub(crate) async fn select_paid(
    chain: &hellas_chain::chain_dir::ChainDir,
    mut row: Row,
    job: &Job,
    intent: PurchaseIntent,
) -> Result<OperationId> {
    let catalog = Catalog::paid(chain, true)
        .await?
        .ok_or(PurchaseError::Identity)?;
    row.selector = Some(job.digest().to_string());
    let selected = async {
        let mut connection = catalog.connection().await;
        let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
        let rows = purchases(&mut transaction, &row.owner, &row.network, job).await?;
        let rows: Vec<_> = rows
            .iter()
            .filter(|held| held.provider == row.provider)
            .collect();
        if let Some(id) = current(&rows, job, &chain.client_journals(&row.provider))?
            && intent == PurchaseIntent::ContinueOrStart
        {
            return Ok(id);
        }
        if !rows.is_empty() {
            query_file!(
                "queries/deselect.sql",
                row.owner,
                row.network,
                row.provider,
                row.selector
            )
            .execute(&mut *transaction)
            .await?;
        }
        if !reserve(&mut transaction, &row).await? {
            return Err(PurchaseError::Identity);
        }
        commit(transaction).await?;
        row.id()
    }
    .await;
    // Let the last writer finish its checkpoint before a passive lookup.
    catalog.close().await?;
    selected
}

/// The operation `file` names, or without one the last `job` was given on this
/// grant. The file holds only an ID: the row it names holds every fact.
pub(crate) async fn select_grant(
    channels: &StoreLocation,
    mut row: Row,
    job: &Job,
    file: Option<&Path>,
) -> std::result::Result<OperationId, ExecutionError> {
    let Some(file) = file else {
        let grant = GrantId(fixed(row.grant_id.as_ref())?).to_string();
        row.selector = Some(grant_selector(&grant, &job.digest().to_string()));
        let catalog = Catalog::grants(channels, true).await?;
        return Ok(catalog
            .ok_or(PurchaseError::Identity)?
            .selected(&row)
            .await?);
    };
    let file = std::path::absolute(file)?;
    let parent = file.parent().ok_or(ExecutionError::Identity)?;
    let held = match read_operation(&file) {
        Err(ExecutionError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => None,
        id => Some(id?),
    };
    let catalog = Catalog::grants(channels, held.is_none())
        .await?
        .ok_or(PurchaseError::Identity)?;
    let id = match held {
        Some(id) => id,
        None => {
            // The row first: an operation nothing selects is harmless.
            if !catalog.reserve(&row).await? {
                return Err(ExecutionError::Identity);
            }
            let durability = hellas_private::Durability::Power;
            durability.create_dir_all(parent)?;
            let id = row.id()?.to_string();
            durability.write_if_absent(&file, ".writing", id.as_bytes())?;
            read_operation(&file)?
        }
    };
    row.id = id.to_bytes().into();
    let held = catalog.row(&row.owner, &row.network, id).await?;
    if !held.is_some_and(|held| held.same_terms(&row)) {
        return Err(PurchaseError::Identity.into());
    }
    Ok(id)
}

pub(crate) fn grant_selector(grant: &str, job: &str) -> String {
    format!("{grant}/{job}")
}

fn read_operation(file: &Path) -> std::result::Result<OperationId, ExecutionError> {
    let id = hellas_private::read_bounded_regular_file(file, 4096)?;
    std::str::from_utf8(&id)
        .ok()
        .and_then(|id| id.parse().ok())
        .ok_or(ExecutionError::Identity)
}

/// One operation as stored. A record owns the meaning of its own columns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub id: Vec<u8>,
    pub revision: i64,
    pub owner: Vec<u8>,
    pub network: String,
    pub provider: String,
    pub selector: Option<String>,
    pub input: Vec<u8>,
    pub retain: i64,
    pub job: Option<Vec<u8>>,
    pub price: Option<Vec<u8>>,
    pub seed: Option<Vec<u8>>,
    pub resource: Option<Vec<u8>>,
    pub grant_id: Option<Vec<u8>>,
    pub holder: Option<Vec<u8>>,
    pub generation: Option<Vec<u8>>,
    pub bound: i64,
    pub funding: Option<Vec<u8>>,
    pub channel: Option<Vec<u8>>,
    pub setup: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
    pub request: Option<Vec<u8>>,
    pub authorization: Option<Vec<u8>>,
    pub work: Option<Vec<u8>>,
    pub disposition: Option<i64>,
    pub payment_pending: i64,
}

impl Row {
    /// A new purchase of `job`, with its own request seed.
    pub fn purchase(
        network: NetworkId,
        owner: PrincipalId,
        provider: ProviderAddress,
        id: OperationId,
        job: &Job,
    ) -> Self {
        Self {
            id: id.to_bytes().into(),
            owner: owner.as_bytes().into(),
            network: network.as_str().into(),
            provider: provider.to_string(),
            input: job.input().tracking_digest().as_bytes().into(),
            retain: 1,
            job: Some(job.digest().as_bytes().into()),
            price: Some(job.price().to_be_bytes().into()),
            seed: Some(rand::random::<[u8; 32]>().into()),
            ..Self::default()
        }
    }

    /// A new attempt at `job` for `resource` on the grant `options` hold.
    pub fn grant(
        options: &GrantSessionOptions,
        resource: ResourceId,
        id: OperationId,
        job: &Job,
    ) -> std::result::Result<Self, ExecutionError> {
        let offer = options.target.offer();
        let provider = ProviderAddress::of(&offer.provider).map_err(GrantClientError::from)?;
        let holder = NodeKey::from_public_key(options.signer.public_key())
            .map_err(|_| ExecutionError::Identity)?;
        Ok(Self {
            id: id.to_bytes().into(),
            owner: options.principal.as_bytes().into(),
            network: offer.network.as_str().into(),
            provider: provider.to_string(),
            input: job.input().tracking_digest().as_bytes().into(),
            retain: 1,
            resource: Some(resource.0.as_bytes().into()),
            grant_id: Some(offer.grant.id.0.into()),
            holder: Some(holder.as_bytes().into()),
            ..Self::default()
        })
    }

    pub fn id(&self) -> Result<OperationId> {
        fixed(Some(&self.id)).map(OperationId)
    }

    pub fn work_id(&self) -> Option<hellas_auth::Digest> {
        fixed(self.work.as_ref())
            .ok()
            .map(hellas_auth::Digest::from_bytes)
    }

    pub fn funding(&self) -> Result<Option<[u8; 16]>> {
        self.funding.as_ref().map(|id| fixed(Some(id))).transpose()
    }

    pub fn provider(&self) -> Result<ProviderAddress> {
        self.provider.parse().map_err(|_| PurchaseError::Identity)
    }

    /// Whether `job` is this grant attempt's input and selected job.
    pub fn describes(&self, job: &Job) -> bool {
        let selected = self
            .selector
            .as_ref()
            .and_then(|held| held.split('/').nth(1));
        self.input == job.input().tracking_digest().as_bytes()
            && selected.is_none_or(|held| held == job.digest().to_string())
    }

    /// A retry can never relax either party's retention restriction.
    fn same_terms(&self, other: &Self) -> bool {
        self.owner == other.owner
            && self.network == other.network
            && self.id == other.id
            && self.provider == other.provider
            && self.job == other.job
            && self.price == other.price
            && self.resource == other.resource
            && self.grant_id == other.grant_id
            && self.holder == other.holder
            && self.input == other.input
            && self.retain <= other.retain
    }
}

pub(crate) fn fixed<const N: usize>(bytes: Option<&Vec<u8>>) -> Result<[u8; N]> {
    bytes
        .and_then(|bytes| bytes.as_slice().try_into().ok())
        .ok_or(PurchaseError::Identity)
}

/// What a finished operation proved. Its bytes are read separately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Completion {
    pub output: Vec<u8>,
    pub transcript: Vec<u8>,
    pub provider_key: String,
    pub finished: i64,
    pub reported: i64,
    pub available: bool,
}

/// A completion change that commits together with its operation's facts.
pub(crate) enum Change<'a> {
    None,
    Complete(&'a Completion, Option<&'a [u8]>),
    Purge,
}

tokio::task_local! {
    pub(super) static OPENING: std::cell::Cell<Option<tokio::sync::oneshot::Sender<()>>>;
}

#[cfg(test)]
tokio::task_local! {
    pub(super) static PAUSE_REOPEN: tokio::sync::mpsc::UnboundedSender<(
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    )>;
}

pub(crate) struct Catalog {
    connection: Option<Mutex<SqliteConnection>>,
    directory: StoreLocation,
    _index: crate::wal::Index,
}

impl Drop for Catalog {
    fn drop(&mut self) {
        // Drain SQLx's worker before releasing its shared index descriptor.
        // The worker is its own thread, so waiting here needs no executor.
        if let Some(connection) = self.connection.take() {
            let _ = futures::executor::block_on(connection.into_inner().close());
        }
    }
}

impl Catalog {
    /// The catalog of every purchase on `chain`.
    pub async fn paid(
        chain: &hellas_chain::chain_dir::ChainDir,
        create: bool,
    ) -> Result<Option<Self>> {
        let client = chain.client();
        if create {
            chain.persist_if_missing()?;
        }
        Self::open(&client, create).await
    }

    /// The catalog beside the grant channels in `channels`.
    pub async fn grants(channels: &StoreLocation, create: bool) -> Result<Option<Self>> {
        Self::open(channels, create).await
    }

    async fn open(directory: &StoreLocation, create: bool) -> Result<Option<Self>> {
        let durability = directory.durability();
        let path = directory.join(DATABASE);
        if !path.try_exists()? {
            if !create {
                return Ok(None);
            }
            durability.create_dir_all(directory)?;
        }
        // Only opening is serialized: SQLite cannot create one WAL database
        // from two processes at once.
        let _opening = exclusive(&path).await?;
        let _ = OPENING.try_with(|signal| {
            if let Some(locked) = signal.take() {
                let _ = locked.send(());
            }
        });
        let options = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(create)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .synchronous(match durability {
                Durability::Crash => SqliteSynchronous::Normal,
                Durability::Power => SqliteSynchronous::Full,
            })
            // Purged results must not remain in free pages.
            .pragma("secure_delete", "ON");
        #[cfg(target_os = "macos")]
        let options = options.pragma(
            "fullfsync",
            if durability == Durability::Power {
                "ON"
            } else {
                "OFF"
            },
        );
        let index = crate::wal::Index::hold(&path)?;
        let connection = SqliteConnection::connect_with(&options).await?;
        let catalog = Self {
            connection: Some(Mutex::new(connection)),
            directory: directory.clone(),
            _index: index,
        };
        {
            let mut connection = catalog.connection().await;
            // A prior opener may have switched to WAL but never installed
            // the schema. Check under the same opening lock as migration.
            let migrations = sqlx::migrate!();
            match baseline(&mut connection, &migrations).await? {
                Baseline::Installed => {}
                Baseline::Empty => migrations
                    .run_direct(None, &mut *connection, false)
                    .await
                    .map_err(sqlx::Error::from)?,
                Baseline::Foreign => return Err(PurchaseError::Incompatible(path)),
            }
        }
        durability.sync_directory(directory)?;
        Ok(Some(catalog))
    }

    async fn connection(&self) -> MutexGuard<'_, SqliteConnection> {
        let connection = self.connection.as_ref();
        connection.expect("an open catalog").lock().await
    }

    #[cfg(test)]
    pub(super) async fn pause_next_commit(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        hellas_channel::work_store::facts::Facts::pause_next_commit(&mut *self.connection().await)
            .await
    }

    pub async fn row(&self, owner: &[u8], network: &str, id: OperationId) -> Result<Option<Row>> {
        let id = id.0.as_slice();
        let job = None::<&[u8]>;
        Ok(
            query_file_as!(Row, "queries/operation.sql", owner, network, id, job)
                .fetch_optional(&mut *self.connection().await)
                .await?,
        )
    }

    /// The operation `row`'s selector names, reserving `row` if it names none.
    pub async fn selected(&self, row: &Row) -> Result<OperationId> {
        let mut connection = self.connection().await;
        let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
        reserve(&mut transaction, row).await?;
        let found = query_file_scalar!(
            "queries/selected.sql",
            row.owner,
            row.network,
            row.provider,
            row.selector
        )
        .fetch_optional(&mut *transaction)
        .await?;
        let selected = OperationId(fixed(found.as_ref())?);
        commit(transaction).await?;
        Ok(selected)
    }

    pub async fn reserve(&self, row: &Row) -> Result<bool> {
        let mut connection = self.connection().await;
        let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
        let inserted = reserve(&mut transaction, row).await?;
        commit(transaction).await?;
        Ok(inserted)
    }

    /// Take the single writer's place on the operation `terms` describes.
    /// Its identity is checked first, so a stranger's ID leaves no lock.
    pub async fn own(self, terms: &Row) -> Result<Operation> {
        let id = terms.id()?;
        let read = async || {
            self.row(&terms.owner, &terms.network, id)
                .await?
                .filter(|row| row.same_terms(terms))
                .ok_or(PurchaseError::Identity)
        };
        read().await?;
        let locks = self.directory.join("operations");
        self.directory.durability().create_dir_all(&locks)?;
        let key = format!(
            "{}-{}-{id}",
            hex::encode(&terms.owner),
            hex::encode(&terms.network)
        );
        let lock = hellas_private::open_lock_beside(&locks.join(key))?;
        lock.try_lock().map_err(|_| PurchaseError::Busy)?;
        let lock = Ownership(lock);
        let row = read().await?;
        let operation = Operation {
            row,
            catalog: self,
            _lock: lock,
        };
        #[cfg(test)]
        if let Ok(hook) = PAUSE_REOPEN.try_with(Clone::clone) {
            hook.send(operation.pause_next_commit().await).unwrap();
        }
        Ok(operation)
    }

    pub async fn completion(&self, row: &Row) -> Result<Option<Completion>> {
        completion(&mut *self.connection().await, row).await
    }

    async fn result(&self, row: &Row) -> Result<Option<Vec<u8>>> {
        let result = query_file_scalar!("queries/result.sql", row.owner, row.network, row.id)
            .fetch_optional(&mut *self.connection().await)
            .await?;
        Ok(result.flatten())
    }

    #[cfg(test)]
    pub async fn counts(&self) -> Result<(usize, usize)> {
        let counts = query_file!("queries/counts.sql")
            .fetch_one(&mut *self.connection().await)
            .await?;
        Ok((
            counts
                .operations
                .try_into()
                .map_err(|_| PurchaseError::Identity)?,
            counts
                .completions
                .try_into()
                .map_err(|_| PurchaseError::Identity)?,
        ))
    }

    #[cfg(any(test, feature = "integration-tests"))]
    pub async fn replace_for_test(&self, row: &Row) {
        self.forget_for_test(row).await;
        assert!(self.reserve(row).await.unwrap());
    }

    #[cfg(any(test, feature = "integration-tests"))]
    pub async fn forget_for_test(&self, row: &Row) {
        let mut connection = self.connection().await;
        query_file!(
            "queries/test_forget_completion.sql",
            row.owner,
            row.network,
            row.id
        )
        .execute(&mut *connection)
        .await
        .unwrap();
        query_file!("queries/test_forget.sql", row.owner, row.network, row.id)
            .execute(&mut *connection)
            .await
            .unwrap();
    }

    #[cfg(any(test, feature = "integration-tests"))]
    pub async fn damage_result_for_test(&self, row: &Row) {
        query_file!("queries/test_damage.sql", row.owner, row.network, row.id)
            .execute(&mut *self.connection().await)
            .await
            .unwrap();
    }

    pub(super) async fn close(mut self) -> Result<()> {
        if let Some(connection) = self.connection.take() {
            connection.into_inner().close().await?;
        }
        Ok(())
    }

    #[cfg(test)]
    #[expect(clippy::disallowed_methods, reason = "SQLx cannot type this pragma")]
    pub async fn synchronous_for_test(&self) -> i64 {
        let query = sqlx::query_scalar("PRAGMA synchronous");
        query
            .fetch_one(&mut *self.connection().await)
            .await
            .unwrap()
    }
}

/// Empty the log, or report the reader that prevents it.
async fn truncate_wal(connection: &mut SqliteConnection) -> Result<()> {
    type WalCounter = i64;
    let status = query_file!("queries/truncate.sql")
        .fetch_one(connection)
        .await?;
    if status.busy == Some(0) {
        Ok(())
    } else {
        Err(PurchaseError::Busy)
    }
}

/// Which of an owner's operations a passive lookup wants.
#[derive(Clone, Copy)]
enum Query<'a> {
    /// The purchases of a job on one network.
    Job(&'a str, &'a Job),
    /// Every operation under this ID. A grant names its own network.
    Id(OperationId),
}

async fn completion(connection: &mut SqliteConnection, row: &Row) -> Result<Option<Completion>> {
    Ok(query_file_as!(
        Completion,
        "queries/completion.sql",
        row.owner,
        row.network,
        row.id
    )
    .fetch_optional(connection)
    .await?)
}

/// A normal read-only SQLite connection can still create a shared WAL index
/// or dirty its reader marks. Apply committed WAL frames in memory instead.
/// A concurrent commit or checkpoint invalidates this optimistic snapshot.
async fn snapshot(
    clock: &impl Clock,
    path: &Path,
    owner: &[u8],
    query: Query<'_>,
) -> Result<Vec<(Row, Option<Completion>)>> {
    let stamp = |file: &Path| {
        let meta = match file.symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            result => result?,
        };
        if !meta.is_file() {
            return Err(PurchaseError::Identity);
        }
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt as _;
            (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec())
        };
        #[cfg(not(unix))]
        let identity = meta.created().ok();
        Ok(Some((identity, meta.modified()?, meta.len())))
    };
    let log = path.with_extension("sqlite-wal");
    let index = crate::wal::Index::hold(path)?;
    let version = || Ok::<_, PurchaseError>((stamp(path)?, stamp(&log)?, index.headers()?));
    // A live writer changes the log before its index. Give it time to publish
    // before calling a disagreement damage.
    let mut tries = 10;
    loop {
        tries -= 1;
        let before = version()?;
        let rows = async {
            let options = SqliteConnectOptions::new()
                .filename(path)
                .read_only(true)
                .immutable(true);
            let mut connection = SqliteConnection::connect_with(&options).await?;
            let wal = before.1.map(|_| log.as_path());
            let headers = before.2.as_deref();
            crate::wal::apply(&mut connection, wal, headers).await?;
            // A crash before the first schema commit left no operations. Its
            // next writer installs the schema.
            match baseline(&mut connection, &sqlx::migrate!()).await? {
                Baseline::Installed if crate::wal::unsized_index(headers) => {
                    let damaged = "the log index is damaged";
                    return Err(
                        std::io::Error::new(std::io::ErrorKind::InvalidData, damaged).into(),
                    );
                }
                Baseline::Installed => {}
                Baseline::Empty => {
                    connection.close().await?;
                    return Ok(Vec::new());
                }
                Baseline::Foreign => return Err(PurchaseError::Incompatible(path.to_owned())),
            }
            let rows = match query {
                Query::Job(network, job) => purchases(&mut connection, owner, network, job).await?,
                Query::Id(id) => {
                    let id = id.0.as_slice();
                    let (network, job) = (None::<&str>, None::<&[u8]>);
                    query_file_as!(Row, "queries/operation.sql", owner, network, id, job)
                        .fetch_all(&mut connection)
                        .await?
                }
            };
            let mut found = Vec::with_capacity(rows.len());
            for row in rows {
                let completion = completion(&mut connection, &row).await?;
                found.push((row, completion));
            }
            connection.close().await?;
            Ok(found)
        }
        .await;
        let stable = version()? == before;
        if stable && (rows.is_ok() || tries == 0) {
            return rows;
        }
        if tries == 0 {
            return Err(PurchaseError::Busy);
        }
        clock.sleep(SNAPSHOT_RETRY).await;
    }
}

async fn purchases(
    connection: &mut SqliteConnection,
    owner: &[u8],
    network: &str,
    job: &Job,
) -> Result<Vec<Row>> {
    let job = job.digest();
    let job = job.as_bytes().as_slice();
    let id = None::<&[u8]>;
    Ok(
        query_file_as!(Row, "queries/operation.sql", owner, network, id, job)
            .fetch_all(connection)
            .await?,
    )
}

// A failed commit leaves the outcome uncertain, even for SQLITE_BUSY.
async fn commit(transaction: sqlx::Transaction<'_, sqlx::Sqlite>) -> Result<()> {
    commit_watched(transaction)
        .await
        .map_err(PurchaseError::Commit)
}

/// Insert `row` unless its ID or selector is taken.
async fn reserve(connection: &mut SqliteConnection, row: &Row) -> Result<bool> {
    let inserted = query_file!(
        "queries/reserve.sql",
        row.id,
        row.revision,
        row.owner,
        row.network,
        row.provider,
        row.selector,
        row.input,
        row.retain,
        row.job,
        row.price,
        row.seed,
        row.resource,
        row.grant_id,
        row.holder,
        row.generation,
        row.bound,
        row.funding,
        row.channel,
        row.setup,
        row.nonce,
        row.request,
        row.authorization,
        row.work,
        row.disposition,
        row.payment_pending
    )
    .execute(connection)
    .await?;
    Ok(inserted.rows_affected() == 1)
}

async fn complete(
    connection: &mut SqliteConnection,
    row: &Row,
    completion: &Completion,
    result: Option<&[u8]>,
) -> Result<()> {
    if completion.available != result.is_some() || (result.is_some() && row.retain == 0) {
        return Err(PurchaseError::Identity);
    }
    query_file!(
        "queries/complete.sql",
        row.owner,
        row.network,
        row.id,
        completion.output,
        completion.transcript,
        completion.provider_key,
        completion.finished,
        completion.reported,
        result
    )
    .execute(connection)
    .await?;
    Ok(())
}

/// Wait for the lock beside `path` without stalling its holder, which may share
/// this thread. An abandoned wait takes nothing and leaves no thread behind.
pub async fn exclusive(path: &Path) -> std::io::Result<Ownership> {
    use std::sync::mpsc::{RecvTimeoutError::Disconnected, channel};
    const RETRY: std::time::Duration = std::time::Duration::from_millis(5);
    let lock = Ownership(hellas_private::open_lock_beside(path)?);
    // Dropping this future drops the sender, which ends the wait.
    let (_waiting, abandoned) = channel::<()>();
    let wait = move || loop {
        match lock.0.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => {}
            taken => return Ok(taken.map(|()| lock)?),
        }
        if abandoned.recv_timeout(RETRY) == Err(Disconnected) {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
    };
    tokio::task::spawn_blocking(wait)
        .await
        .map_err(std::io::Error::other)?
}

/// An OS lock says only that a writer is alive. It holds no facts.
pub struct Ownership(std::fs::File);

impl Drop for Ownership {
    fn drop(&mut self) {
        // A concurrently forked child can retain the open file description
        // after this one closes, so release the lock itself.
        let _ = self.0.unlock();
    }
}

/// The single writer of one operation.
pub(crate) struct Operation {
    row: Row,
    catalog: Catalog,
    _lock: Ownership,
}

impl Operation {
    pub fn directory(&self) -> &StoreLocation {
        &self.catalog.directory
    }

    pub fn row(&self) -> &Row {
        &self.row
    }

    pub async fn completion(&self) -> Result<Option<Completion>> {
        self.catalog.completion(&self.row).await
    }

    pub async fn result(&self) -> Result<Option<Vec<u8>>> {
        self.catalog.result(&self.row).await
    }

    #[cfg(test)]
    pub(super) async fn pause_next_commit(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        self.catalog.pause_next_commit().await
    }

    pub async fn bind_target(&mut self, network: &str, provider: ProviderAddress) -> Result<bool> {
        self.bind_funding(network, provider, None).await
    }

    /// Fence the provider and wallet reservation in the same catalog revision.
    /// A retained attachment does not replace a split already bound to this ID.
    pub async fn bind_funding(
        &mut self,
        network: &str,
        provider: ProviderAddress,
        funding: Option<[u8; 16]>,
    ) -> Result<bool> {
        if network != self.row.network || provider != self.row.provider()? {
            return Err(PurchaseError::Identity);
        }
        if self.row.bound != 0 {
            if funding.is_some() && self.row.funding()? != funding {
                return Err(PurchaseError::Identity);
            }
            return Ok(false);
        }
        let mut row = self.row.clone();
        row.bound = 1;
        row.funding = funding.map(Vec::from);
        self.commit(row, Change::None).await?;
        Ok(true)
    }

    pub async fn change(&mut self, change: Change<'_>) -> Result<()> {
        self.commit(self.row.clone(), change).await
    }

    /// Record that `handed` was delivered. This changes no other fact, and
    /// refuses a result that replaced the one its reader was given.
    pub async fn report(&self, handed: &Completion) -> Result<()> {
        let row = &self.row;
        let mut connection = self.catalog.connection().await;
        let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
        let reported = query_file!(
            "queries/report.sql",
            row.owner,
            row.network,
            row.id,
            handed.output,
            handed.transcript,
            row.revision,
            row.work
        )
        .execute(&mut *transaction)
        .await?;
        if reported.rows_affected() != 1 {
            return Err(PurchaseError::Stale);
        }
        commit(transaction).await
    }

    /// Commit the facts in `row` with a completion change, only if this handle
    /// has seen the latest revision.
    pub async fn commit(&mut self, mut row: Row, change: Change<'_>) -> Result<()> {
        if !self.row.same_terms(&row)
            || self.row.retain != row.retain
            || (self.row.bound != 0 && (row.bound == 0 || self.row.funding != row.funding))
        {
            return Err(PurchaseError::Identity);
        }
        let mut connection = self.catalog.connection().await;
        let mut transaction = connection.begin_with("BEGIN IMMEDIATE").await?;
        let saved = query_file!(
            "queries/save.sql",
            row.generation,
            row.bound,
            row.funding,
            row.channel,
            row.setup,
            row.nonce,
            row.request,
            row.authorization,
            row.work,
            row.disposition,
            row.payment_pending,
            row.owner,
            row.network,
            row.id,
            row.revision
        )
        .execute(&mut *transaction)
        .await?;
        if saved.rows_affected() != 1 {
            return Err(PurchaseError::Stale);
        }
        let purged = matches!(change, Change::Purge);
        match change {
            Change::None => {}
            Change::Complete(completion, result) => {
                complete(&mut transaction, &row, completion, result).await?;
            }
            Change::Purge => {
                query_file!("queries/purge.sql", row.owner, row.network, row.id)
                    .execute(&mut *transaction)
                    .await?;
            }
        }
        commit(transaction).await?;
        row.revision += 1;
        self.row = row;
        if purged {
            // The log still holds the page images. If a reader prevents
            // truncation, the caller must purge again.
            truncate_wal(&mut connection).await?;
        }
        Ok(())
    }
}
