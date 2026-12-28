//! The authority owns a single SQLite writer. A grant decision changes only
//! affected facts, with one compare-and-swap on the owner's revision.
use super::db::{self, ADMISSION_LIMIT, CAPACITY, Database, Owner, uint};
use super::{
    GrantJobAuthorizationV1, NodeStoreError, State,
    store::{decode, encode},
};
use crate::model::grant::budget::{Meter, Window};
use crate::model::grant::records::GrantError;
use hellas_auth::authority::AuthorityId;
use hellas_channel::model::work::PrivateRecord;
use hellas_channel::work_store::StorageError;
use hellas_kernel::NetworkId;
use hellas_private::StoreLocation;
use sqlx::{Connection, SqliteConnection};

mod read;
mod write;

const FORMAT: i64 = 1;
// Leave room for the SQLite page cache to flush at commit, including the
// WAL record headers. Outstanding duties can use the entire reserve.
const WAL_LIMIT: u64 = CAPACITY - 4 * 1024 * 1024;

pub(super) struct ProviderDb {
    pub(super) inner: Database,
    pub(super) revision: u64,
}

impl ProviderDb {
    pub(super) async fn initialize(
        directory: &StoreLocation,
        state: &State,
    ) -> Result<(), NodeStoreError> {
        state.validate()?;
        let mut db = Self {
            inner: Database::open(directory, Owner::Provider, true).await?,
            revision: 0,
        };
        let result = db.commit(None, state, true).await;
        db.inner.close().await;
        result
    }

    pub(super) async fn open(
        directory: &StoreLocation,
        network: NetworkId,
        authority: AuthorityId,
    ) -> Result<(Self, State), NodeStoreError> {
        let mut inner = Database::open(directory, Owner::Provider, false).await?;
        let (revision, state) = read::load(inner.connection()?, network, authority).await?;
        Ok((Self { inner, revision }, state))
    }

    pub(super) async fn inspect(
        directory: &StoreLocation,
        network: NetworkId,
        authority: AuthorityId,
    ) -> Result<State, NodeStoreError> {
        let mut connection = Database::inspect(directory, Owner::Provider).await?;
        let result = read::load(&mut connection, network, authority).await;
        connection.close().await?;
        result.map(|(_, state)| state)
    }

    #[cfg(test)]
    pub(super) async fn assert_persisted(&mut self, state: &State) -> Result<(), NodeStoreError> {
        let (revision, stored) = read::load(
            self.inner.connection()?,
            state.network(),
            state.authority().authority(),
        )
        .await?;
        assert_eq!(revision, self.revision);
        assert_eq!(&stored, state);
        Ok(())
    }

    pub(super) async fn commit(
        &mut self,
        prior: Option<&State>,
        next: &State,
        new_obligation: bool,
    ) -> Result<(), NodeStoreError> {
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(StorageError::GenerationExhausted)?;
        self.inner.ensure_headroom(new_obligation).await?;
        let path = self.inner.path_ref().to_owned();
        let mut tx = self.inner.begin().await?;
        let result = write::save(&mut tx, prior, next, revision).await;
        if let Err(error) = result {
            if matches!(error, NodeStoreError::Grant(GrantError::StateCapacity)) {
                tx.rollback().await?;
            }
            return Err(error);
        }
        // Charge the transaction's actual pages, including B-tree splits.
        // Pruning makes free pages reusable even if the file did not shrink.
        let allocated = db::allocated(&mut tx).await?;
        let live = if new_obligation && allocated > ADMISSION_LIMIT {
            sqlx::query_file_scalar!("queries/provider_usage.sql")
                .fetch_one(&mut *tx)
                .await? as u64
        } else {
            allocated
        };
        // A bulk change can overwrite existing pages, causing WAL spill
        // without increasing the page count. Charge that physical cost too.
        if allocated > CAPACITY
            || (new_obligation
                && (live > ADMISSION_LIMIT || Database::physical(&path)? > WAL_LIMIT))
        {
            tx.rollback().await?;
            return Err(GrantError::StateCapacity.into());
        }
        tx.commit().await?;
        self.revision = revision;
        #[cfg(feature = "test-support")]
        if prior.is_some_and(|prior| next.ledger.holds().count() > prior.ledger.holds().count()) {
            db::after_commit(self.inner.path_ref(), "Accepted").await;
        }
        Ok(())
    }
}

type Usage = [[u64; Window::CALENDAR.len()]; Meter::ALL.len()];
fn counts(state: &State) -> [i64; 7] {
    [
        state.ledger.nodes().count() as i64,
        state.catalogue.len() as i64,
        state.grants.len() as i64,
        state.history.len() as i64,
        state.channels.len() as i64,
        state.admissions.len() as i64,
        state.ledger.holds().count() as i64,
    ]
}

/// An external read transaction can pin a WAL even when the owner is the
/// only writer. Rejection must leave the writer usable once the pin clears.
#[cfg(test)]
#[tokio::test]
async fn pinned_provider_wal_refuses_new_obligations_until_checkpoint() {
    use crate::test_support::setup;
    use hellas_auth::{assert_err, authority::UnixMillis};
    let directory = tempfile::tempdir().unwrap();
    let location = StoreLocation::for_test(directory.path());
    let (mut store, _) = setup(directory.path()).await;
    store.close().await;
    let state = store.state();
    let (mut db, _) = ProviderDb::open(&location, state.network(), state.authority().authority())
        .await
        .unwrap();
    db.inner.truncate().await.unwrap();
    let mut conn = Database::inspect(&location, Owner::Provider).await.unwrap();
    let mut reader = conn.begin().await.unwrap();
    sqlx::query_file!("queries/provider_meta.sql")
        .fetch_one(&mut *reader)
        .await
        .unwrap();
    // Leave room for the B-tree and its overflow pages. With a pinned
    // reader the WAL headers alone cross the physical admission boundary.
    let fill = ADMISSION_LIMIT - db.inner.bytes().unwrap() - 128 * 1024;
    sqlx::query_file!(
        "queries/provider_test_fill.sql",
        i64::try_from(fill).unwrap()
    )
    .execute(db.inner.connection().unwrap())
    .await
    .unwrap();
    assert!(db::allocated(db.inner.connection().unwrap()).await.unwrap() < ADMISSION_LIMIT);
    assert!(db.inner.bytes().unwrap() > ADMISSION_LIMIT);
    let next = state.at(UnixMillis(1001));
    assert_err!(
        db.commit(Some(state), &next, true).await,
        NodeStoreError::Grant(GrantError::StateCapacity)
    );
    reader.commit().await.unwrap();
    db.assert_persisted(state).await.unwrap();
    db.commit(Some(state), &next, true).await.unwrap();
    db.assert_persisted(&next).await.unwrap();
}
