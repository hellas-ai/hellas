//! Openings as rows of the home database.
use super::*;
use crate::work_open::SetupQuery;
use hellas_kernel::Secp256k1Signer;
use hellas_private::FileLock;
use hellas_storage::{Transaction as _, home::HomeDatabase};
use hellas_store::content::DiskStore;
use hellas_wire::peers::PeerId;
use sqlx::{SqliteConnection, query_file, query_file_as, query_file_scalar};
use std::sync::Arc;

/// The openings of one side on one chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setups {
    database: HomeDatabase,
    chain: [u8; 32],
    side: Side,
}

/// What an endpoint drives an opening, and then its channel, with.
#[derive(Clone, Debug)]
pub struct SetupResources {
    pub signer: Secp256k1Signer,
    /// Where the channel keeps its jobs' data.
    pub content: DiskStore,
}

impl Setups {
    /// `chain` is the state key of the chain's profile.
    #[must_use]
    pub const fn new(database: HomeDatabase, chain: [u8; 32], side: Side) -> Self {
        Self {
            database,
            chain,
            side,
        }
    }

    const fn side_name(side: Side) -> &'static str {
        match side {
            Side::A => "client",
            Side::B => "provider",
        }
    }

    pub(in crate::work_store) const fn side(&self) -> Side {
        self.side
    }

    pub(crate) const fn database(&self) -> &HomeDatabase {
        &self.database
    }

    pub(super) fn chain(&self) -> &[u8] {
        &self.chain
    }

    /// The key of everything this side keeps of the channel `id` opens.
    pub(crate) fn key<'a>(&'a self, id: &'a SetupId) -> (&'a [u8], &'static str, &'a [u8]) {
        (&self.chain, Self::side_name(self.side), id.as_bytes())
    }

    /// Provider openings need only their chain's state key to restore content.
    pub async fn provider_chains(database: &HomeDatabase) -> Result<Vec<Self>, WorkStoreError> {
        let mut tx = database.write().await?;
        let side = Self::side_name(Side::B);
        query_file_scalar!("queries/paid_provider_chains.sql", side)
            .fetch_all(tx.connection())
            .await?
            .into_iter()
            .map(|chain| Ok(Self::new(database.clone(), array(chain)?, Side::B)))
            .collect()
    }

    /// One profile per chain with buyer openings.
    pub async fn profiles(database: &HomeDatabase) -> Result<Vec<String>, WorkStoreError> {
        // An opening can still be committing after its caller gave up.
        let mut tx = database.write().await?;
        let side = Self::side_name(Side::A);
        Ok(query_file_scalar!("queries/paid_chains.sql", side)
            .fetch_all(tx.connection())
            .await?)
    }

    /// Remember the current routes and trust when a configuration takes effect.
    pub async fn update_profile(
        database: &HomeDatabase,
        chain: [u8; 32],
        profile: &str,
    ) -> Result<(), WorkStoreError> {
        let chain = chain.as_slice();
        let mut tx = database.write().await?;
        query_file!("queries/paid_chain_update.sql", chain, profile)
            .execute(tx.connection())
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Every opening, whoever drives it.
    pub async fn all(&self) -> Result<Vec<SetupState>, WorkStoreError> {
        // A write transaction waits for a save its caller gave up on.
        let mut tx = self.database.write().await?;
        let (chain, side) = (self.chain.as_slice(), Self::side_name(self.side));
        query_file_as!(Row, "queries/paid_setups.sql", chain, side)
            .fetch_all(tx.connection())
            .await?
            .into_iter()
            .map(|row| Ok(row.state(self.side)?))
            .collect()
    }

    /// The highest block at which one of these channels was first seen live, or
    /// zero. A chain read below it can show coins that a channel has spent.
    pub async fn last_opened(&self) -> Result<u64, WorkStoreError> {
        let Some(mut db) = self.database.read().await? else {
            return Ok(0);
        };
        let (chain, side) = (self.chain.as_slice(), Self::side_name(self.side));
        let height = query_file_scalar!("queries/paid_setup_last_opened.sql", chain, side)
            .fetch_one(&mut *db)
            .await?;
        Ok(height.map_or(0, i64::cast_unsigned))
    }

    pub async fn get(&self, id: SetupId) -> Result<Option<SetupState>, WorkStoreError> {
        match self.database.read().await? {
            Some(mut db) => self.load(&mut db, id).await,
            None => Ok(None),
        }
    }

    /// Claims the opening an offer begins. A new one is saved with what the
    /// client adds to it: its signature, and the coins it spends.
    pub async fn create(
        &self,
        peer: PeerId,
        offer: SignedPaidOffer,
        resources: SetupResources,
    ) -> Result<(SetupDriver, SetupState), WorkStoreError> {
        let mut state = SetupState::new(self.side, peer, offer)?;
        if self.side == Side::A {
            state.sign(&resources.signer)?;
        }
        let lease = self.lease("setup", state.setup_id())?;
        let mut tx = self.database.write().await?;
        let state = match self.load(tx.connection(), state.setup_id()).await? {
            None => {
                self.save(tx.connection(), &state).await?;
                if self.side == Side::A {
                    self.spend(tx.connection(), &state).await?;
                }
                tx.commit().await?;
                state
            }
            Some(held) if held.expired() => return Err(SetupStateError::Expired.into()),
            Some(held) if held.peer() == peer && held.offer() == state.offer() => held,
            Some(_) => return Err(SetupStateError::OtherOffer.into()),
        };
        Ok((self.driver(lease, &state, resources), state))
    }

    /// Claims an opening, and reads it once no other process can change it.
    pub async fn open(
        &self,
        id: SetupId,
        resources: SetupResources,
    ) -> Result<(SetupDriver, SetupState), WorkStoreError> {
        let lease = self.lease("setup", id)?;
        // A write transaction waits for a commit the last holder left in
        // flight. A snapshot could miss it.
        let mut tx = self.database.write().await?;
        let state = self.load(tx.connection(), id).await?;
        let state = state.ok_or(SetupStateError::Missing)?;
        Ok((self.driver(lease, &state, resources), state))
    }

    pub(in crate::work_store) fn lease(
        &self,
        what: &str,
        id: SetupId,
    ) -> Result<FileLock, WorkStoreError> {
        Ok(self.database.lease(&format!(
            "{what}-{}-{}-{}",
            Self::side_name(self.side),
            hex::encode(self.chain),
            hex::encode(id.as_bytes())
        ))?)
    }

    fn driver(&self, lease: FileLock, state: &SetupState, with: SetupResources) -> SetupDriver {
        SetupDriver(Arc::new(Claim {
            setups: self.clone(),
            peer: state.peer(),
            query: state.query(),
            resources: with,
            _lease: lease,
        }))
    }

    pub(super) async fn load(
        &self,
        db: &mut SqliteConnection,
        id: SetupId,
    ) -> Result<Option<SetupState>, WorkStoreError> {
        let (chain, side, id) = self.key(&id);
        let row = query_file_as!(Row, "queries/paid_setup.sql", chain, side, id)
            .fetch_optional(db)
            .await?;
        Ok(row.map(|row| row.state(self.side)).transpose()?)
    }

    async fn save(
        &self,
        db: &mut SqliteConnection,
        state: &SetupState,
    ) -> Result<(), WorkStoreError> {
        let (id, peer) = (state.setup_id(), state.peer());
        let ((chain, side, id), peer) = (self.key(&id), peer.as_bytes().as_slice());
        let offer = state.offer().encode().map_err(SetupStateError::from)?;
        let bundle = state.bundle().encode();
        let origin = state.origin();
        let height = origin.map(|origin| origin.height.cast_signed());
        let payload = origin.as_ref().map(|origin| origin.payload.as_slice());
        let expired = state.expired();
        query_file!(
            "queries/paid_setup_save.sql",
            chain,
            side,
            id,
            peer,
            offer,
            bundle,
            height,
            payload,
            expired
        )
        .execute(db)
        .await?;
        Ok(())
    }
}

struct Row {
    peer: Vec<u8>,
    offer: Vec<u8>,
    bundle: Vec<u8>,
    origin_height: Option<i64>,
    origin_payload: Option<Vec<u8>>,
    expired: bool,
}

impl Row {
    fn state(self, side: Side) -> Result<SetupState, SetupStateError> {
        let bundle = ChannelSetup::decode(&self.bundle)?;
        let stage = match self.origin_height.zip(self.origin_payload) {
            Some((height, payload)) => SetupStage::Complete(SetupOrigin {
                edge: bundle.edge(),
                height: height.cast_unsigned(),
                payload: array(payload)?,
            }),
            None if self.expired => SetupStage::Expired,
            None => SetupStage::Opening,
        };
        let offer = decode_dag_cbor(&self.offer).map_err(|_| SetupStateError::Malformed)?;
        let peer = PeerId::from_bytes(array(self.peer)?);
        SetupState::restore(side, peer, offer, bundle, stage)
    }
}

pub(super) fn array<const N: usize>(stored: Vec<u8>) -> Result<[u8; N], SetupStateError> {
    stored.try_into().map_err(|_| SetupStateError::Malformed)
}

/// One opening, claimed by the endpoint that drives it. Clones share the
/// claim: the peer is answered while the chain is watched.
#[derive(Clone, Debug)]
pub struct SetupDriver(Arc<Claim>);

#[derive(Debug)]
struct Claim {
    setups: Setups,
    peer: PeerId,
    query: SetupQuery,
    resources: SetupResources,
    _lease: FileLock,
}

impl SetupDriver {
    #[must_use]
    pub fn setup_id(&self) -> SetupId {
        self.0.query.edge.into()
    }

    /// The other side's transport key.
    #[must_use]
    pub fn peer(&self) -> PeerId {
        self.0.peer
    }

    /// What a read must answer to drive this opening.
    #[must_use]
    pub fn query(&self) -> &SetupQuery {
        &self.0.query
    }

    pub(crate) fn setups(&self) -> &Setups {
        &self.0.setups
    }

    pub(crate) fn resources(&self) -> &SetupResources {
        &self.0.resources
    }

    pub async fn state(&self) -> Result<SetupState, WorkStoreError> {
        let state = self.0.setups.get(self.setup_id()).await?;
        Ok(state.ok_or(SetupStateError::Missing)?)
    }

    /// Takes one step on the opening as the database holds it, and saves the
    /// step before returning. The caller may act on it only then.
    pub(crate) async fn step<T: Send>(
        &self,
        step: impl FnOnce(&mut SetupState) -> Result<T, SetupStateError> + Send,
    ) -> Result<(SetupState, T), WorkStoreError> {
        let setups = &self.0.setups;
        let mut tx = setups.database.write().await?;
        let held = setups.load(tx.connection(), self.setup_id()).await?;
        let held = held.ok_or(SetupStateError::Missing)?;
        let mut next = held.clone();
        let taken = step(&mut next)?;
        if next != held {
            setups.save(tx.connection(), &next).await?;
            tx.commit().await?;
        }
        Ok((next, taken))
    }
}
