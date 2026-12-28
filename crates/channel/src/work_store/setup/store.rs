use super::*;
use crate::model::work::PaidChannel;
use crate::work_store::decision;
use crate::work_store::facts::{DATABASE, Facts, uint};
use hellas_private::StoreLocation;
use sqlx::{Connection, SqliteConnection, query_file};

/// Exclusive owner of one setup. Each signature becomes visible only after the
/// revision, any armed descriptor and the new facts have committed together.
#[derive(Debug)]
pub struct SetupStore {
    root: StoreLocation,
    facts: Facts,
    generation: u64,
    state: Box<SetupState>,
    content: Option<hellas_store::content::DiskStore>,
}

impl SetupStore {
    pub async fn close(&mut self) {
        self.facts.close().await;
    }

    pub(crate) fn check_authority(&self) -> Result<(), WorkStoreError> {
        Ok(self.facts.check_authority()?)
    }

    pub async fn into_state(mut self) -> SetupState {
        self.close().await;
        *self.state
    }

    pub async fn open<V: SigVerifier>(
        root: &StoreLocation,
        network: NetworkId,
        setup_id: impl Into<SetupId>,
        side: Side,
        verifier: &V,
    ) -> Result<Self, WorkStoreError> {
        Self::open_inner(root, network, setup_id.into(), side, verifier, true).await
    }

    /// Refuse missing state without initializing a replacement setup.
    pub async fn open_existing<V: SigVerifier>(
        root: &StoreLocation,
        network: NetworkId,
        setup_id: impl Into<SetupId>,
        side: Side,
        verifier: &V,
    ) -> Result<Self, WorkStoreError> {
        Self::open_inner(root, network, setup_id.into(), side, verifier, false).await
    }

    // Keep SQL projections out of the futures held by funding and observation loops.
    fn open_inner<'a, V: SigVerifier>(
        root: &'a StoreLocation,
        network: NetworkId,
        setup_id: SetupId,
        side: Side,
        verifier: &'a V,
        create: bool,
    ) -> impl std::future::Future<Output = Result<Self, WorkStoreError>> + 'a {
        Box::pin(async move {
            let stem = format!("setup-{}", hex(setup_key(network, setup_id).as_bytes()));
            let mut facts = Facts::open(root, &stem, create).await?;
            let (state, generation) =
                match read(facts.connection()?, network, setup_id, side, verifier).await? {
                    Some(held) => held,
                    None if create => {
                        let mut tx = facts.begin().await?;
                        initialize(&mut tx, network, setup_id, side, None).await?;
                        tx.commit().await?;
                        (SetupState::new(network, setup_id, side), 0)
                    }
                    None => {
                        return Err(StorageError::Missing {
                            directory: root.to_path_buf(),
                        }
                        .into());
                    }
                };
            #[cfg(test)]
            crate::work_store::crash::pause("cold-open");
            Ok(Self {
                root: root.clone(),
                facts,
                generation,
                state: Box::new(state),
                content: None,
            })
        })
    }

    /// Conditional write counter, independent of the signed setup revision.
    pub const fn revision(&self) -> u64 {
        self.generation
    }

    pub fn set_content_store(&mut self, content: hellas_store::content::DiskStore) {
        self.content = Some(content);
    }

    pub(crate) fn content_store(&self) -> Result<hellas_store::content::DiskStore, WorkStoreError> {
        self.content
            .clone()
            .ok_or_else(|| hellas_store::content::Error::Missing.into())
    }

    /// Returns what the handshake has durably reached.
    #[must_use]
    pub const fn state(&self) -> &SetupState {
        &self.state
    }

    /// Root of the local setup and paid books.
    #[must_use]
    pub fn root(&self) -> &StoreLocation {
        &self.root
    }

    /// Which endpoint owns this setup.
    #[must_use]
    pub const fn side(&self) -> Side {
        self.state.side
    }

    /// Validate against the held facts, commit, and only then publish.
    pub fn commit<'a, V: SigVerifier>(
        &'a mut self,
        record: SetupRecord,
        verifier: &V,
    ) -> impl std::future::Future<Output = Result<&'a SetupState, WorkStoreError>> {
        Box::pin(async move {
            self.check_authority()?;
            if let Some(next) = decision::apply_setup(&self.state, &record, verifier)? {
                self.save(&next).await?;
                self.state = next;
            }
            Ok(self.state())
        })
    }

    async fn save(&mut self, state: &SetupState) -> Result<(), WorkStoreError> {
        let network = state.network.as_str();
        let id = state.setup_id.as_bytes().as_slice();
        let side = state.side as i64;
        let previous = self.generation.to_be_bytes();
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(StorageError::GenerationExhausted)?;
        let version = generation.to_be_bytes();
        let revision = state.revision().map(i64::from);
        let predecessor = self.state.revision().map(i64::from);
        let peer = state.offer().map(|(key, _)| key.as_slice());
        let offer = state
            .offer()
            .map(|(_, offer)| offer.encode())
            .transpose()
            .map_err(|_| SetupStateError::Malformed)?;
        let channel = state
            .close_descriptor()
            .map(|d| d.channel().id().into_bytes());
        let descriptor = state
            .close_descriptor()
            .map(WorkChannelDescriptor::encode)
            .transpose()
            .map_err(SetupStateError::from)?;
        let pending = i64::from(state.open_submission_pending);
        let observed = state.observed_height.map(u64::to_be_bytes);
        let finalized = i64::from(state.open_finalized);
        let height = state.origin.map(|o| o.height.to_be_bytes());
        let payload = state.origin.map(|o| o.payload);
        let end = state.end.map(|e| i64::from(end_to_code(e)));
        let mut tx = self.facts.begin().await?;
        if revision != predecessor {
            query_file!(
                "queries/setup_extend.sql",
                network,
                id,
                revision,
                predecessor,
                state.bundle_bytes
            )
            .execute(&mut *tx)
            .await?;
        }
        let saved = query_file!(
            "queries/setup_save.sql",
            version.as_slice(),
            revision,
            peer,
            offer,
            channel.as_ref().map(|x| x.as_slice()),
            descriptor,
            pending,
            observed.as_ref().map(|x| x.as_slice()),
            finalized,
            height.as_ref().map(|x| x.as_slice()),
            payload.as_ref().map(|x| x.as_slice()),
            end,
            network,
            id,
            side,
            previous.as_slice()
        )
        .execute(&mut *tx)
        .await?;
        if saved.rows_affected() != 1 {
            return Err(StorageError::Poisoned.into());
        }
        tx.commit().await?;
        self.generation = generation;
        Ok(())
    }
}

async fn initialize(
    db: &mut SqliteConnection,
    network: NetworkId,
    setup: SetupId,
    side: Side,
    channel: Option<&[u8]>,
) -> Result<(), WorkStoreError> {
    let network = network.as_str();
    let id = setup.as_bytes().as_slice();
    let side = side as i64;
    let generation = 0_u64.to_be_bytes();
    query_file!(
        "queries/setup_create.sql",
        network,
        id,
        side,
        generation.as_slice(),
        channel
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Read the current header and its signed evidence in one snapshot. A revision
/// extends every earlier signature, so checking the tip authenticates the chain.
async fn read<V: SigVerifier>(
    db: &mut SqliteConnection,
    network: NetworkId,
    setup_id: SetupId,
    side: Side,
    verifier: &V,
) -> Result<Option<(SetupState, u64)>, WorkStoreError> {
    use SetupStateError::Malformed;
    let name = network.as_str();
    let id = setup_id.as_bytes().as_slice();
    let mut tx = db.begin().await?;
    let Some(row) = query_file!("queries/setup_read.sql", name, id)
        .fetch_optional(&mut *tx)
        .await?
    else {
        if query_file!("queries/setup_orphans.sql", name, id)
            .fetch_optional(&mut *tx)
            .await?
            .is_some()
        {
            return Err(StorageError::Invalid.into());
        }
        return Ok(None);
    };
    if row.side != side as i64 {
        return Err(SetupStateError::WrongRole {
            step: "loading setup",
        }
        .into());
    }
    let revisions = query_file!("queries/setup_revisions.sql", name, id)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    let generation = uint(&row.generation)?;
    let mut state = SetupState::new(network, setup_id, side);
    for signed in revisions {
        let bundle = ChannelSetup::decode(&signed.bundle).map_err(SetupStateError::from)?;
        if i64::from(bundle.revision()) != signed.revision
            || state.revision().map(i64::from) != signed.predecessor
        {
            return Err(Malformed.into());
        }
        if let Some(previous) = state.bundle() {
            bundle
                .check_extends(previous)
                .map_err(SetupStateError::from)?;
        }
        state.bundle = Some(bundle);
        state.bundle_bytes = signed.bundle;
    }
    if state.revision().map(i64::from) != row.revision {
        return Err(Malformed.into());
    }
    state.offer = match (row.peer, row.offer) {
        (None, None) => None,
        (Some(peer), Some(offer)) => Some((
            peer.try_into().map_err(|_| Malformed)?,
            crate::model::offer::SignedPaidOffer::decode(&offer).map_err(|_| Malformed)?,
        )),
        _ => return Err(Malformed.into()),
    };
    state.close_descriptor = row
        .descriptor
        .as_deref()
        .map(WorkChannelDescriptor::decode)
        .transpose()
        .map_err(SetupStateError::from)?;
    if state
        .close_descriptor()
        .map(|d| d.channel().id().into_bytes().to_vec())
        != row.channel_id
    {
        return Err(SetupStateError::DescriptorMismatch.into());
    }
    state.open_submission_pending = row.open_pending != 0;
    state.observed_height = row.observed_height.as_deref().map(uint).transpose()?;
    state.open_finalized = row.finalized != 0;
    state.origin = match (row.origin_height, row.origin_payload) {
        (None, None) => None,
        (Some(height), Some(payload)) => Some(SetupOrigin {
            edge: state.edge().ok_or(Malformed)?,
            height: uint(&height)?,
            payload: payload.try_into().map_err(|_| Malformed)?,
        }),
        _ => return Err(Malformed.into()),
    };
    state.end = row
        .end_code
        .map(|code| {
            u8::try_from(code)
                .ok()
                .and_then(end_from_code)
                .ok_or(Malformed)
        })
        .transpose()?;
    if generation == 0 && state != SetupState::new(network, setup_id, side) {
        return Err(Malformed.into());
    }
    state.verify(verifier)?;
    Ok(Some((state, generation)))
}

/// Match the immutable channel and side with the setup that armed them.
pub(in crate::work_store) async fn read_binding<V: SigVerifier>(
    db: &mut SqliteConnection,
    channel: &PaidChannel,
    side: Side,
    verifier: &V,
) -> Result<Option<SetupState>, WorkStoreError> {
    let Some((state, _)) =
        read(db, channel.network(), channel.edge().into(), side, verifier).await?
    else {
        return Ok(None);
    };
    if state.close_descriptor().map(WorkChannelDescriptor::channel) != Some(channel) {
        return Err(SetupStateError::DescriptorMismatch.into());
    }
    Ok(Some(state))
}

/// Isolated book fixtures have no handshake. The zero-generation identity is
/// deliberately unarmed and can never pass production discovery.
#[cfg(any(test, feature = "test-support"))]
pub(in crate::work_store) async fn seed_binding(
    db: &mut SqliteConnection,
    channel: &PaidChannel,
    side: Side,
) -> Result<(), WorkStoreError> {
    initialize(
        db,
        channel.network(),
        channel.edge().into(),
        side,
        Some(channel.id().as_bytes()),
    )
    .await
}

/// Verify the incoming signed bytes before applying the setup decision.
pub(in crate::work_store) fn check_signatures<V: SigVerifier>(
    record: &SetupRecord,
    verifier: &V,
) -> Result<(), SetupStateError> {
    match record {
        SetupRecord::Offer { offer, .. } => {
            offer.check().map_err(|_| SetupStateError::Malformed)?;
            offer.offer().proposal.check(verifier)?;
        }
        SetupRecord::Bundle { bundle } | SetupRecord::ArmedBundle { bundle, .. } => {
            ChannelSetup::decode(bundle)?.check(verifier)?;
        }
        _ => {}
    }
    Ok(())
}

fn setup_key(network: NetworkId, setup_id: SetupId) -> Digest {
    let mut hasher = XetFileHasher::new();
    hasher.update(SETUP_KEY);
    hasher.update(network.as_str().as_bytes());
    hasher.update(setup_id.as_bytes());
    hasher.finalize()
}

/// The stable identity for reopening a setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveredSetup {
    /// Stable across every revision.
    pub setup_id: SetupId,
    /// Which endpoint wrote it.
    pub side: Side,
}

/// A setup under this root that could not be identified.
#[derive(Debug)]
pub struct UnidentifiedSetup {
    /// The file, so an operator is told which one to go and look at.
    pub path: PathBuf,
    /// What stopped it being named.
    pub reason: SetupDiscoveryError,
}

/// Reason for refusing part of an inventory.
#[derive(Debug, thiserror::Error)]
pub enum SetupDiscoveryError {
    #[error("nonempty setup has no revision")]
    NoRevision,
    #[error("setup belongs to another network or key")]
    WrongKey,
}

#[derive(Debug, Default)]
pub struct SetupDiscovery {
    pub setups: Vec<DiscoveredSetup>,
    /// Recovery cannot finish while an unidentified setup may require close.
    pub unidentified: Vec<UnidentifiedSetup>,
}

/// Enumerate all setup identities, independently of channel initialization.
/// An empty header has not exported a signature. A nonempty setup must be
/// recoverable on this network or be reported explicitly.
pub async fn discover_setups(
    root: &StoreLocation,
    network: NetworkId,
) -> Result<SetupDiscovery, WorkStoreError> {
    let mut discovery = SetupDiscovery::default();
    let Some(mut db) = Facts::inspect(root).await? else {
        return Ok(discovery);
    };
    for row in query_file!("queries/setup_discover.sql")
        .fetch_all(&mut db)
        .await?
    {
        let reason = if row.network != network.as_str() {
            SetupDiscoveryError::WrongKey
        } else if row.revision.is_none() {
            if uint(&row.generation)? == 0 {
                continue;
            }
            SetupDiscoveryError::NoRevision
        } else {
            let setup_id = SetupId::from_bytes(
                row.setup_id
                    .try_into()
                    .map_err(|_| SetupStateError::Malformed)?,
            );
            let side = Side::ALL
                .into_iter()
                .find(|s| *s as i64 == row.side)
                .ok_or(SetupStateError::Malformed)?;
            discovery.setups.push(DiscoveredSetup { setup_id, side });
            continue;
        };
        discovery.unidentified.push(UnidentifiedSetup {
            path: root.join(DATABASE),
            reason,
        });
    }
    Ok(discovery)
}

#[cfg(test)]
#[tokio::test]
async fn cached_setup_retries_require_a_live_writer() {
    use crate::test_support::{channel as fx, current};
    use crate::work_close::{BlockSourceError, TxSink};
    use crate::work_open::{SetupDriveError, advance_setup};
    use crate::work_store::ChannelStore;
    use hellas_kernel::Secp256k1Verifier;

    struct NoSubmit;
    impl TxSink for NoSubmit {
        async fn submit(&self, _: Tx) -> Result<hellas_rpc::SubmitTxOutcome, BlockSourceError> {
            panic!("lost writer submitted an Open")
        }
    }

    let verifier = Secp256k1Verifier::new();
    for (complete, cancel) in [(false, false), (false, true), (true, false), (true, true)] {
        let root = tempfile::tempdir().unwrap();
        let edge = fx::setup_offer().edge();
        let mut store = fx::open_setup_store(root.path(), fx::network(), edge, Side::B).await;
        let content = fx::content_store(root.path()).await;
        store.set_content_store(content.clone());
        for record in fx::provider_setup_records() {
            store.commit(record, &verifier).await.unwrap();
        }
        let read = fx::setup_read(store.state(), 1, complete.then(fx::payment_object));
        let record = if complete {
            SetupRecord::Complete {
                edge,
                origin_height: read.height,
                origin_payload: read.payload,
            }
        } else {
            SetupRecord::OpenSubmissionStarted
        };
        store.commit(record.clone(), &verifier).await.unwrap();
        let revision = store.revision();
        store.commit(record.clone(), &verifier).await.unwrap();
        assert_eq!(store.revision(), revision);
        if cancel {
            store.facts.cancel_write().await;
        } else {
            store.close().await;
        }
        assert!(matches!(
            advance_setup(&read, &NoSubmit, &mut store, &verifier, current()).await,
            Err(SetupDriveError::Store(WorkStoreError::Storage(
                StorageError::Poisoned
            )))
        ));
        assert!(matches!(
            store.commit(record, &verifier).await,
            Err(WorkStoreError::Storage(StorageError::Poisoned))
        ));
        let channel = store.state().close_descriptor().unwrap().channel().clone();
        assert!(
            ChannelStore::recover(store.root(), channel, Side::B, content, &verifier)
                .await
                .unwrap()
                .is_none(),
            "lost writer mounted a channel"
        );
    }
}

#[cfg(test)]
#[tokio::test]
async fn setup_facts_keep_unsigned_heights_and_reject_changed_revisions() {
    use crate::test_support::channel as fx;
    use hellas_kernel::Secp256k1Verifier;
    let verifier = Secp256k1Verifier::new();
    let root = tempfile::tempdir().unwrap();
    let edge = fx::setup_offer().edge();
    let mut store = fx::open_setup_store(root.path(), fx::network(), edge, Side::B).await;
    for record in fx::provider_setup_records() {
        store.commit(record, &verifier).await.unwrap();
    }
    store
        .commit(
            SetupRecord::Complete {
                edge,
                origin_height: u64::MAX,
                origin_payload: [0x55; 32],
            },
            &verifier,
        )
        .await
        .unwrap();
    let held = store.state().clone();
    store.close().await;
    let mut store = fx::open_setup_store(root.path(), fx::network(), edge, Side::B).await;
    assert_eq!(&held, store.state());
    assert_eq!(store.state().origin().unwrap().height, u64::MAX);
    #[expect(
        clippy::disallowed_methods,
        reason = "simulate damaged persisted evidence"
    )]
    sqlx::query("UPDATE setup_revision SET bundle = x'00' WHERE revision = 1")
        .execute(store.facts.connection().unwrap())
        .await
        .unwrap();
    store.close().await;
    assert!(
        SetupStore::open_existing(store.root(), fx::network(), edge, Side::B, &verifier)
            .await
            .is_err()
    );
}
