use super::*;
use crate::work_store::decision;
use crate::work_store::facts::Facts;
use hellas_private::StoreLocation;

type ContentEntry = (
    hellas_store::content::LocalStore,
    hellas_store::content::Scope,
    Option<UploadState>,
);

enum Open {
    Create(SetupOrigin),
    Existing(Option<SetupOrigin>),
    #[cfg(any(test, feature = "test-support"))]
    Fixture(SetupOrigin),
}

/// One owned book and its last committed generation.
pub struct ChannelStore {
    root: StoreLocation,
    facts: Facts,
    generation: u64,
    pub(super) state: Channel,
    pub(crate) contents: BTreeMap<Digest, ContentEntry>,
    pub(super) upload_generation: u64,
    pub(super) content: hellas_store::content::DiskStore,
}

impl std::fmt::Debug for ChannelStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelStore")
            .field("book", &self.state.channel().id())
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl ChannelStore {
    /// Finish provider unaccepted content cleanup and release the book writer.
    /// The host must first stop observers and execution; retained roots stay pinned.
    pub async fn close(&mut self) -> Result<(), WorkStoreError> {
        let pending = self
            .contents
            .iter()
            .filter(|(id, _)| {
                self.state
                    .job_by_id(**id)
                    .is_none_or(|job| job.authorization.worker == self.state.side)
            })
            .filter_map(|(work, (_, scope, _))| {
                if let hellas_store::content::ScopeKind::Work { reservation, .. } = scope.kind {
                    Some((*work, reservation))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        let mut result = Ok(());
        for (work, reservation) in pending {
            result = result.and(self.discard_unaccepted_content(work, reservation).await);
        }
        self.facts.close().await;
        result
    }

    pub(crate) fn check_authority(&self) -> Result<(), WorkStoreError> {
        self.facts.check_authority()?;
        Ok(())
    }

    /// Opens one channel and verifies its signed evidence and setup binding.
    ///
    /// `origin` identifies the first finalized block where this endpoint saw
    /// the edge live. Its watcher starts at that cursor on recovery and processes
    /// subsequent blocks in order.
    ///
    /// A job left in its running phase by the process that did not come
    /// back makes the state indeterminate. Opening does not resolve it,
    /// does not invoke anything, and refuses a result for it.
    ///
    /// # Errors
    ///
    /// [`WorkStoreError::Storage`] when a file is held, corrupt, or
    /// incompatible, and [`WorkStoreError::Channel`] when the origin
    /// is another channel's or a stored fact does not obey the
    /// transition rules.
    pub async fn open<V: SigVerifier>(
        root: &StoreLocation,
        channel: PaidChannel,
        side: Side,
        origin: SetupOrigin,
        content: hellas_store::content::DiskStore,
        verifier: &V,
    ) -> Result<Self, WorkStoreError> {
        Self::open_inner(root, channel, side, Open::Create(origin), content, verifier).await
    }

    /// Isolated unit fixtures lack a handshake. Explicitly seed an unarmed
    /// test identity here so normal open always requires a completed setup.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn open_fixture<V: SigVerifier>(
        root: &StoreLocation,
        channel: PaidChannel,
        side: Side,
        origin: SetupOrigin,
        content: hellas_store::content::DiskStore,
        verifier: &V,
    ) -> Result<Self, WorkStoreError> {
        let mode = Open::Fixture(origin);
        Self::open_inner(root, channel, side, mode, content, verifier).await
    }

    /// Reopens an initialized channel without creating an empty replacement.
    /// Settlement callers must never forget a previously signed payment.
    pub async fn open_existing<V: SigVerifier>(
        root: &StoreLocation,
        channel: PaidChannel,
        side: Side,
        origin: SetupOrigin,
        content: hellas_store::content::DiskStore,
        verifier: &V,
    ) -> Result<Self, WorkStoreError> {
        let mode = Open::Existing(Some(origin));
        Self::open_inner(root, channel, side, mode, content, verifier).await
    }

    /// Recover the initialized funding binding without a chain read.
    pub async fn recover<V: SigVerifier>(
        root: &StoreLocation,
        channel: PaidChannel,
        side: Side,
        content: hellas_store::content::DiskStore,
        verifier: &V,
    ) -> Result<Option<Self>, WorkStoreError> {
        match Self::open_inner(root, channel, side, Open::Existing(None), content, verifier).await {
            Err(WorkStoreError::Storage(StorageError::Missing { .. })) => Ok(None),
            result => result.map(Some),
        }
    }

    /// Inspect the retained channel without taking ownership of its content store.
    /// An uninitialized or still-open channel has no settlement.
    pub async fn retained_settlement<V: SigVerifier>(
        root: &StoreLocation,
        channel: &PaidChannel,
        side: Side,
        verifier: &V,
    ) -> Result<Option<Settlement>, WorkStoreError> {
        Ok(Self::retained_status(root, channel, side, verifier)
            .await?
            .and_then(|(settlement, _)| settlement))
    }

    /// Distinguish the setup-to-book handoff from a mounted, unsettled
    /// channel. The cursor and any close evidence come from the same read.
    pub async fn retained_status<V: SigVerifier>(
        root: &StoreLocation,
        channel: &PaidChannel,
        side: Side,
        verifier: &V,
    ) -> Result<Option<(Option<Settlement>, u64)>, WorkStoreError> {
        let mut facts = match Facts::open(root, &stem(channel), false).await {
            Ok(owned) => owned,
            Err(StorageError::Missing { .. }) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let state = Box::pin(Channel::read(
            facts.connection()?,
            channel,
            side,
            None,
            verifier,
        ))
        .await?;
        facts.close().await;
        Ok(state.map(|(state, _)| {
            let cursor = state.cursor().0;
            (
                state.funding.settlement.map(|settlement| *settlement),
                cursor,
            )
        }))
    }

    /// Verify a book without acquiring its writer or restoring pins.
    #[cfg(feature = "test-support")]
    pub async fn inspect_facts<V: SigVerifier>(
        root: &StoreLocation,
        channel: PaidChannel,
        side: Side,
        verifier: &V,
    ) -> Result<Option<Channel>, WorkStoreError> {
        let Some(mut conn) = Facts::inspect(root).await? else {
            return Ok(None);
        };
        Ok(Channel::read(&mut conn, &channel, side, None, verifier)
            .await?
            .map(|(state, _)| state))
    }

    pub fn journal_key(channel: &PaidChannel) -> [u8; 32] {
        channel_key(channel).into_bytes()
    }

    // Keep SQL projections out of the futures held by funding and observation loops.
    fn open_inner<'a, V: SigVerifier>(
        root: &'a StoreLocation,
        channel: PaidChannel,
        side: Side,
        mode: Open,
        content: hellas_store::content::DiskStore,
        verifier: &'a V,
    ) -> impl std::future::Future<Output = Result<Self, WorkStoreError>> + 'a {
        Box::pin(async move {
            content.claim_work().await?;
            let (origin, create) = match mode {
                Open::Existing(origin) => (origin, false),
                Open::Create(origin) => (Some(origin), true),
                #[cfg(any(test, feature = "test-support"))]
                Open::Fixture(origin) => (Some(origin), true),
            };
            if origin.is_some_and(|origin| origin.edge != channel.edge()) {
                return Err(ChannelStateError::WrongChannel {
                    field: "setup origin edge",
                }
                .into());
            }
            let mut facts = Facts::open(root, &stem(&channel), create).await?;
            let (state, generation) =
                match Channel::read(facts.connection()?, &channel, side, origin, verifier).await? {
                    Some(book) => book,
                    None if !create => {
                        return Err(StorageError::Missing {
                            directory: root.to_path_buf(),
                        }
                        .into());
                    }
                    None => {
                        let origin = origin.ok_or(ChannelStateError::Malformed)?;
                        use crate::work_store::setup;
                        let db = facts.connection()?;
                        match setup::read_binding(db, &channel, side, verifier).await? {
                            #[cfg(any(test, feature = "test-support"))]
                            None if matches!(mode, Open::Fixture(_)) => {
                                setup::seed_binding(db, &channel, side).await?
                            }
                            Some(setup) if setup.origin() == Some(origin) => {}
                            _ => {
                                return Err(ChannelStateError::WrongChannel {
                                    field: "setup origin",
                                }
                                .into());
                            }
                        }
                        let state = Channel::new(channel, side, origin);
                        let generation = state.save(&mut facts, None).await?;
                        (state, generation)
                    }
                };
            let mut store = Self {
                root: root.clone(),
                facts,
                generation,
                state,
                content,
                contents: BTreeMap::new(),
                upload_generation: 0,
            };
            // Cold-open recovery uses the same pure decision as live observation,
            // without charging released unpaid work since the cursor read's
            // timeliness is not retained across restarts.
            store.apply_recovery(true, verifier).await?;
            store.restore_content().await?;
            let proposal_recoverable = match store.state.job_book().pending_proposal() {
                Some(work_id)
                    if store
                        .state
                        .job_by_id(work_id)
                        .is_some_and(|job| job.phase() == JobPhase::HalfSigned) =>
                {
                    store.recoverable_content(work_id)?.is_some()
                }
                _ => true,
            };
            store.apply_recovery(proposal_recoverable, verifier).await?;
            Ok(store)
        })
    }

    async fn apply_recovery<V: SigVerifier>(
        &mut self,
        proposal_recoverable: bool,
        verifier: &V,
    ) -> Result<(), WorkStoreError> {
        let records = decision::recover_channel(&self.state, proposal_recoverable, verifier)?;
        self.commit_records(records, verifier).await
    }

    pub(crate) async fn commit_records<V: SigVerifier>(
        &mut self,
        records: Vec<ChannelRecord>,
        verifier: &V,
    ) -> Result<(), WorkStoreError> {
        for record in records {
            self.commit(record, verifier).await?;
        }
        Ok(())
    }

    /// Returns what this endpoint durably knows.
    #[must_use]
    pub const fn state(&self) -> &Channel {
        &self.state
    }

    /// Reinstalls caller-supplied bytes in memory after metadata-only recovery.
    /// The retained authorization authenticates every byte; no body is appended.
    pub(crate) fn restore_client_input(
        &mut self,
        work_id: Digest,
        bytes: Vec<u8>,
    ) -> Result<(), WorkStoreError> {
        self.check_authority()?;
        if self
            .state
            .job_by_id(work_id)
            .is_none_or(|job| job.authorization.worker == self.state.side())
        {
            return Err(ChannelStateError::Malformed.into());
        }
        self.state.restore_input(work_id, bytes.into())?;
        Ok(())
    }

    /// Inspect the actual owned connection, rather than a fresh SQLite connection.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn synchronous_for_test(&mut self) -> i64 {
        self.facts.synchronous_for_test().await
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn pause_next_statement_for_test(
        &mut self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        self.facts.pause_next_statement().await
    }

    /// Commits one validated step under the configured durability policy.
    ///
    /// The rule this exists to enforce: call it *before* the bytes it
    /// records leave the process, and before the side effect it
    /// authorises happens. A record the state already holds is not
    /// written twice, so retrying after a crash between the write and
    /// the release costs nothing and changes nothing.
    ///
    /// # Errors
    ///
    /// [`WorkStoreError::Channel`] when the step is not one this state
    /// may take — checked before anything is written — and
    /// [`WorkStoreError::Storage`] when a transaction fails.
    pub fn commit<'a, V: SigVerifier>(
        &'a mut self,
        record: ChannelRecord,
        verifier: &V,
    ) -> impl std::future::Future<Output = Result<&'a Channel, WorkStoreError>> {
        self.commit_with_input(record, None, verifier)
    }

    pub(crate) fn commit_with_input<'a, V: SigVerifier>(
        &'a mut self,
        record: ChannelRecord,
        supplied: Option<&'a PreparedInvocation>,
        verifier: &V,
    ) -> impl std::future::Future<Output = Result<&'a Channel, WorkStoreError>> {
        self.apply(record, supplied, verifier, true)
    }

    #[cfg(feature = "test-support")]
    pub async fn commit_before_reconcile_for_test(
        &mut self,
        record: ChannelRecord,
    ) -> Result<(), WorkStoreError> {
        self.apply(
            record,
            None,
            &hellas_kernel::Secp256k1Verifier::new(),
            false,
        )
        .await?;
        Ok(())
    }

    fn apply<'a, V: SigVerifier>(
        &'a mut self,
        mut record: ChannelRecord,
        supplied: Option<&'a PreparedInvocation>,
        verifier: &V,
        reconcile: bool,
    ) -> impl std::future::Future<Output = Result<&'a Channel, WorkStoreError>> {
        // Like SetupStore::commit, own the validated candidate and content I/O
        // here to keep setup and settlement futures small.
        Box::pin(async move {
            self.check_authority()?;
            if let ChannelRecord::JobResult { work_id, .. }
            | ChannelRecord::ResultVerified { work_id } = &record
            {
                if let Some(input) = supplied {
                    let job = self
                        .state()
                        .job_by_id(*work_id)
                        .ok_or(ChannelStateError::Malformed)?;
                    let (_, facts) = self
                        .state()
                        .accepted_facts(job, input)
                        .map_err(ChannelStateError::from)?;
                    if self.state().retained_roots().contains_key(work_id)
                        && let Some(job) = self.state.book.jobs.get_mut(work_id)
                    {
                        job.prepared_input = bytes::Bytes::new();
                    }
                    if matches!(record, ChannelRecord::ResultVerified { .. }) {
                        self.load_retained_transcript(*work_id, facts.max_spool_bytes, false)
                            .await?;
                    }
                } else {
                    self.load_retained_content(*work_id).await?;
                }
            }
            self.reconcile_content(false).await?;
            let staged = self.prepare_record(&mut record)?;
            let Some(write) =
                decision::apply_channel(&self.state, Box::new(record), supplied, verifier)?
            else {
                return Ok(&self.state);
            };
            for terminal in write.publish {
                self.publish_purchase(terminal)?;
            }
            self.stage_record(&write.record, staged).await?;
            self.generation = write
                .next
                .save(&mut self.facts, Some((&self.state, self.generation)))
                .await?;
            self.state = *write.next;
            if reconcile {
                self.reconcile_content(false).await?;
            }
            Ok(&self.state)
        })
    }

    fn tracking(&self, request: Digest) -> purchase::PurchaseTracking {
        purchase::PurchaseTracking::new(&self.root, self.state.channel().id(), request)
    }

    fn publish_purchase(&self, terminal: &JobTerminal) -> Result<(), WorkStoreError> {
        let authorization = &terminal.proposal.authorization;
        if authorization.worker != self.state.side()
            && let Some(outcome) = purchase::PurchaseTerminal::from_terminal(terminal)
        {
            self.tracking(authorization.request_commitment)
                .publish(outcome)
                .map_err(StorageError::from)?;
        }
        Ok(())
    }

    pub(crate) fn acknowledge_purchase(
        &self,
        terminal: &JobTerminal,
    ) -> Result<(), WorkStoreError> {
        self.check_authority()?;
        let outcome = purchase::PurchaseTerminal::from_terminal(terminal)
            .ok_or(ChannelStateError::Malformed)?;
        self.tracking(terminal.proposal.authorization.request_commitment)
            .acknowledge(outcome)
            .map_err(StorageError::from)?;
        Ok(())
    }

    /// Conditional update generation. A redundant command never advances it.
    pub const fn revision(&self) -> u64 {
        self.generation
    }
}

fn stem(channel: &PaidChannel) -> String {
    format!("channel-{}", hex(ChannelStore::journal_key(channel)))
}

/// The channel ID commits to its network, edge and terms hash.
fn channel_key(channel: &PaidChannel) -> Digest {
    let mut hasher = XetFileHasher::new();
    hasher.update(CHANNEL_KEY);
    hasher.update(channel.id().as_bytes());
    hasher.finalize()
}

#[cfg(test)]
#[tokio::test]
async fn cached_payment_and_start_require_a_live_writer() {
    use crate::test_support::{channel::checked_job, current};
    use crate::work::PaymentError;
    use crate::work_close::{CloseChannel as _, CloseError};
    use hellas_auth::assert_err;

    for cancel in [false, true] {
        let mut job = checked_job().await;
        let client = &mut job.client;
        let payment = client.pay(job.id, current()).await.unwrap();
        let start = client.prepare_close().await.unwrap();
        assert_eq!(client.pay(job.id, current()).await.unwrap(), payment);
        assert_eq!(client.prepare_close().await.unwrap(), start);
        {
            let mut store = client.store().await.unwrap();
            if cancel {
                store.facts.cancel_write().await;
            } else {
                store.close().await.unwrap();
            }
        }
        assert_err!(
            client.pay(job.id, current()).await,
            PaymentError::Store(WorkStoreError::Storage(StorageError::Poisoned))
        );
        assert_err!(
            client.prepare_close().await,
            CloseError::Store(WorkStoreError::Storage(StorageError::Poisoned))
        );
    }
}
