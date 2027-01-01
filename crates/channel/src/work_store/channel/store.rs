use super::*;
use crate::work_store::Setups;
use hellas_private::FileLock;
use hellas_storage::Transaction as _;

type ContentEntry = (
    hellas_store::content::LocalStore,
    hellas_store::content::Scope,
    Option<UploadState>,
);

/// One side of a channel, claimed by the endpoint that takes its steps.
pub struct ChannelStore {
    setups: Setups,
    /// Held until the store closes: no other process can change the channel.
    lease: Option<FileLock>,
    pub(super) state: Channel,
    /// Whether the last write failed or was cancelled before its outcome was
    /// known and the content it names was in place.
    unsettled: bool,
    pub(crate) contents: BTreeMap<Digest, ContentEntry>,
    pub(super) upload_generation: u64,
    pub(super) content: hellas_store::content::DiskStore,
}

impl std::fmt::Debug for ChannelStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelStore")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl ChannelStore {
    /// Finish provider unaccepted content cleanup and release the channel.
    /// The host must first stop observers and execution; retained roots stay pinned.
    pub async fn close(&mut self) -> Result<(), WorkStoreError> {
        let mut result = self.settle().await;
        let pending = self
            .contents
            .iter()
            .filter_map(|(work, (_, scope, _))| {
                if let hellas_store::content::ScopeKind::Work { reservation, .. } = scope.kind {
                    Some((*work, reservation))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        for (work, reservation) in pending {
            result = result.and(self.discard_unaccepted_content(work, reservation).await);
        }
        self.lease = None;
        result
    }

    /// Refuses to act on `state` once another process may have changed the
    /// channel, or while the last write's outcome is not known.
    pub(crate) fn check_authority(&self) -> Result<(), WorkStoreError> {
        if self.lease.is_none() || self.unsettled {
            return Err(WorkStoreError::Stale);
        }
        Ok(())
    }

    /// Finishes the last write if it was cut short: reads what was saved, and
    /// puts the content it names in place. No step is taken before that.
    pub(crate) async fn settle(&mut self) -> Result<(), WorkStoreError> {
        if !self.unsettled {
            return Ok(());
        }
        if self.lease.is_none() {
            return Err(WorkStoreError::Stale);
        }
        // Boxed: this is rare, and everyone who takes the channel awaits it.
        Box::pin(async {
            let mut state = self.state.clone();
            {
                // A write transaction waits for a commit still in flight.
                let mut tx = self.setups.database().write().await?;
                rows::load(tx.connection(), &self.setups, &mut state).await?;
            }
            let open = &state.book.jobs;
            state
                .book
                .indeterminate
                .retain(|work| open.contains_key(work));
            self.state = state;
            self.reconcile_content(false).await?;
            self.unsettled = false;
            Ok(())
        })
        .await
    }

    /// Claims the channel an opening led to, and reads what this side knows of
    /// it. A channel no step was taken on yet is as its opening left it.
    ///
    /// `origin` is the first block where this side saw the channel live. Every
    /// later block is observed from there.
    ///
    /// A job left running by a process that did not come back stays that way:
    /// nothing here can say what its invocation did, so a result for it is
    /// refused.
    pub async fn open<V: SigVerifier>(
        setups: &Setups,
        channel: PaidChannel,
        origin: SetupOrigin,
        content: hellas_store::content::DiskStore,
        verifier: &V,
    ) -> Result<Self, WorkStoreError> {
        content.claim_work().await?;
        if origin.edge != channel.edge() {
            return Err(ChannelStateError::WrongChannel {
                field: "setup origin edge",
            }
            .into());
        }
        let lease = setups.lease("channel", channel.edge().into())?;
        let mut state = Channel::new(channel, setups.side(), origin);
        {
            // A write transaction waits for a commit the last holder left in
            // flight. A snapshot could miss it.
            let mut tx = setups.database().write().await?;
            if !rows::load(tx.connection(), setups, &mut state).await? {
                rows::save(tx.connection(), setups, None, &state).await?;
                tx.commit().await?;
            }
        }
        state.book.indeterminate = state
            .book
            .jobs
            .values()
            .filter(|job| matches!(job.stage, JobStage::Running(_) | JobStage::Streaming(_)))
            .map(|job| job.work_id)
            .collect();
        let mut store = Self {
            setups: setups.clone(),
            lease: Some(lease),
            state,
            unsettled: false,
            content,
            contents: BTreeMap::new(),
            upload_generation: 0,
        };
        // A channel reopened past a deadline must not keep an active job the
        // watcher would have ended on the block that crossed it. A crash can
        // land between the cursor step and the expiry. The cursor block is the
        // last finalized height this endpoint read, so it is what says the job
        // is over now. That read's timeliness is not retained, so it releases
        // credit.
        let (height, payload) = store.state().cursor();
        for (work_id, outcome) in
            crate::work_close::expiry_at(store.state(), height, payload, false)?
        {
            store
                .commit(ChannelRecord::JobTerminated { work_id, outcome }, verifier)
                .await?;
        }
        store.restore_content().await?;
        store.release_unresumable_proposal(verifier).await?;
        Ok(store)
    }

    /// Releases a pending proposal this side can no longer send.
    ///
    /// A proposal is resumable only from the exact bytes it was signed over.
    /// Ephemeral input is never saved, and retained input can be sent
    /// only when its whole upload closure survived. When neither holds, the
    /// marker would refuse every later proposal forever while the job it
    /// names can never leave its half-signed phase except by expiry.
    /// Clearing the marker is a durable step: the nonce stays
    /// burned and the job stays open for a late acceptance, so this frees
    /// the channel's one proposal slot without deciding that the provider
    /// owes or is owed anything.
    async fn release_unresumable_proposal<V: SigVerifier>(
        &mut self,
        verifier: &V,
    ) -> Result<(), WorkStoreError> {
        let Some(work_id) = self.state.job_book().pending_proposal() else {
            return Ok(());
        };
        let Some(job) = self.state.job_by_id(work_id) else {
            return Ok(());
        };
        if job.phase() != JobPhase::HalfSigned || self.recoverable_content(work_id)?.is_some() {
            return Ok(());
        }
        self.commit(
            ChannelRecord::ProposalExchange {
                work_id,
                pending: false,
            },
            verifier,
        )
        .await?;
        Ok(())
    }

    /// Returns what this endpoint durably knows.
    #[must_use]
    pub const fn state(&self) -> &Channel {
        &self.state
    }

    /// Reinstalls caller-supplied bytes in memory after a restart. The retained
    /// authorization authenticates every byte.
    pub(crate) fn restore_client_input(
        &mut self,
        work_id: Digest,
        bytes: Vec<u8>,
    ) -> Result<(), WorkStoreError> {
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

    /// What the database holds of this channel, for a test to compare with
    /// [`Self::state`]. The bodies of its jobs are not in it.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn stored_for_test(&self) -> Result<Channel, WorkStoreError> {
        let origin = SetupOrigin {
            edge: self.state.channel().edge(),
            height: self.state.funding.origin_height,
            payload: [0; 32],
        };
        let mut stored = Channel::new(self.state.channel().clone(), self.state.side, origin);
        let mut tx = self.setups.database().write().await?;
        assert!(rows::load(tx.connection(), &self.setups, &mut stored).await?);
        stored.book.indeterminate = self.state.book.indeterminate.clone();
        Ok(stored)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn pause_next_commit_for_test(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        self.setups.database().pause_next_commit().await
    }

    /// Takes one step and saves it under the configured durability policy.
    ///
    /// The rule this exists to enforce: call it *before* the bytes the step
    /// covers leave the process, and before the side effect it authorises
    /// happens. A step the state already holds is not written twice, so
    /// retrying after a crash between the write and the release costs nothing
    /// and changes nothing.
    ///
    /// # Errors
    ///
    /// [`WorkStoreError::Channel`] when the step is not one this state may
    /// take, which is checked before anything is written.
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
        // Own the validated candidate and content I/O here rather than in every
        // setup/settlement poll frame.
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
            let staged = self.prepare_tree(&record)?;
            // Applied to a copy first: a step the rules refuse must leave
            // neither the database nor the state touched. A cheap exact check
            // first: the stream replay path offers a redundant release per
            // emitted frame, and the copy would clone the whole transcript.
            if self.state.is_redundant(&record) {
                return Ok(&self.state);
            }
            let mut next = self.state.clone();
            let applied = next.apply(&record, supplied, verifier)?;
            if applied == Applied::Redundant && staged.is_none() {
                return Ok(&self.state);
            }
            if let Some(staged) = staged {
                let root = self.stage_tree(&record, &staged).await?;
                next.funding.retained_roots.insert(staged.work, root);
            }
            self.unsettled = true;
            let mut tx = self.setups.database().write().await?;
            rows::save(tx.connection(), &self.setups, Some(&self.state), &next).await?;
            tx.commit().await?;
            self.state = next;
            self.reconcile_content(false).await?;
            self.unsettled = false;
            Ok(&self.state)
        })
    }
}
