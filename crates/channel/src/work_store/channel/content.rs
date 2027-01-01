use super::*;
use crate::content::tree::JobTree;
use crate::content::{channel_pin, job_tree, read, stage, tree_reservation};
use hellas_store::content::{
    ContentStore, DiskStore, Error, JobContent, JobId, LocalStore, PinValue, Scope, ScopeKind,
    Target, Tree,
};

/// The tree that keeps a job's content, before a step that needs it is saved.
pub(super) struct StagedTree {
    pub(super) work: Digest,
    scope: Scope,
    tree: JobTree,
}

impl ChannelStore {
    pub(crate) async fn discard_unaccepted_content(
        &mut self,
        work: Digest,
        reservation: u64,
    ) -> Result<(), WorkStoreError> {
        self.check_authority()?;
        if !self.has_content_scope(work, reservation) {
            return Ok(());
        }
        if self.state().job_by_id(work).is_some_and(|job| {
            job.provider_signature().is_some() || job.authorization.worker != self.state().side()
        }) {
            return Ok(());
        }
        if let Some(job) = self.state.book.jobs.get_mut(&work) {
            job.prepared_input = bytes::Bytes::new();
        }
        if let Some((store, scope, _)) = self.contents.get(&work).cloned() {
            match store {
                LocalStore::Disk(node) => node.end_work(&scope).await?,
                LocalStore::Job(job) => job.end().await?,
                LocalStore::Memory(_) => return Err(Error::Denied.into()),
            }
            self.contents.remove(&work);
        }
        Ok(())
    }
    pub(crate) fn reattach_input(
        &mut self,
        work: Digest,
        input: bytes::Bytes,
    ) -> Result<(), WorkStoreError> {
        self.check_authority()?;
        self.state
            .book
            .jobs
            .get_mut(&work)
            .ok_or(ChannelStateError::Malformed)?
            .prepared_input = input;
        Ok(())
    }
    pub(crate) fn next_upload_generation(&mut self) -> u64 {
        self.upload_generation += 1;
        self.upload_generation
    }
    pub(crate) fn upload_generation(&self, work: Digest) -> Option<u64> {
        Some(self.contents.get(&work)?.2?.generation)
    }
    pub(crate) fn content_reservation(&self, work: Digest) -> Option<u64> {
        match self.contents.get(&work)?.1.kind {
            ScopeKind::Work { reservation, .. } => Some(reservation),
            _ => None,
        }
    }
    pub(crate) fn has_content_scope(&self, work: Digest, reservation: u64) -> bool {
        self.content_reservation(work) == Some(reservation)
    }
    pub(crate) async fn make_room_for_upload(
        &mut self,
        work: Digest,
    ) -> Result<(), WorkStoreError> {
        let mut replace = None;
        for (&id, (_, scope, upload)) in &self.contents {
            let job = self.state().job_by_id(id);
            if id == work || job.is_some_and(|j| j.provider_signature().is_some()) {
                continue;
            }
            // Keep a refused upload retryable until a different proposal needs the slot.
            if replace.is_none()
                && job.is_none()
                && self.state().terminal_by_id(id).is_none()
                && upload.is_some_and(|u| u.refused && !u.active)
                && let ScopeKind::Work { reservation, .. } = scope.kind
            {
                replace = Some((id, reservation));
            } else {
                return Err(Error::Conflict.into());
            }
        }
        if let Some((id, reservation)) = replace {
            self.discard_unaccepted_content(id, reservation).await?;
        }
        Ok(())
    }
    pub fn content_store(&self) -> DiskStore {
        self.content.clone()
    }

    pub(crate) fn invocation_content(
        &self,
        work: Digest,
    ) -> Result<(LocalStore, Scope), WorkStoreError> {
        self.check_authority()?;
        self.contents
            .get(&work)
            .map(|(store, scope, _)| (store.clone(), scope.clone()))
            .ok_or_else(|| Error::Missing.into())
    }

    pub fn recoverable_content(
        &self,
        work: Digest,
    ) -> Result<Option<(LocalStore, Scope)>, WorkStoreError> {
        self.check_authority()?;
        Ok(self
            .state()
            .retained_roots()
            .contains_key(&work)
            .then(|| {
                self.contents
                    .get(&work)
                    .map(|(store, scope, _)| (store.clone(), scope.clone()))
            })
            .flatten())
    }

    pub async fn open_content(
        &mut self,
        work: Digest,
        retention: hellas_rpc::Retention,
        closure: Vec<ContentRef>,
        max_upload_bytes: u64,
    ) -> Result<(LocalStore, Scope), WorkStoreError> {
        self.check_authority()?;
        if let Some(content) = self.contents.get(&work) {
            if content.0.retention() != retention {
                return Err(Error::Denied.into());
            }
            return Ok((content.0.clone(), content.1.clone()));
        }
        let job = JobId {
            channel: self.state().channel().id(),
            id: work,
        };
        let content = match retention {
            hellas_rpc::Retention::Retain => {
                let scope = self
                    .content
                    .open_work(job, closure, max_upload_bytes)
                    .await?;
                (LocalStore::Disk(self.content.clone()), scope)
            }
            hellas_rpc::Retention::Ephemeral => {
                let job = JobContent::new(&self.content, job, closure, max_upload_bytes).await?;
                let scope = job.scope().clone();
                (LocalStore::Job(job), scope)
            }
        };
        self.contents
            .insert(work, (content.0.clone(), content.1.clone(), None));
        Ok(content)
    }

    pub async fn widen_content(
        &mut self,
        work: Digest,
        closure: Vec<ContentRef>,
        max_upload_bytes: u64,
    ) -> Result<(LocalStore, Scope), WorkStoreError> {
        self.check_authority()?;
        let (store, scope) = self.invocation_content(work)?;
        let content = match store {
            LocalStore::Disk(node) => {
                let scope = node.widen_work(&scope, closure, max_upload_bytes).await?;
                (LocalStore::Disk(node), scope)
            }
            LocalStore::Memory(_) => return Err(Error::Denied.into()),
            LocalStore::Job(job) => {
                let job = job.widen(closure, max_upload_bytes).await?;
                let scope = job.scope().clone();
                (LocalStore::Job(job), scope)
            }
        };
        let upload = self.contents.get(&work).and_then(|content| content.2);
        self.contents
            .insert(work, (content.0.clone(), content.1.clone(), upload));
        Ok(content)
    }

    pub(crate) async fn read_content(
        &self,
        work: Digest,
        object: ContentRef,
    ) -> Result<bytes::Bytes, WorkStoreError> {
        let (store, scope) = self.invocation_content(work)?;
        if matches!(store, LocalStore::Memory(_)) {
            return Err(Error::Denied.into());
        }
        Ok(crate::content::read_staged(
            &store,
            &scope,
            object,
            crate::content::MAX_CONTENT_BYTES as u64,
        )
        .await?)
    }

    pub(crate) async fn reserve_retained(
        &self,
        work: Digest,
        output: Option<u64>,
    ) -> Result<(), WorkStoreError> {
        let (_, scope) = self.invocation_content(work)?;
        let ScopeKind::Work { closure, .. } = &scope.kind else {
            return Err(Error::Denied.into());
        };
        let bytes = match output {
            Some(max) => max.checked_add(tree_reservation(closure, max)?),
            None => job_tree(closure, None)?.bytes(),
        }
        .ok_or(Error::Capacity)?;
        self.content.reserve_output(&scope, bytes).await?;
        Ok(())
    }

    /// The tree this step has to keep, unless it is the one already kept.
    pub(super) fn prepare_tree(
        &self,
        record: &ChannelRecord,
    ) -> Result<Option<StagedTree>, WorkStoreError> {
        let retains = |work| {
            self.state().job_by_id(work).is_some_and(|job| {
                job.authorization.worker == self.state().side
                    && job.authorization.retention.should_retain()
            })
        };
        let (work, transcript) = match record {
            ChannelRecord::JobProposed { authorization, .. }
                if authorization.retention.should_retain()
                    && authorization.worker != self.state().side =>
            {
                (work_id(self.state().channel(), authorization), None)
            }
            ChannelRecord::JobAccepted { work_id, .. } if retains(*work_id) => (*work_id, None),
            ChannelRecord::JobResult(checked) => {
                let result = checked.signed().result;
                if result.outcome == WorkResultOutcome::Cancelled || !retains(result.work_id) {
                    return Ok(None);
                }
                (
                    result.work_id,
                    Some(crate::model::work::rpc_content(result.transcript_content)),
                )
            }
            _ => return Ok(None),
        };
        // A step retried late must not replace the tree that holds the result.
        let answered = |job: &JobState| job.result().is_some();
        if self.state().terminal_by_id(work).is_some()
            || self.state().job_by_id(work).is_some_and(answered)
        {
            return Ok(None);
        }
        let (_, scope) = self.invocation_content(work)?;
        let ScopeKind::Work { closure, .. } = &scope.kind else {
            return Err(Error::Denied.into());
        };
        let tree = job_tree(closure, transcript)?;
        match self.state().retained_roots().get(&work) {
            Some(held) if *held == tree.root => Ok(None),
            Some(_) if transcript.is_none() => Err(ChannelStateError::Conflict {
                what: "retained content tree",
            }
            .into()),
            _ => Ok(Some(StagedTree { work, scope, tree })),
        }
    }

    pub(super) async fn stage_tree(
        &self,
        record: &ChannelRecord,
        staged: &StagedTree,
    ) -> Result<ContentRef, WorkStoreError> {
        if let ChannelRecord::JobResult(checked) = record {
            let object =
                crate::model::work::rpc_content(checked.signed().result.transcript_content);
            stage(&self.content, &staged.scope, object, checked.transcript()).await?;
        }
        for (object, bytes) in &staged.tree.objects {
            stage(&self.content, &staged.scope, *object, bytes).await?;
        }
        Ok(staged.tree.root)
    }

    fn proposal_pin(&self, work: Digest) -> bool {
        self.state().job_by_id(work).is_some_and(|job| {
            job.authorization.worker != self.state().side && job.phase() == JobPhase::HalfSigned
        })
    }

    /// Pins the content the state names, and lets go of the rest.
    pub(super) async fn reconcile_content(
        &mut self,
        recovering: bool,
    ) -> Result<(), WorkStoreError> {
        let channel = self.state().channel().id();
        let existing =
            hellas_store::content::owner_pins(&self.content, &format!("channel/{channel}/"))
                .await?;
        let mut desired = BTreeMap::new();
        for (work, root) in self.state().retained_roots() {
            let mut pin = channel_pin(channel, *work, self.proposal_pin(*work))?;
            let previous = channel_pin(channel, *work, !self.proposal_pin(*work))?;
            if let Some(value) = existing
                .get(&pin.name)
                .or_else(|| existing.get(&previous.name))
            {
                pin.policy = value.policy.clone();
            }
            let expected = PinValue {
                target: Target::Tree(*root),
                policy: pin.policy.clone(),
                expires: None,
            };
            desired.insert(pin.name.clone(), expected.clone());
            if !recovering && existing.get(&pin.name) == Some(&expected) {
                continue;
            }
            let job = JobId { channel, id: *work };
            self.content
                .restore_root(job, Target::Tree(*root), pin, Some(previous.name))
                .await
                .map_err(|source| WorkStoreError::Restore {
                    job: Box::new(job),
                    tree: root.id(),
                    source,
                })?;
        }
        for (name, value) in existing {
            if !desired.contains_key(&name) {
                match self
                    .content
                    .set_pin(&Scope::Owner, &name, Some(&value), None)
                    .await
                {
                    Ok(()) | Err(Error::Conflict) => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        let ended = self
            .contents
            .keys()
            .copied()
            .filter(|work| {
                self.state().terminal_by_id(*work).is_some()
                    || self
                        .state()
                        .job_by_id(*work)
                        .is_some_and(|job| job.result().is_some())
                    || self.state().edge_consumed().is_some()
            })
            .collect::<Vec<_>>();
        for work in ended {
            let Some((store, scope, _)) = self.contents.get(&work).cloned() else {
                continue;
            };
            match store {
                LocalStore::Disk(node) => node.end_work(&scope).await?,
                LocalStore::Job(job) => job.end().await?,
                LocalStore::Memory(_) => return Err(Error::Denied.into()),
            }
            self.contents.remove(&work);
        }
        Ok(())
    }

    pub(super) async fn restore_content(&mut self) -> Result<(), WorkStoreError> {
        // Recovery restores obligations even when the current pin already matches.
        self.reconcile_content(true).await?;
        let jobs = self
            .state()
            .jobs()
            .filter(|job| {
                job.authorization().retention.should_retain()
                    && self.state().retained_roots().contains_key(&job.work_id())
            })
            .map(|job| (job.work_id(), *job.authorization(), job.result().is_some()))
            .collect::<Vec<_>>();
        for (work, authorization, result) in jobs {
            if result {
                continue;
            }
            let store = LocalStore::Disk(self.content.clone());
            let (policy, facts) = {
                let input = match read(
                    &store,
                    &Scope::Owner,
                    crate::model::work::rpc_content(authorization.input_content),
                    crate::content::MAX_CONTENT_BYTES as u64,
                )
                .await
                {
                    Ok(input) => input,
                    Err(Error::Missing)
                        if authorization.worker == self.state().side
                            && self
                                .state()
                                .job_by_id(work)
                                .is_some_and(|job| job.provider_signature().is_some()) =>
                    {
                        tracing::error!(channel = %self.state().channel().id(), job = %work, content_id = %authorization.input_content.id,
                            "accepted retained input is missing; keeping the job undispatched with no output allowance");
                        let scope = self
                            .content
                            .open_work(
                                JobId {
                                    channel: self.state().channel().id(),
                                    id: work,
                                },
                                vec![],
                                0,
                            )
                            .await?;
                        self.content.end_work(&scope).await?;
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                let prepared = PreparedInvocation::from_canonical_bytes(
                    &input,
                    crate::content::MAX_CONTENT_BYTES,
                )
                .map_err(PaidWorkError::from)
                .map_err(ChannelStateError::from)?;
                self.state()
                    .job_by_id(work)
                    .ok_or(ChannelStateError::Malformed)?
                    .accepted_facts(self.state().channel(), &prepared)
                    .map_err(ChannelStateError::from)
            }?;
            // Unfinished retained roots contain exactly the admitted input leaves.
            let closure = self
                .tree_objects(self.state().retained_roots()[&work])
                .await?;
            let (_, scope) = self
                .open_content(
                    work,
                    hellas_rpc::Retention::from(authorization.retention.should_retain()),
                    closure.clone(),
                    policy.limits.max_upload_bytes,
                )
                .await?;
            if authorization.worker != self.state().side {
                continue;
            }
            let initial = job_tree(&closure, None)?;
            let total = facts
                .max_spool_bytes
                .checked_add(tree_reservation(&closure, facts.max_spool_bytes)?)
                .ok_or(Error::Capacity)?;
            self.content
                .restore_output(&scope, total, initial.bytes().ok_or(Error::Capacity)?)
                .await?;
        }
        Ok(())
    }

    // Evict other retained bodies before charging this read to the same RAM pool.
    fn retained_job(&mut self, work: Digest) -> Result<Option<&mut JobState>, WorkStoreError> {
        self.check_authority()?;
        let roots = &self.state.funding.retained_roots;
        if !roots.contains_key(&work) {
            return Ok(None);
        }
        for id in roots.keys() {
            if *id != work
                && let Some(job) = self.state.book.jobs.get_mut(id)
            {
                job.prepared_input = bytes::Bytes::new();
                job.transcript = bytes::Bytes::new();
            }
        }
        Ok(self.state.book.jobs.get_mut(&work))
    }

    pub async fn load_retained_input(&mut self, work: Digest) -> Result<(), WorkStoreError> {
        let store = LocalStore::Disk(self.content.clone());
        let Some(job) = self.retained_job(work)? else {
            return Ok(());
        };
        job.transcript = bytes::Bytes::new();
        if job.prepared_input.is_empty() {
            job.prepared_input = read(
                &store,
                &Scope::Owner,
                crate::model::work::rpc_content(job.authorization.input_content),
                crate::content::MAX_CONTENT_BYTES as u64,
            )
            .await?;
        }
        Ok(())
    }

    /// Read the signed transcript without also holding the retained input.
    pub async fn load_retained_transcript(&mut self, work: Digest) -> Result<(), WorkStoreError> {
        let store = LocalStore::Disk(self.content.clone());
        let Some(job) = self.retained_job(work)? else {
            return Ok(());
        };
        job.prepared_input = bytes::Bytes::new();
        if job.transcript.is_empty()
            && let Some((result, _)) = job.result()
        {
            job.transcript = read(
                &store,
                &Scope::Owner,
                crate::model::work::rpc_content(result.transcript_content),
                job.authorization.max_transcript_bytes,
            )
            .await?;
        }
        Ok(())
    }

    async fn tree_objects(&self, root: ContentRef) -> Result<Vec<ContentRef>, WorkStoreError> {
        let mut pending = vec![root];
        let mut seen = BTreeSet::new();
        let mut objects = BTreeSet::new();
        let store = LocalStore::Disk(self.content.clone());
        while let Some(node) = pending.pop() {
            if !seen.insert(node) {
                continue;
            }
            let bytes = read(
                &store,
                &Scope::Owner,
                node,
                hellas_store::content::MAX_TREE_BYTES as u64,
            )
            .await?;
            for (name, target) in Tree::decode(&bytes)?.entries() {
                if node == root && name == "transcript" {
                    continue;
                }
                match target {
                    Target::Tree(child) => pending.push(*child),
                    Target::Object(object) => {
                        objects.insert(*object);
                    }
                }
            }
        }
        Ok(objects.into_iter().collect())
    }
}
