//! The provider's rows in the home database. [`State`] holds all of them in
//! memory, and a step writes only what it changed.
use super::super::codec::{bytes, decode, digest, encode, signature};
use super::*;
use hellas_admission::{Candidate, HoldId};
use hellas_channel::model::work::PrivateRecord as _;
use sqlx::{SqliteConnection, query_file};

impl State {
    /// Who administers the provider and what its owner configured, without what
    /// it offers and runs. `None` when this home has no provider.
    pub(in crate::work_store::grant) async fn load_provider(
        db: &mut SqliteConnection,
    ) -> Result<Option<Self>, NodeStoreError> {
        let Some(row) = query_file!("queries/provider.sql")
            .fetch_optional(db)
            .await?
        else {
            return Ok(None);
        };
        let provider = row
            .enrollment
            .map(|bytes| ProviderEnrollmentBundle::from_canonical_bytes(&bytes))
            .transpose()
            .map_err(|_| NodeStoreError::Malformed)?;
        let mut state = Self::new(
            NetworkId::new(&row.network).ok_or(NodeStoreError::Malformed)?,
            decode(&row.authority)?,
            provider,
        );
        if let (Some(revision), Some(document), Some(secrets)) = (
            row.configuration_revision,
            row.configuration,
            row.configuration_secrets,
        ) {
            state.configuration = Some(ConfigurationDocument {
                revision: Revision(revision.cast_unsigned()),
                document,
                secrets: decode(&secrets)?,
            });
        }
        state.paid_policy = row.paid_policy.as_deref().map(decode).transpose()?;
        state.ledger.advance(row.at.cast_unsigned());
        Ok(Some(state))
    }

    /// `None` when this home has no provider.
    pub(in crate::work_store::grant) async fn load(
        db: &mut SqliteConnection,
    ) -> Result<Option<Self>, NodeStoreError> {
        let Some(mut state) = Self::load_provider(&mut *db).await? else {
            return Ok(None);
        };
        for row in query_file!("queries/provider_resources.sql")
            .fetch_all(&mut *db)
            .await?
        {
            let policy: GrantPolicy = decode(&row.policy)?;
            let health = ResourceHealth {
                configured: row.configured != 0,
                revision: row.revision.cast_unsigned(),
                quarantined: row.quarantined != 0,
            };
            state
                .resources
                .insert(policy.resource, Resource { policy, health });
        }
        for row in query_file!("queries/provider_grants.sql")
            .fetch_all(&mut *db)
            .await?
        {
            let definition: GrantDef = decode(&row.definition)?;
            let generation = row.generation.cast_unsigned();
            let id = definition.id;
            let granted = Granted {
                definition,
                generation,
            };
            state.grants.insert(id, granted);
        }
        for row in query_file!("queries/provider_grant_history.sql")
            .fetch_all(&mut *db)
            .await?
        {
            let def: GrantDef = decode(&row.definition)?;
            state.history.insert((def.id, def.revision), def);
        }
        let mut budgets = Vec::new();
        for row in query_file!("queries/provider_budgets.sql")
            .fetch_all(&mut *db)
            .await?
        {
            budgets.push((decode(&row.node)?, decode(&row.budget)?));
        }
        let holds = state.load_jobs(db).await?;
        state.ledger =
            Book::load(budgets, holds, state.now().0).map_err(|_| NodeStoreError::Malformed)?;
        Ok(Some(state))
    }

    /// Returns what the unfinished jobs hold of their budgets.
    async fn load_jobs(
        &mut self,
        db: &mut SqliteConnection,
    ) -> Result<Vec<(HoldId, Candidate)>, NodeStoreError> {
        let mut holds = Vec::new();
        for row in query_file!("queries/provider_channels.sql")
            .fetch_all(&mut *db)
            .await?
        {
            let id = digest(row.channel)?;
            let funding = GrantChannelState {
                id: ChannelId(id),
                grant: GrantId(bytes(row.grant_id)?),
                generation: row.generation.cast_unsigned(),
                client: decode(&row.client)?,
            };
            let mut channel = empty_channel(funding);
            channel
                .book
                .proposal_nonces
                .insert((), row.nonce.cast_unsigned());
            self.channels.insert(id, channel);
        }
        for row in query_file!("queries/provider_jobs.sql")
            .fetch_all(db)
            .await?
        {
            let work = digest(row.work)?;
            let authorization = GrantJobAuthorizationV1::decode(&row.authorization)?;
            let client_signature = signature(row.client_signature)?;
            let provider_signature = signature(row.provider_signature)?;
            let admission = super::super::AdmissionRecord {
                accepted: decode(&row.accepted)?,
                dispatched: row.dispatched.as_deref().map(decode).transpose()?,
                reserved: decode(&row.charge)?,
                selection: row.selection.as_deref().map(decode).transpose()?,
            };
            let phase = if admission.dispatched.is_some() {
                JobPhase::Running
            } else {
                JobPhase::Accepted
            };
            let channel = self
                .channels
                .get_mut(&digest(row.channel)?)
                .ok_or(NodeStoreError::Malformed)?;
            if let Some(outcome) = row.outcome {
                let ended = JobTerminal {
                    proposal: (),
                    work_id: work,
                    phase,
                    outcome: GrantTerminal {
                        outcome: GrantOutcome::from_name(&outcome)
                            .ok_or(NodeStoreError::Malformed)?,
                        authorization,
                        client_signature,
                        provider_signature,
                        result: row.result.as_deref().map(decode).transpose()?,
                    },
                };
                channel.book.terminals.insert(work, ended);
            } else {
                let mut job = JobState::proposed(authorization, work, None, client_signature);
                job.stage = JobStage::stored(phase, Some(provider_signature), None)
                    .ok_or(NodeStoreError::Malformed)?;
                channel.book.jobs.insert(work, job);
                let budget = self
                    .grants
                    .get(&channel.funding.grant)
                    .map(|granted| &granted.definition)
                    .ok_or(NodeStoreError::Malformed)?
                    .budget;
                let held = Candidate::path(budget.key(), admission.reserved);
                holds.push((ledger::hold(work), held));
            }
            self.admissions.insert(work, admission);
        }
        Ok(holds)
    }

    /// Writes what [`Self::load_provider`] reads.
    pub(in crate::work_store::grant) async fn save_provider_and_clock(
        &self,
        db: &mut SqliteConnection,
    ) -> Result<(), NodeStoreError> {
        self.save_provider(db).await?;
        self.save_clock(db).await
    }

    /// Writes what `self` changed in `saved`.
    pub(in crate::work_store::grant) async fn save(
        &self,
        saved: &Self,
        db: &mut SqliteConnection,
    ) -> Result<(), NodeStoreError> {
        if self.authority != saved.authority
            || self.provider != saved.provider
            || self.configuration != saved.configuration
            || self.paid_policy != saved.paid_policy
        {
            self.save_provider(db).await?;
        }
        if self.now() != saved.now() {
            self.save_clock(db).await?;
        }
        for (id, Resource { policy, health }) in changed(&saved.resources, &self.resources) {
            let (id, policy) = (id.0.as_bytes().as_slice(), encode(policy)?);
            let revision = health.revision.cast_signed();
            query_file!(
                "queries/provider_resource_save.sql",
                id,
                policy,
                health.configured,
                revision,
                health.quarantined
            )
            .execute(&mut *db)
            .await?;
        }
        for (key, budget) in self.ledger.nodes() {
            if saved.ledger.node(*key) != Some(budget) {
                let (key, budget) = (encode(key)?, encode(budget)?);
                query_file!("queries/provider_budget_save.sql", key, budget)
                    .execute(&mut *db)
                    .await?;
            }
        }
        for (id, granted) in changed(&saved.grants, &self.grants) {
            let (id, definition) = (id.0.as_slice(), encode(&granted.definition)?);
            let generation = granted.generation.cast_signed();
            query_file!(
                "queries/provider_grant_save.sql",
                id,
                definition,
                generation
            )
            .execute(&mut *db)
            .await?;
        }
        for ((id, revision), def) in changed(&saved.history, &self.history) {
            let (id, revision) = (id.0.as_slice(), revision.0.cast_signed());
            let def = encode(def)?;
            query_file!("queries/provider_grant_history_add.sql", id, revision, def)
                .execute(&mut *db)
                .await?;
        }
        self.save_jobs(saved, &mut *db).await?;
        for (id, revision) in gone(&saved.history, &self.history) {
            let (id, revision) = (id.0.as_slice(), revision.0.cast_signed());
            query_file!("queries/provider_grant_history_forget.sql", id, revision)
                .execute(&mut *db)
                .await?;
        }
        Ok(())
    }

    async fn save_provider(&self, db: &mut SqliteConnection) -> Result<(), NodeStoreError> {
        let network = self.network.as_str();
        let authority = encode(&self.authority)?;
        let enrollment = self.provider.as_ref().map(|p| p.canonical_bytes());
        let configuration = self.configuration.as_ref();
        let revision = configuration.map(|c| c.revision.0.cast_signed());
        let document = configuration.map(|c| &c.document);
        let secrets = configuration.map(|c| encode(&c.secrets)).transpose()?;
        let paid_policy = self.paid_policy.as_ref().map(encode).transpose()?;
        query_file!(
            "queries/provider_save.sql",
            network,
            authority,
            enrollment,
            revision,
            document,
            secrets,
            paid_policy
        )
        .execute(db)
        .await?;
        Ok(())
    }

    async fn save_clock(&self, db: &mut SqliteConnection) -> Result<(), NodeStoreError> {
        let now = self.now().0.cast_signed();
        query_file!("queries/provider_clock_save.sql", now)
            .execute(db)
            .await?;
        Ok(())
    }

    async fn save_jobs(
        &self,
        saved: &Self,
        db: &mut SqliteConnection,
    ) -> Result<(), NodeStoreError> {
        for (id, channel) in &self.channels {
            let was = saved.channels.get(id);
            let id = id.as_bytes().as_slice();
            let nonce = channel.book.proposal_nonce_high_water(());
            if was.is_none_or(|was| was.book.proposal_nonce_high_water(()) != nonce) {
                let grant = channel.funding.grant.0.as_slice();
                let generation = channel.funding.generation.cast_signed();
                let client = encode(&channel.funding.client)?;
                let nonce = nonce.cast_signed();
                query_file!(
                    "queries/provider_channel_save.sql",
                    id,
                    grant,
                    generation,
                    client,
                    nonce
                )
                .execute(&mut *db)
                .await?;
            }
            for work in channel
                .book
                .jobs
                .keys()
                .chain(channel.book.terminals.keys())
            {
                let ended = channel.book.terminals.get(work);
                let admission = self.admissions.get(work).ok_or(NodeStoreError::Malformed)?;
                if was.is_some_and(|was| was.book.terminals.get(work) == ended)
                    && saved.admissions.get(work) == Some(admission)
                {
                    continue;
                }
                let (authorization, client, provider) = match (channel.book.jobs.get(work), ended) {
                    (_, Some(JobTerminal { outcome, .. })) => (
                        outcome.authorization,
                        outcome.client_signature,
                        Some(outcome.provider_signature),
                    ),
                    (Some(job), None) => (
                        *job.authorization(),
                        job.client_signature(),
                        job.provider_signature(),
                    ),
                    (None, None) => return Err(NodeStoreError::Malformed),
                };
                let provider = provider.ok_or(NodeStoreError::Malformed)?;
                let work = work.as_bytes().as_slice();
                let authorization = authorization.encode();
                let (client, provider) = (client.bytes(), provider.bytes());
                let (client, provider) = (client.as_slice(), provider.as_slice());
                let charge = encode(&admission.reserved)?;
                let selection = admission.selection.as_ref().map(encode).transpose()?;
                let accepted = encode(&admission.accepted)?;
                let dispatched = admission.dispatched.as_ref().map(encode).transpose()?;
                let outcome = ended.map(|ended| ended.outcome.outcome.name());
                let result = ended.and_then(|ended| ended.outcome.result.as_ref());
                let result = result.map(encode).transpose()?;
                query_file!(
                    "queries/provider_job_save.sql",
                    work,
                    id,
                    authorization,
                    client,
                    provider,
                    charge,
                    selection,
                    accepted,
                    dispatched,
                    outcome,
                    result
                )
                .execute(&mut *db)
                .await?;
            }
        }
        for work in gone(&saved.admissions, &self.admissions) {
            let work = work.as_bytes().as_slice();
            query_file!("queries/provider_job_forget.sql", work)
                .execute(&mut *db)
                .await?;
        }
        for channel in gone(&saved.channels, &self.channels) {
            let channel = channel.as_bytes().as_slice();
            query_file!("queries/provider_channel_forget.sql", channel)
                .execute(&mut *db)
                .await?;
        }
        Ok(())
    }
}

/// The entries that `next` adds to `saved` or has changed.
fn changed<'a, K: Ord, V: PartialEq>(
    saved: &'a BTreeMap<K, V>,
    next: &'a BTreeMap<K, V>,
) -> impl Iterator<Item = (&'a K, &'a V)> {
    next.iter()
        .filter(|(key, value)| saved.get(key) != Some(value))
}
/// The keys of `saved` that `next` no longer has.
fn gone<'a, K: Ord, V>(
    saved: &'a BTreeMap<K, V>,
    next: &'a BTreeMap<K, V>,
) -> impl Iterator<Item = &'a K> {
    saved.keys().filter(|key| !next.contains_key(key))
}
