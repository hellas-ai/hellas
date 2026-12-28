//! Node authority and Work accounting share one durable writer. Every exported
//! acceptance is backed by one transaction covering its entire budget path.
//! Power mode also flushes that commit before export.
#[cfg(any(test, feature = "test-support"))]
use super::GrantOutcome;
use super::database::ProviderDb;
use super::state::{Change, State};
use super::{
    ChannelId, GrantCommand, GrantDecision, GrantDuplicate, GrantEffect, GrantFacts, GrantId,
    GrantJobAuthorizationV1, NodeStoreError, Serialize, SignedResult, decide_grant, ledger,
};
#[cfg(any(test, feature = "test-support"))]
use crate::model::grant::records::grant_producer;
use crate::model::grant::standing::{CounterAllowance, NodeAllowance, Standing, StandingLocator};
use crate::model::grant::{
    budget::{BudgetNode, Charge, Meter, UsageObservation, Window},
    grant_work_id,
    records::{GrantError, Offer, SignedOffer},
};
use hellas_admission::Revision;
#[cfg(any(test, feature = "test-support"))]
use hellas_auth::PublicKey;
use hellas_auth::authority::UnixMillis;
use hellas_auth::{Digest, ProducerSigningKey, Signature};
#[cfg(any(test, feature = "test-support"))]
use hellas_channel::job::WorkContext;
use hellas_kernel::NetworkId;
use hellas_private::StoreLocation;
use hellas_rpc::ProviderEnrollmentBundle;
#[cfg(any(test, feature = "test-support"))]
use hellas_rpc::protocol::invocation::PreparedInvocation;
use hellas_rpc::protocol::value::{decode_canonical_bounded, encode_bounded};
use std::path::Path;
mod bootstrap;
pub use bootstrap::{OwnerApproval, PreparedBootstrap, StartupLock};
#[cfg(test)]
mod tests;

pub(crate) const MAX_OPEN_JOBS: usize = ledger::MAX_CONCURRENT as usize;
const MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;

/// Both profiles deliberately keep bodies outside this store.
pub struct NodeStore {
    clock: super::clock::ClockBound,
    db: ProviderDb,
    _identity_lock: Option<bootstrap::IdentityLock>,
    pub(super) state: State,
    pub(super) executions: std::collections::BTreeMap<Digest, super::execution::ActiveExecution>,
    pub(super) deliveries: Vec<(
        hellas_auth::authority::PrincipalId,
        super::delivery::DeliveryEntry,
    )>,
}
impl NodeStore {
    /// Release the database before returning identity ownership to another opener.
    pub async fn close(&mut self) {
        self.db.inner.close().await;
        self._identity_lock.take();
    }

    /// Read checked facts without retaining database ownership.
    pub async fn into_state(mut self) -> State {
        self.close().await;
        self.state
    }

    pub async fn open(
        directory: &StoreLocation,
        network: NetworkId,
        provider: Option<ProviderEnrollmentBundle>,
        now: UnixMillis,
    ) -> Result<Self, NodeStoreError> {
        let mut store = Self::open_initialized(directory, network).await?;
        if provider
            .as_ref()
            .is_some_and(|expected| store.state.provider.as_ref() != Some(expected))
        {
            store.close().await;
            return Err(GrantError::Audience.into());
        }
        // Never rerun after opening. Recovery goes through the same pure grant
        // decision and makes reopening idempotent across mid-recovery crashes.
        let plan = store.planner(now)?.recover()?;
        store.apply_decision(plan).await?;
        Ok(store)
    }
    pub fn state(&self) -> &State {
        &self.state
    }
    pub(crate) fn time(&self, now: UnixMillis) -> Result<UnixMillis, NodeStoreError> {
        let now = now.max(self.state.now());
        self.clock.check(now)?;
        Ok(now)
    }
    pub(crate) fn check_authority(&self) -> Result<(), NodeStoreError> {
        self.db.inner.check_authority()?;
        Ok(())
    }
    pub(crate) async fn administer_authority(
        &mut self,
        caller: &hellas_auth::authority::AuthenticatedCaller,
        command: hellas_auth::authority::AdministrationCommand,
        now: UnixMillis,
    ) -> Result<hellas_auth::authority::AdministrationRecord, NodeStoreError> {
        self.check_authority()?;
        let record = self
            .state
            .authority
            .record_administration(caller, command, now)?;
        use hellas_auth::authority::{AdministrationCommand, CredentialCommand, GrantCommand};
        let revoking = matches!(
            record.command(),
            AdministrationCommand::Grant(GrantCommand::Revoke { .. })
                | AdministrationCommand::Credential(CredentialCommand::Revoke { .. })
        );
        self.commit(now, Change::Authority(record.clone()), !revoking)
            .await?;
        Ok(record)
    }
    /// Authenticated discovery accepts an existing stale generation without
    /// mutating grant terms, channel identity, allowance or nonce high-water.
    pub(crate) fn standing(
        &self,
        locator: StandingLocator,
        signer: &ProducerSigningKey,
        addresses: Vec<String>,
        now: UnixMillis,
    ) -> Result<Standing, NodeStoreError> {
        if locator.provider != self.state.provider()?.content_id()
            || self
                .state
                .generation(locator.grant)
                .is_none_or(|g| locator.generation > g)
        {
            return Err(GrantError::Unauthorized.into());
        }
        let now = self.time(now)?;
        let offer = self.offer(locator.grant, signer, addresses, now)?;
        let nodes = self.allowances(locator.grant, false, now)?;
        Ok(Standing { offer, now, nodes })
    }
    /// Private projection for authenticated standing or checked Work administration.
    pub(crate) fn offer(
        &self,
        grant: GrantId,
        signer: &ProducerSigningKey,
        addresses: Vec<String>,
        now: UnixMillis,
    ) -> Result<SignedOffer, NodeStoreError> {
        let def = self.state.grant(grant).ok_or(GrantError::Unauthorized)?;
        let generation = self
            .state
            .generation(grant)
            .ok_or(GrantError::Unauthorized)?;
        let offer = SignedOffer::sign(
            Offer {
                network: self.state.network,
                provider: self.state.provider()?.clone(),
                grant: def.clone(),
                generation,
                sequence: def.revision.0,
                valid_until: UnixMillis(now.max(self.state.now()).0.saturating_add(300_000)),
                addresses,
            },
            signer,
        )?;
        Ok(offer)
    }
    pub(crate) fn allowances(
        &self,
        grant: GrantId,
        include_ancestors: bool,
        now: UnixMillis,
    ) -> Result<Vec<NodeAllowance>, NodeStoreError> {
        let def = self.state.grant(grant).ok_or(GrantError::Unauthorized)?;
        let visible = if include_ancestors {
            ledger::path(self.state.ledger(), def.budget)?
        } else {
            vec![def.budget]
        };
        visible
            .into_iter()
            .map(|id| self.allowance(id, now))
            .collect()
    }
    pub(crate) fn allowance(
        &self,
        id: BudgetNode,
        now: UnixMillis,
    ) -> Result<NodeAllowance, NodeStoreError> {
        let now = now.max(self.state.now());
        let book = self.state.ledger();
        let node = book
            .node(id.key())
            .ok_or(ledger::LedgerError::UnknownNode)?;
        let ancestors = ledger::path(book, id)?;
        let active = |id: BudgetNode| book.reserved(id.key(), Meter::Requests);
        let mut concurrent_remaining = ledger::concurrent(node.spec());
        for ancestor in &ancestors {
            let capacity = book
                .node(ancestor.key())
                .ok_or(ledger::LedgerError::UnknownNode)?
                .spec();
            concurrent_remaining = concurrent_remaining.min(
                u64::from(ledger::concurrent(capacity)).saturating_sub(active(*ancestor)) as u16,
            );
        }
        let mut counters = Vec::with_capacity(Meter::ALL.len() * Window::CALENDAR.len());
        for meter in Meter::ALL {
            for window in Window::CALENDAR {
                let counter = node.counter_at(meter, window, now.0);
                let limit = ledger::limits(node.spec())
                    .iter()
                    .find(|l| l.meter == meter && l.window == window)
                    .map(|l| l.amount);
                let remaining = ancestors
                    .iter()
                    .filter_map(|id| {
                        let limit = *ledger::limits(book.node(id.key())?.spec())
                            .iter()
                            .find(|l| l.meter == meter && l.window == window)?;
                        ledger::remaining(book, *id, limit, now)
                    })
                    .min();
                counters.push(CounterAllowance {
                    meter,
                    window,
                    window_id: counter.window_id,
                    used: counter.used,
                    reserved: book.reserved(id.key(), meter),
                    limit,
                    remaining,
                });
            }
        }
        Ok(NodeAllowance {
            node: id,
            concurrent_limit: ledger::concurrent(node.spec()),
            active: active(id) as u16,
            concurrent_remaining,
            counters,
        })
    }
    pub(crate) async fn tick(&mut self, now: UnixMillis) -> Result<(), NodeStoreError> {
        if now > self.state.now() {
            // Unlike cold recovery, admission ticks can be requested repeatedly
            // and must not spend the reserve for outstanding obligations.
            self.commit(now, Change::Clock, true).await?;
        }
        Ok(())
    }

    /// Verifies the signed request and exact current policy before committing
    /// Accepted plus ancestor reserves. Duplicate retries return the original
    /// signature without extending deadlines or reserving again.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) async fn accept(
        &mut self,
        application: (&hellas_auth::authority::AuthenticatedCaller, GrantId),
        a: GrantJobAuthorizationV1,
        client_signature: Signature,
        input: &PreparedInvocation,
        signer: &ProducerSigningKey,
        now: UnixMillis,
    ) -> Result<Signature, NodeStoreError> {
        let now = now.max(self.state.now());
        self.check_authority()?;
        let execution = super::ExecutionRecord::capture(&self.state, application, a.grant_id, now)?;
        if signer.public_key()
            != PublicKey::Secp256k1(grant_producer(self.state.provider()?)?.to_bytes())
        {
            return Err(GrantError::Signature.into());
        }
        let client = crate::model::grant::ChannelClient::recorded(execution.caller())?;
        if let Some(signature) = self
            .precheck_acceptance(&a, client, &client_signature, now)
            .await?
        {
            return Ok(signature);
        }
        let context = WorkContext {
            network: self.state.network(),
            channel: a.channel_id.0,
            client: client.signer(),
            provider: grant_producer(self.state.provider()?)?,
        };
        let policy = self.state.policy_for(&a)?;
        let facts = hellas_channel::job::check_input(
            &context,
            &(&a).into(),
            &policy.invocation_policy,
            input,
        )?;
        self.accept_checked(a, client_signature, facts, execution, signer, now)
            .await
    }

    pub(crate) async fn accept_checked(
        &mut self,
        a: GrantJobAuthorizationV1,
        client_signature: Signature,
        facts: hellas_rpc::protocol::invocation::AdmissionFacts,
        execution: super::ExecutionRecord,
        signer: &ProducerSigningKey,
        now: UnixMillis,
    ) -> Result<Signature, NodeStoreError> {
        let planner = self.planner(now)?;
        let id = grant_work_id(self.state.network(), &a);
        let plan = planner.accept(GrantCommand {
            authorization: a,
            client_signature,
            provider_signature: signer.sign_digest(id).map_err(|_| GrantError::Signature)?,
            selection: facts.fetch(),
            execution,
        })?;
        self.apply_decision(plan).await
    }
    /// Verify ownership without requiring the proposal's terms to remain current.
    pub(crate) fn authenticate_proposal(
        &self,
        a: &GrantJobAuthorizationV1,
        client: crate::model::grant::ChannelClient,
        client_signature: &Signature,
    ) -> Result<Digest, NodeStoreError> {
        self.check_authority()?;
        self.state
            .authenticate_proposal(a, client, client_signature)
    }

    /// Probe an uncertain proposal without its body. Authenticate first; known
    /// work returns its original co-signature before current admission checks.
    /// An unknown expired proposal is conclusively refused before input decode.
    /// `client` is the channel's principal and the node key its credential binds.
    pub(crate) async fn precheck_acceptance(
        &mut self,
        a: &GrantJobAuthorizationV1,
        client: crate::model::grant::ChannelClient,
        client_signature: &Signature,
        now: UnixMillis,
    ) -> Result<Option<Signature>, NodeStoreError> {
        self.check_authority()?;
        match decide_grant(&self.state, now).precheck(a, client, client_signature)? {
            GrantDuplicate::Accepted(sig) => Ok(Some(sig)),
            GrantDuplicate::Unknown { at } => {
                // Persist the authenticated observation before any terms refusal.
                self.tick(at).await?;
                self.state.check_terms(a, client, at)?;
                Ok(None)
            }
        }
    }
    pub(crate) async fn dispatch(
        &mut self,
        application: (&hellas_auth::authority::AuthenticatedCaller, GrantId),
        channel: ChannelId,
        work: Digest,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.check_authority()?;
        let now = self.time(now)?;
        let allowance = self
            .state
            .channel_binding(channel)
            .ok_or(GrantError::Unauthorized)?
            .grant;
        let execution = super::ExecutionRecord::capture(&self.state, application, allowance, now)?;
        let plan = decide_grant(&self.state, now).dispatch(channel, work, execution)?;
        self.apply_decision(plan).await
    }
    pub(crate) async fn complete_work(
        &mut self,
        channel: ChannelId,
        work: Digest,
        result: Option<SignedResult>,
        observation: UsageObservation,
        now: UnixMillis,
    ) -> Result<super::CompleteOutcome, NodeStoreError> {
        let plan = self
            .planner(now)?
            .complete(channel, work, result, observation)?;
        self.apply_decision(plan).await
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) async fn finish(
        &mut self,
        channel: ChannelId,
        work: Digest,
        outcome: GrantOutcome,
        result: Option<SignedResult>,
        observation: UsageObservation,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.commit(
            now,
            Change::Terminal {
                channel,
                work,
                outcome,
                result,
                observation,
            },
            false,
        )
        .await
    }
    #[cfg(test)]
    pub(crate) async fn release(
        &mut self,
        channel: ChannelId,
        work: Digest,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.commit(
            now,
            Change::Terminal {
                channel,
                work,
                outcome: GrantOutcome::Released,
                result: None,
                observation: UsageObservation::Unknown,
            },
            false,
        )
        .await
    }
    pub(super) async fn commit(
        &mut self,
        now: UnixMillis,
        change: Change,
        new_obligation: bool,
    ) -> Result<(), NodeStoreError> {
        let plan = self.planner(now)?.apply(&[change], new_obligation)?;
        self.apply_decision(plan).await
    }
    pub(super) async fn commit_changes(
        &mut self,
        now: UnixMillis,
        changes: Vec<Change>,
        new_obligation: bool,
    ) -> Result<(), NodeStoreError> {
        let plan = self.planner(now)?.apply(&changes, new_obligation)?;
        drop(changes);
        self.apply_decision(plan).await
    }
    fn planner(&self, now: UnixMillis) -> Result<GrantFacts<'_>, NodeStoreError> {
        self.check_authority()?;
        Ok(decide_grant(&self.state, self.time(now)?))
    }

    fn refresh_active(&mut self, at: UnixMillis) {
        self.refresh_executions(at);
        self.refresh_deliveries(at);
    }

    async fn apply_decision<T>(&mut self, plan: GrantDecision<T>) -> Result<T, NodeStoreError> {
        if let Some(GrantEffect {
            next,
            new_obligation,
        }) = plan.transition
        {
            let at = next.now();
            self.refresh_active(at);
            let mut cancellation = self.cancel_on_failure();
            let result = self
                .db
                .commit(Some(&self.state), &next, new_obligation)
                .await;
            // Only a dropped or uncertain write invalidates active work.
            if self.db.inner.check_authority().is_ok() {
                cancellation.0.clear();
            }
            result?;
            self.state = *next;
            self.refresh_active(at);
        }
        Ok(plan.status)
    }
}

impl State {
    /// Terminal pruning follows the observed clock. Nonce high
    /// water and old generations remain, so pruning cannot permit replay.
    pub(super) fn prune(&mut self) {
        let now = self.now();
        for c in self.channels.values_mut() {
            c.book
                .terminals
                .retain(|_, t| t.outcome.authorization.delivery_deadline_ms >= now);
        }
        // A generation reset makes the previous channel unreachable: the
        // channel id embeds the generation and admission rejects a stale one.
        // Retire superseded channels once they hold no job or retained
        // terminal so repeated resets cannot exhaust MAX_CHANNELS. A
        // current-generation channel keeps its proposal nonce high-water.
        self.channels.retain(|_, c| {
            self.generations.get(&c.funding.grant) == Some(&c.funding.generation)
                || !c.book.jobs.is_empty()
                || !c.book.terminals.is_empty()
        });
        let mut retained = std::collections::BTreeSet::new();
        let mut live = std::collections::BTreeSet::new();
        for c in self.channels.values() {
            let jobs = c.book.jobs().map(|j| (j.work_id(), j.authorization()));
            let terminals = c
                .book
                .terminals()
                .map(|t| (t.work_id, &t.outcome.authorization));
            for (work, a) in jobs.chain(terminals) {
                retained.insert(work);
                live.insert((a.grant_id, a.grant_revision));
            }
        }
        self.admissions.retain(|id, _| retained.contains(id));
        self.history.retain(|key, _| live.contains(key));
    }
}
pub(super) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, NodeStoreError> {
    encode_bounded(value, MAX_RECORD_BYTES).map_err(Into::into)
}
pub(super) fn decode<T: serde::de::DeserializeOwned + Serialize>(
    bytes: &[u8],
) -> Result<T, NodeStoreError> {
    decode_canonical_bounded(bytes, MAX_RECORD_BYTES).map_err(Into::into)
}

/// Application-specific resource and token constraints remain in authority.
/// A metered generation reserves its output-token bound and one token on each
/// input meter, so a used-up input or cached-input budget refuses the next
/// request (see `budget::overran`).
pub(crate) fn resource_charge(
    selection: Option<hellas_rpc::protocol::invocation::fetch::FetchSelection>,
) -> Charge {
    let mut charge = Charge::default();
    charge.set(Meter::Requests, 1);
    let output = selection
        .and_then(|s| s.metered())
        .map_or(0, |(cap, _)| cap);
    if output > 0 {
        charge.set(Meter::OutputTokens, output);
        charge.set(Meter::InputTokens, 1);
        charge.set(Meter::CachedInputTokens, 1);
        charge.set(Meter::CacheWriteTokens, 1);
    }
    charge
}

pub(crate) fn charge_for_request_size(reserved: Charge, request_bytes: u64) -> Charge {
    let mut charge = reserved;
    charge.set(Meter::InputTokens, request_bytes.max(1));
    charge.set(Meter::CachedInputTokens, 0);
    charge.set(Meter::CacheWriteTokens, 0);
    charge.set(Meter::UsdMicros, 0);
    charge
}
