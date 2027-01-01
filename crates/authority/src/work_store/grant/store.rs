//! The provider's authority, grants and accounting, held in memory and saved
//! to the home's database. Every step is one transaction, and its caller acts
//! on it only once that is saved.
use super::state::{Granted, State};
use super::{
    ChannelId, GrantId, GrantJobAuthorizationV1, GrantOutcome, NodeStoreError, SignedResult, ledger,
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
use hellas_rpc::ProviderEnrollmentBundle;
#[cfg(any(test, feature = "test-support"))]
use hellas_rpc::protocol::invocation::PreparedInvocation;
use hellas_storage::Transaction as _;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
mod bootstrap;
pub use bootstrap::{OwnerApproval, PreparedBootstrap, ProviderLease};
#[cfg(test)]
mod tests;

pub(crate) const MAX_OPEN_JOBS: usize = ledger::MAX_CONCURRENT as usize;
/// Request and response bodies are never stored here.
pub struct NodeStore {
    clock: super::clock::ClockBound,
    /// Nobody else writes this provider while this store holds it; `None`
    /// once closed.
    lease: Option<ProviderLease>,
    pub(super) state: State,
    /// What the database holds is not known: a write failed or was cancelled
    /// before it reported its outcome.
    unsettled: bool,
    /// Jobs that nobody runs and whose ending is not saved.
    abandoned: BTreeSet<Digest>,
    pub(super) executions: BTreeMap<Digest, super::execution::ActiveExecution>,
    pub(super) deliveries: Vec<(
        hellas_auth::authority::PrincipalId,
        super::delivery::DeliveryEntry,
    )>,
}
impl NodeStore {
    /// Let another owner open this provider. This store then only refuses.
    pub fn close(&mut self) {
        self.lease = None;
    }

    pub async fn open(
        lease: ProviderLease,
        network: NetworkId,
        provider: Option<ProviderEnrollmentBundle>,
        now: UnixMillis,
    ) -> Result<Self, NodeStoreError> {
        let clock = super::clock::ClockBound::new()?;
        let state = lease.load().await?.ok_or(NodeStoreError::Uninitialized)?;
        if state.network != network {
            return Err(NodeStoreError::Network);
        }
        if provider.is_some() && state.provider != provider {
            return Err(GrantError::Audience.into());
        }
        let mut store = Self::with(lease, clock, state);
        // Work never runs twice: what the last owner left unfinished ends here.
        store.abandoned = store.state.open_jobs().collect();
        store.settle(now).await?;
        Ok(store)
    }
    pub fn state(&self) -> &State {
        &self.state
    }
    /// See [`hellas_storage::home::HomeDatabase::pause_next_commit`]. `None`
    /// once closed.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) async fn pause_next_commit(
        &self,
    ) -> Option<(
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    )> {
        let database = self.lease.as_ref()?.database();
        Some(database.pause_next_commit().await)
    }
    /// Learn what the database holds if a write left that unknown, and end the
    /// jobs that nobody runs. Whoever takes the writer does this before
    /// reading the state.
    pub(crate) async fn settle(&mut self, now: UnixMillis) -> Result<(), NodeStoreError> {
        let lease = self.lease.as_ref().ok_or(NodeStoreError::Closed)?;
        if self.unsettled {
            let saved = lease.load().await?.ok_or(NodeStoreError::Uninitialized)?;
            // Whoever proposed a job that is new here was told that it failed,
            // so it was never started.
            let is_new = |job| self.state.ledger().hold(ledger::hold(job)).is_none();
            self.abandoned = saved
                .open_jobs()
                .filter(|job| self.abandoned.contains(job) || is_new(*job))
                .collect();
            self.state = saved;
            self.unsettled = false;
            let now = now.max(self.state.now());
            self.refresh_executions(now);
            self.refresh_deliveries(now);
        }
        if !self.abandoned.is_empty() {
            let abandoned = self.abandoned.clone();
            self.save(now, |next, now| {
                let mut jobs = abandoned.iter();
                jobs.try_for_each(|work| next.abandon(*work, now))
            })
            .await?;
            self.abandoned.clear();
        }
        Ok(())
    }
    pub(crate) fn time(&self, now: UnixMillis) -> Result<UnixMillis, NodeStoreError> {
        let now = now.max(self.state.now());
        self.clock.check(now)?;
        Ok(now)
    }
    pub(crate) async fn administer_authority(
        &mut self,
        caller: &hellas_auth::authority::AuthenticatedCaller,
        command: hellas_auth::authority::AdministrationCommand,
        now: UnixMillis,
    ) -> Result<hellas_auth::authority::AdministrationRecord, NodeStoreError> {
        self.commit(now, |next, now| {
            Ok(next.authority.administer(caller, command, now)?)
        })
        .await
    }
    /// Authenticated discovery accepts an existing stale generation without
    /// mutating grant terms, channel identity, allowance or nonce high-water.
    pub(crate) fn standing(
        &self,
        locator: StandingLocator,
        signer: &ProducerSigningKey,
        addresses: Vec<SocketAddr>,
        now: UnixMillis,
    ) -> Result<Standing, NodeStoreError> {
        let granted = self
            .state
            .granted(locator.grant)
            .filter(|granted| locator.generation <= granted.generation)
            .ok_or(GrantError::Unauthorized)?;
        if locator.provider != self.state.provider()?.content_id() {
            return Err(GrantError::Unauthorized.into());
        }
        let now = self.time(now)?;
        Ok(Standing {
            offer: self.offer(granted, signer, addresses, now)?,
            now,
            nodes: vec![self.allowance(granted.definition.budget, now)?],
        })
    }
    /// Private projection for authenticated standing or checked Work administration.
    pub(crate) fn offer(
        &self,
        granted: &Granted,
        signer: &ProducerSigningKey,
        addresses: Vec<SocketAddr>,
        now: UnixMillis,
    ) -> Result<SignedOffer, NodeStoreError> {
        let offer = SignedOffer::sign(
            Offer {
                network: self.state.network,
                provider: self.state.provider()?.clone(),
                grant: granted.definition.clone(),
                generation: granted.generation,
                sequence: granted.definition.revision.0,
                valid_until: UnixMillis(now.max(self.state.now()).0.saturating_add(300_000)),
                addresses,
            },
            signer,
        )?;
        Ok(offer)
    }
    /// What `budget` and every budget above it still allow.
    pub(crate) fn allowances(
        &self,
        budget: BudgetNode,
        now: UnixMillis,
    ) -> Result<Vec<NodeAllowance>, NodeStoreError> {
        ledger::path(self.state.ledger(), budget)?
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
        self.settle(now).await?;
        let now = now.max(self.state.now());
        let execution = super::ExecutionRecord::capture(&self.state, application, a.grant_id, now)?;
        if signer.public_key()
            != PublicKey::Secp256k1(grant_producer(self.state.provider()?)?.to_bytes())
        {
            return Err(GrantError::Signature.into());
        }
        let client = crate::model::grant::ChannelClient::recorded(execution.caller())?;
        let id = self.authenticate_proposal(&a, client, &client_signature)?;
        if let Some(signature) = self.precheck_acceptance(id, &a, client, &client_signature, now)? {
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
        Ok(self
            .accept_checked(a, client_signature, facts, execution, signer, now)
            .await?
            .0)
    }

    pub(crate) async fn accept_checked(
        &mut self,
        a: GrantJobAuthorizationV1,
        client_signature: Signature,
        facts: hellas_rpc::protocol::invocation::AdmissionFacts,
        execution: super::ExecutionRecord,
        signer: &ProducerSigningKey,
        now: UnixMillis,
    ) -> Result<(Signature, Charge), NodeStoreError> {
        let id = grant_work_id(self.state.network(), &a);
        let policy = self.state.policy_for(&a)?;
        let charge = super::admission::reserve_for_selection(policy, facts.fetch(), &a)?;
        let provider_signature = signer.sign_digest(id).map_err(|_| GrantError::Signature)?;
        let admission = super::AdmissionRecord {
            accepted: execution,
            dispatched: None,
            reserved: charge,
            selection: facts.fetch(),
        };
        self.commit(now, |next, now| {
            next.accept(a, client_signature, provider_signature, admission, now)
        })
        .await?;
        Ok((provider_signature, charge))
    }
    /// Verify ownership without requiring the proposal's terms to remain current.
    pub(crate) fn authenticate_proposal(
        &self,
        a: &GrantJobAuthorizationV1,
        client: crate::model::grant::ChannelClient,
        client_signature: &Signature,
    ) -> Result<Digest, NodeStoreError> {
        let id = grant_work_id(self.state.network(), a);
        self.state.check_channel(a, client)?;
        hellas_auth::signature::verify_digest_signature(
            &client.node.public_key(),
            client_signature,
            id,
        )
        .map_err(|_| GrantError::Signature)?;
        Ok(id)
    }

    /// Probe an uncertain proposal without its body. `id` comes from
    /// [`Self::authenticate_proposal`]. Known work returns its original
    /// co-signature before current admission checks. An unknown expired proposal
    /// is conclusively refused before input decode. `client` is the channel's
    /// principal and the node key its credential binds.
    pub(crate) fn precheck_acceptance(
        &self,
        id: Digest,
        a: &GrantJobAuthorizationV1,
        client: crate::model::grant::ChannelClient,
        client_signature: &Signature,
        now: UnixMillis,
    ) -> Result<Option<Signature>, NodeStoreError> {
        if let Some(channel) = self.state.channel(a.channel_id) {
            if let Some(job) = channel.job_book().job_by_id(id) {
                if job.authorization() == a && job.client_signature() == *client_signature {
                    return Ok(Some(
                        job.provider_signature().ok_or(NodeStoreError::Malformed)?,
                    ));
                }
                return Err(GrantError::Signature.into());
            }
            if let Some(t) = channel.job_book().terminal_by_id(id) {
                if t.outcome.authorization == *a && t.outcome.client_signature == *client_signature
                {
                    return Ok(Some(t.outcome.provider_signature));
                }
                return Err(GrantError::Signature.into());
            }
        }
        self.state
            .check_terms(a, client, now.max(self.state.now()))?;
        Ok(None)
    }
    pub(crate) async fn dispatch(
        &mut self,
        application: (&hellas_auth::authority::AuthenticatedCaller, GrantId),
        channel: ChannelId,
        work: Digest,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let now = now.max(self.state.now());
        let allowance = self
            .state
            .channel_binding(channel)
            .ok_or(GrantError::Unauthorized)?
            .grant;
        let execution = super::ExecutionRecord::capture(&self.state, application, allowance, now)?;
        let admission = self
            .state
            .admission(channel, work)
            .ok_or(NodeStoreError::Malformed)?;
        if !admission.accepted.same_application(&execution) {
            return Err(GrantError::Unauthorized.into());
        }
        if admission.dispatched.is_some() {
            return Ok(());
        }
        self.commit(now, |next, now| {
            next.dispatch(channel, work, execution, now)
        })
        .await
    }
    pub(crate) async fn finish(
        &mut self,
        channel: ChannelId,
        work: Digest,
        outcome: GrantOutcome,
        result: Option<SignedResult>,
        observation: UsageObservation,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.commit(now, |next, now| {
            next.end(channel, work, outcome, result, observation, now)
        })
        .await
    }
    pub(crate) async fn release(
        &mut self,
        channel: ChannelId,
        work: Digest,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let (outcome, observation) = (GrantOutcome::Released, UsageObservation::Unknown);
        self.finish(channel, work, outcome, None, observation, now)
            .await
    }
    /// Nobody runs this job any more and its ending could not be saved. Whoever
    /// takes the writer next ends it.
    pub(crate) fn abandon(&mut self, work: Digest) {
        self.abandoned.insert(work);
    }
    /// Take one step and save it before the caller may act on it. `step` may
    /// leave a state half changed when it fails; that state is dropped.
    pub(crate) async fn commit<T>(
        &mut self,
        now: UnixMillis,
        step: impl FnOnce(&mut State, UnixMillis) -> Result<T, NodeStoreError>,
    ) -> Result<T, NodeStoreError> {
        self.settle(now).await?;
        self.save(now, step).await
    }
    async fn save<T>(
        &mut self,
        now: UnixMillis,
        step: impl FnOnce(&mut State, UnixMillis) -> Result<T, NodeStoreError>,
    ) -> Result<T, NodeStoreError> {
        let now = self.time(now)?;
        let mut next = self.state.clone();
        next.ledger.advance(now.0);
        let done = step(&mut next, now)?;
        next.prune();
        // Observe elapsed deadlines against the old state before an extension
        // can make it current again. A new grant cannot revive an old response
        // or execution whose authority already expired.
        self.refresh_executions(now);
        self.refresh_deliveries(now);
        let lease = self.lease.as_ref().ok_or(NodeStoreError::Closed)?;
        let mut tx = lease.database().write().await?;
        next.save(&self.state, tx.connection()).await?;
        self.unsettled = true;
        tx.commit().await?;
        self.state = next;
        self.unsettled = false;
        self.refresh_executions(now);
        self.refresh_deliveries(now);
        Ok(done)
    }
}
impl State {
    /// Forget what nothing refers to any more. Nonce high water and old
    /// generations remain, so a forgotten job cannot be replayed.
    pub(super) fn prune(&mut self) {
        let now = self.now();
        for c in self.channels.values_mut() {
            c.book
                .terminals
                .retain(|_, t| t.outcome.authorization.delivery_deadline_ms >= now);
        }
        // A generation reset makes the previous channel unreachable: the
        // channel id embeds the generation and admission rejects a stale one.
        // A current-generation channel keeps its proposal nonce high-water.
        let Self {
            channels, grants, ..
        } = self;
        channels.retain(|_, c| {
            grants
                .get(&c.funding.grant)
                .is_some_and(|granted| granted.generation == c.funding.generation)
                || c.book.jobs().next().is_some()
                || c.book.terminals().next().is_some()
        });
        let retained: BTreeSet<_> = self
            .channels
            .values()
            .flat_map(|c| {
                c.book
                    .jobs()
                    .map(|j| j.work_id())
                    .chain(c.book.terminals().map(|t| t.work_id))
            })
            .collect();
        self.admissions.retain(|id, _| retained.contains(id));
        let live: BTreeSet<_> = self
            .channels
            .values()
            .flat_map(|c| {
                c.book
                    .jobs()
                    .map(|j| (j.authorization().grant_id, j.authorization().grant_revision))
                    .chain(c.book.terminals().map(|t| {
                        (
                            t.outcome.authorization.grant_id,
                            t.outcome.authorization.grant_revision,
                        )
                    }))
            })
            .collect();
        self.history.retain(|key, _| live.contains(key));
    }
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

/// What a job that ran is charged when nothing says what it used: a metered
/// generation by the size of its request.
pub(crate) fn unread_usage(
    selection: Option<hellas_rpc::protocol::invocation::fetch::FetchSelection>,
    reserved: Charge,
) -> UsageObservation {
    let Some((_, request_bytes)) = selection.and_then(|s| s.metered()) else {
        return UsageObservation::Unknown;
    };
    let mut charge = reserved;
    charge.set(Meter::InputTokens, request_bytes.max(1));
    charge.set(Meter::CachedInputTokens, 0);
    charge.set(Meter::CacheWriteTokens, 0);
    charge.set(Meter::UsdMicros, 0);
    UsageObservation::Observed(charge)
}
