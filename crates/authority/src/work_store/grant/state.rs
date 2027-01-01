use super::ledger::{self, LedgerError};
use super::{
    ChannelId, GrantChannelState, GrantId, GrantJobAuthorizationV1, GrantOutcome, GrantTerminal,
    NodeStoreError, Signature, SignedResult,
};
use crate::model::grant::{
    ChannelClient,
    budget::{BudgetDef, BudgetNode, Limit, Meter, Usage, UsageObservation, overran},
    configuration::ConfigurationDocument,
    grant_channel_id, grant_work_id,
    records::{GrantDef, GrantError, GrantPolicy},
};
use hellas_admission::Revision;
use hellas_admission::{Ask, Book, Discharged, Queue};
use hellas_auth::Digest;
use hellas_auth::authority::{AuthorityState, ResourceId, UnixMillis};
use hellas_channel::model::paid_policy::StoredPaidPolicy;
use hellas_channel::work_store::channel::funding::GrantFunding;
use hellas_channel::work_store::{
    Channel, JobBook, JobPhase, JobStage, JobState, JobTerminal, Role,
};
use hellas_kernel::NetworkId;
use hellas_rpc::ProviderEnrollmentBundle;
use std::collections::BTreeMap;
use std::ops::Bound;

mod rows;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub(super) network: NetworkId,
    pub(super) configuration: Option<ConfigurationDocument>,
    pub(super) authority: AuthorityState,
    pub(super) paid_policy: Option<StoredPaidPolicy>,
    pub(super) provider: Option<ProviderEnrollmentBundle>,
    pub(super) grants: BTreeMap<GrantId, Granted>,
    pub(super) channels: BTreeMap<Digest, Channel<GrantFunding>>,
    pub(super) admissions: BTreeMap<Digest, super::AdmissionRecord>,
    pub(super) ledger: Book,
    pub(super) history: BTreeMap<(GrantId, Revision), GrantDef>,
    pub(super) resources: BTreeMap<ResourceId, Resource>,
}
/// A grant's terms, and how often its clients' channels were started over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Granted {
    pub(crate) definition: GrantDef,
    pub(crate) generation: u64,
}
/// What the provider runs or fetches, on which terms and in which state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Resource {
    pub(super) policy: GrantPolicy,
    pub(super) health: ResourceHealth,
}
/// A verified overrun of the signed output cap quarantines a resource for
/// every recipient; only the owner's repair clears it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceHealth {
    pub configured: bool,
    pub revision: u64,
    pub quarantined: bool,
}

impl Default for ResourceHealth {
    fn default() -> Self {
        Self {
            configured: true,
            revision: 0,
            quarantined: false,
        }
    }
}

impl State {
    pub fn configuration(&self) -> Option<&ConfigurationDocument> {
        self.configuration.as_ref()
    }
    pub fn paid_policy(&self) -> Option<&StoredPaidPolicy> {
        self.paid_policy.as_ref()
    }
    pub fn network(&self) -> NetworkId {
        self.network
    }
    pub fn authority(&self) -> &AuthorityState {
        &self.authority
    }
    pub fn provider(&self) -> Result<&ProviderEnrollmentBundle, NodeStoreError> {
        self.provider
            .as_ref()
            .ok_or(NodeStoreError::MissingProvider)
    }
    pub fn ledger(&self) -> &Book {
        &self.ledger
    }
    pub fn grants(&self) -> impl Iterator<Item = &GrantDef> {
        self.grants.values().map(|granted| &granted.definition)
    }
    pub fn grant(&self, id: GrantId) -> Option<&GrantDef> {
        self.granted(id).map(|granted| &granted.definition)
    }
    pub(crate) fn granted(&self, id: GrantId) -> Option<&Granted> {
        self.grants.get(&id)
    }
    /// In the order of their IDs.
    pub(crate) fn granted_after(&self, after: Option<GrantId>) -> impl Iterator<Item = &Granted> {
        let after = after.map_or(Bound::Unbounded, Bound::Excluded);
        let rest = self.grants.range((after, Bound::Unbounded));
        rest.map(|(_, granted)| granted)
    }
    pub fn channel(&self, id: ChannelId) -> Option<&Channel<GrantFunding>> {
        self.channels.get(&id.0)
    }
    /// The jobs that have not ended.
    pub(super) fn open_jobs(&self) -> impl Iterator<Item = Digest> {
        let jobs = self.channels.values().flat_map(|c| c.book.jobs());
        jobs.map(|job| job.work_id())
    }
    pub fn admission(&self, channel: ChannelId, work: Digest) -> Option<&super::AdmissionRecord> {
        let book = self.channel(channel)?.job_book();
        if book.job_by_id(work).is_none() && book.terminal_by_id(work).is_none() {
            return None;
        }
        self.admissions.get(&work)
    }
    pub fn channel_binding(&self, id: ChannelId) -> Option<&GrantChannelState> {
        self.channels.get(&id.0).map(|c| &c.funding)
    }
    pub fn now(&self) -> UnixMillis {
        UnixMillis(self.ledger.high_water())
    }
    pub fn generation(&self, grant: GrantId) -> Option<u64> {
        self.granted(grant).map(|granted| granted.generation)
    }
    pub fn channel_id(&self, grant: GrantId, client: ChannelClient) -> Option<ChannelId> {
        Some(grant_channel_id(
            self.network,
            self.provider.as_ref()?.content_id(),
            grant,
            client,
            self.generation(grant)?,
        ))
    }
    /// Existing channels retain their actor across term and Auth revisions.
    pub(super) fn check_channel(
        &self,
        a: &GrantJobAuthorizationV1,
        client: ChannelClient,
    ) -> Result<(), NodeStoreError> {
        if a.channel_id
            != grant_channel_id(
                self.network,
                self.provider()?.content_id(),
                a.grant_id,
                client,
                a.generation,
            )
        {
            return Err(GrantError::Unauthorized.into());
        }
        Ok(())
    }
    fn check_budget_meters(
        &self,
        node: BudgetNode,
        limits: &[Limit],
    ) -> Result<(), NodeStoreError> {
        for grant in self.grants() {
            if ledger::path(&self.ledger, grant.budget)?.contains(&node) {
                for policy in &grant.policies {
                    limits.iter().try_for_each(|l| policy.check_limit(l))?;
                }
            }
        }
        for channel in self.channels.values() {
            let grant = self
                .grant(channel.funding.grant)
                .ok_or(GrantError::Unauthorized)?;
            if ledger::path(&self.ledger, grant.budget)?.contains(&node) {
                for job in channel.book.jobs() {
                    let policy = self.policy_for(job.authorization())?;
                    limits.iter().try_for_each(|l| policy.check_limit(l))?;
                }
            }
        }
        Ok(())
    }
    pub(super) fn new(
        network: NetworkId,
        authority: AuthorityState,
        provider: Option<ProviderEnrollmentBundle>,
    ) -> Self {
        let mut ledger = Book::default();
        ledger.advance(authority.now().0);
        Self {
            network,
            configuration: None,
            authority,
            paid_policy: None,
            provider,
            grants: BTreeMap::new(),
            channels: BTreeMap::new(),
            admissions: BTreeMap::new(),
            ledger,
            history: BTreeMap::new(),
            resources: BTreeMap::new(),
        }
    }
    fn mount(&mut self, grant: GrantId, client: ChannelClient) -> Result<(), NodeStoreError> {
        let generation = self.generation(grant).ok_or(GrantError::Unauthorized)?;
        let id = grant_channel_id(
            self.network,
            self.provider()?.content_id(),
            grant,
            client,
            generation,
        );
        if self.channels.contains_key(&id.0) {
            return Ok(());
        }
        let funding = GrantChannelState {
            id,
            grant,
            generation,
            client,
        };
        self.channels.insert(id.0, empty_channel(funding));
        Ok(())
    }
    /// Limits of a budget node, the machine included. They never touch what was
    /// used or is held.
    pub(crate) fn set_budget(&mut self, def: BudgetDef) -> Result<(), NodeStoreError> {
        self.check_budget_meters(def.node, &def.limits)?;
        Ok(ledger::configure(&mut self.ledger, def)?)
    }

    pub(crate) fn define(&mut self, def: GrantDef, now: UnixMillis) -> Result<(), NodeStoreError> {
        def.validate()?;
        self.check_resources(&def, def.enabled)?;
        for id in ledger::path(&self.ledger, def.budget)? {
            let node = self.ledger.node(id.key()).ok_or(LedgerError::UnknownNode)?;
            for policy in &def.policies {
                ledger::limits(node.spec())
                    .iter()
                    .try_for_each(|l| policy.check_limit(l))?;
            }
        }
        let generation = match self.grants.get(&def.id) {
            None if def.revision != Revision(1) => return Err(GrantError::Malformed.into()),
            None => 0,
            Some(Granted { definition, .. })
                if definition.budget != def.budget
                    || def.revision
                        != definition
                            .revision
                            .next()
                            .ok_or(NodeStoreError::Malformed)? =>
            {
                return Err(GrantError::Revision(definition.revision).into());
            }
            Some(current) => current.generation,
        };
        let (id, enabled) = (def.id, def.enabled);
        let next = Granted {
            definition: def,
            generation,
        };
        if let Some(Granted { definition, .. }) = self.grants.insert(id, next) {
            self.history.insert((id, definition.revision), definition);
        }
        self.release(now, |state, a| {
            a.grant_id == id && (!enabled || state.check_resource(a).is_err())
        })
    }

    /// Start the channels of a grant's clients over.
    pub(crate) fn start_generation(
        &mut self,
        grant: GrantId,
        expected: u64,
    ) -> Result<(), NodeStoreError> {
        let granted = self.grants.get_mut(&grant).ok_or(GrantError::Generation)?;
        if granted.generation != expected {
            return Err(GrantError::Generation.into());
        }
        granted.generation = expected.checked_add(1).ok_or(GrantError::Generation)?;
        Ok(())
    }

    pub(super) fn accept(
        &mut self,
        a: GrantJobAuthorizationV1,
        client_signature: Signature,
        provider_signature: Signature,
        admission: super::AdmissionRecord,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let id = grant_work_id(self.network, &a);
        let client = ChannelClient::recorded(admission.accepted.caller())?;
        self.check_terms(&a, client, now)?;
        self.mount(a.grant_id, client)?;
        let budget = self
            .grant(a.grant_id)
            .ok_or(GrantError::Unauthorized)?
            .budget;
        let ask = Ask::immediate(ledger::hold(id), budget.key(), admission.reserved);
        self.ledger
            .admit(&Queue::default(), &ask, now.0)
            .map_err(NodeStoreError::Refused)?;
        let book = &mut self
            .channels
            .get_mut(&a.channel_id.0)
            .ok_or(GrantError::Unauthorized)?
            .book;
        book.propose(
            JobState::proposed(a, id, None, client_signature),
            Role::Provider,
        )?;
        book.accept(id, provider_signature)?;
        self.admissions.insert(id, admission);
        Ok(())
    }

    pub(super) fn dispatch(
        &mut self,
        channel: ChannelId,
        work: Digest,
        execution: super::ExecutionRecord,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let job = self
            .channel(channel)
            .and_then(|c| c.job_book().job_by_id(work))
            .ok_or(GrantError::OutOfScope)?;
        let authorization = *job.authorization();
        self.check_resource(&authorization)?;
        self.grant(authorization.grant_id)
            .ok_or(GrantError::Unauthorized)?
            .admit()?;
        self.channels
            .get_mut(&channel.0)
            .ok_or(GrantError::Unauthorized)?
            .book
            .run(work, now, authorization.terminal_deadline_ms)?;
        self.admissions
            .get_mut(&work)
            .ok_or(NodeStoreError::Malformed)?
            .dispatched = Some(execution);
        Ok(())
    }

    /// End the jobs that `refused` picks among those that have not started.
    pub(super) fn release(
        &mut self,
        now: UnixMillis,
        refused: impl Fn(&Self, &GrantJobAuthorizationV1) -> bool,
    ) -> Result<(), NodeStoreError> {
        let refused: Vec<_> = self
            .channels
            .values()
            .flat_map(|channel| channel.book.jobs())
            .filter(|job| job.phase() == JobPhase::Accepted && refused(self, job.authorization()))
            .map(|job| (job.authorization().channel_id, job.work_id()))
            .collect();
        for (channel, work) in refused {
            let (outcome, usage) = (GrantOutcome::Released, UsageObservation::Unknown);
            self.end(channel, work, outcome, None, usage, now)?;
        }
        Ok(())
    }

    /// End a job that nobody is running and whose outcome was never saved. One
    /// that had started is charged for.
    pub(super) fn abandon(&mut self, work: Digest, now: UnixMillis) -> Result<(), NodeStoreError> {
        let job = self
            .channels
            .values()
            .find_map(|channel| channel.book.job_by_id(work));
        let Some(job) = job else {
            return Ok(());
        };
        let channel = job.authorization().channel_id;
        let (outcome, usage) = if job.phase() == JobPhase::Accepted {
            (GrantOutcome::Released, UsageObservation::Unknown)
        } else {
            let admission = self
                .admissions
                .get(&work)
                .ok_or(NodeStoreError::Malformed)?;
            (
                GrantOutcome::Indeterminate,
                super::store::unread_usage(admission.selection, admission.reserved),
            )
        };
        self.end(channel, work, outcome, None, usage, now)
    }

    pub(crate) fn check_terms(
        &self,
        a: &GrantJobAuthorizationV1,
        client: ChannelClient,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.check_channel(a, client)?;
        let def = self.grant(a.grant_id).ok_or(GrantError::Unauthorized)?;
        def.admit()?;
        if def.revision != a.grant_revision {
            return Err(GrantError::Revision(def.revision).into());
        }
        if self.generation(a.grant_id) != Some(a.generation) {
            return Err(GrantError::Generation.into());
        }
        if now > a.acceptance_deadline_ms {
            return Err(GrantError::Expired.into());
        }
        if a.resource_revision.0 == 0
            || a.pricing_revision.0 == 0
            || a.proposal_nonce == 0
            || a.acceptance_deadline_ms >= a.terminal_deadline_ms
            || a.terminal_deadline_ms >= a.delivery_deadline_ms
            || a.delivery_deadline_ms.0 - a.terminal_deadline_ms.0 > 300_000
            || a.terminal_deadline_ms.0.saturating_sub(now.0) > def.max_job_millis.get()
        {
            return Err(GrantError::Malformed.into());
        }
        self.check_resource(a)
    }
    pub fn policy_for(&self, a: &GrantJobAuthorizationV1) -> Result<&GrantPolicy, NodeStoreError> {
        let def = self
            .grant(a.grant_id)
            .filter(|g| g.revision == a.grant_revision)
            .or_else(|| self.history.get(&(a.grant_id, a.grant_revision)))
            .ok_or(GrantError::OutOfScope)?;
        def.policies
            .iter()
            .find(|p| {
                p.resource == a.resource_id
                    && p.revision == a.resource_revision
                    && p.pricing.revision == a.pricing_revision
                    && hellas_channel::job::policy_digest(
                        self.network,
                        a.channel_id.0,
                        &p.invocation_policy,
                    )
                    .ok()
                        == Some(a.work_policy_digest)
            })
            .ok_or_else(|| GrantError::OutOfScope.into())
    }
    pub fn resource_health(&self, id: ResourceId) -> Option<ResourceHealth> {
        self.resources.get(&id).map(|resource| resource.health)
    }
    pub(super) fn end(
        &mut self,
        channel: ChannelId,
        work: Digest,
        outcome: GrantOutcome,
        result: Option<SignedResult>,
        observation: UsageObservation,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let job = self
            .channel(channel)
            .ok_or(GrantError::Unauthorized)?
            .book
            .job_by_id(work)
            .ok_or(NodeStoreError::Malformed)?
            .clone();
        // Only work that never ran is released; only work that ran is charged.
        if (outcome == GrantOutcome::Released) != (job.phase() == JobPhase::Accepted) {
            return Err(NodeStoreError::Malformed);
        }
        let policy = self.policy_for(job.authorization())?;
        let resource = policy.resource;
        let mut usage = observation
            .charge()
            .map(|charge| policy.pricing.settle(charge))
            .transpose()
            .map_err(|_| NodeStoreError::Malformed)?;
        // A request the classifier does not count is charged nothing.
        if let (UsageObservation::Fetch(exchange), Some(debit)) = (observation, &mut usage) {
            debit.set(Meter::Requests, u64::from(exchange.quota));
        }
        let hold = ledger::hold(work);
        if outcome == GrantOutcome::Released {
            if self.ledger.release(hold) == Discharged::Gone {
                return Err(LedgerError::UnknownReservation.into());
            }
        } else {
            let reserved = self
                .admissions
                .get(&work)
                .ok_or(NodeStoreError::Malformed)?
                .reserved;
            let observed = usage.map_or(Usage::Unknown, Usage::Observed);
            if self.ledger.charge(hold, observed, now.0) == Discharged::Gone {
                return Err(LedgerError::UnknownReservation.into());
            }
            let health = &mut self
                .resources
                .get_mut(&resource)
                .ok_or(NodeStoreError::Malformed)?
                .health;
            health.revision = health
                .revision
                .checked_add(1)
                .ok_or(NodeStoreError::Malformed)?;
            health.quarantined |= usage.is_some_and(|actual| overran(actual, reserved));
        }
        self.channels
            .get_mut(&channel.0)
            .ok_or(GrantError::Unauthorized)?
            .book
            .rest_at(JobTerminal {
                proposal: (),
                work_id: work,
                phase: job.phase(),
                outcome: GrantTerminal {
                    outcome,
                    authorization: *job.authorization(),
                    client_signature: job.client_signature(),
                    provider_signature: job
                        .provider_signature()
                        .ok_or(NodeStoreError::Malformed)?,
                    result,
                },
            });
        Ok(())
    }
}
fn empty_channel(funding: GrantChannelState) -> Channel<GrantFunding> {
    Channel {
        funding,
        ledger: (),
        side: Role::Provider,
        book: JobBook::default(),
    }
}
