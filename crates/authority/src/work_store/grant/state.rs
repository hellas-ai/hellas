use super::ledger::{self, LedgerError};
use super::{
    ChannelId, Deserialize, GrantChannelState, GrantId, GrantJobAuthorizationV1, GrantOutcome,
    GrantTerminal, NodeStoreError, Serialize, Signature, SignedResult,
};
use crate::model::grant::records::{check_grant_provider, grant_producer};
use crate::model::grant::{
    ChannelClient,
    budget::{BudgetDef, BudgetNode, Charge, Limit, Meter, Usage, UsageObservation, overran},
    grant_channel_id, grant_work_id,
    records::{GrantDef, GrantError, GrantPolicy},
};
use hellas_admission::Revision;
use hellas_admission::{Ask, Book, Discharged, Queue, Reservation};
use hellas_auth::authority::{AdministrationRecord, AuthorityState};
use hellas_auth::authority::{ResourceId, UnixMillis};
use hellas_auth::{Digest, PublicKey};
use hellas_channel::work_store::channel::funding::GrantFunding;
use hellas_channel::work_store::{
    Applied, Channel, JobBook, JobPhase, JobState, JobTerminal, Role,
};
use hellas_kernel::NetworkId;
use hellas_rpc::ProviderEnrollmentBundle;
use std::collections::BTreeMap;

const MAX_CHANNELS: usize = 256;
const MAX_ALLOWANCES: usize = 256;
pub(super) const MAX_RESOURCES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub(super) network: NetworkId,
    pub(super) configuration: Option<crate::model::grant::configuration::ConfigurationDocument>,
    pub(super) authority: AuthorityState,
    pub(super) last_administration: Option<AdministrationRecord>,
    pub(crate) last_work_administration: Option<super::WorkRecord>,
    pub(super) paid_policy: Option<hellas_channel::model::paid_policy::StoredPaidPolicy>,
    pub(super) provider: Option<ProviderEnrollmentBundle>,
    pub(super) grants: BTreeMap<GrantId, GrantDef>,
    pub(super) generations: BTreeMap<GrantId, u64>,
    pub(super) channels: BTreeMap<Digest, Channel<GrantFunding>>,
    pub(super) admissions: BTreeMap<Digest, super::AdmissionRecord>,
    pub(super) ledger: Book,
    pub(super) history: BTreeMap<(GrantId, Revision), GrantDef>,
    pub(super) catalogue: BTreeMap<ResourceId, GrantPolicy>,
    pub(super) resources: BTreeMap<ResourceId, ResourceHealth>,
}
/// A verified overrun of the signed output cap quarantines a resource for
/// every recipient; only the owner's repair (`WorkMutation::Repair`) clears
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Clone, Debug)]
pub(crate) enum Change {
    Configure {
        expected: Revision,
        document: String,
        secrets: crate::model::grant::configuration::ConfigurationSecrets,
    },
    Authority(AdministrationRecord),
    Recover(hellas_auth::authority::RecoveryCommand),
    BindProvider(super::BindRecord),
    Define(GrantDef),
    /// Every budget node, the machine included.
    Budget(BudgetDef),
    Resource(GrantPolicy),
    ResourceAvailability {
        resource: ResourceId,
        available: bool,
    },
    Work(super::WorkRecord),
    Generation {
        grant: GrantId,
        generation: u64,
    },
    Clock,
    RepairResource(ResourceId),
    Accepted {
        authorization: GrantJobAuthorizationV1,
        client_signature: Signature,
        provider_signature: Signature,
        charge: Charge,
        selection: Option<hellas_rpc::protocol::invocation::fetch::FetchSelection>,
        execution: super::ExecutionRecord,
    },
    Dispatched {
        channel: ChannelId,
        work: Digest,
        execution: super::ExecutionRecord,
    },
    Terminal {
        channel: ChannelId,
        work: Digest,
        outcome: GrantOutcome,
        result: Option<SignedResult>,
        observation: UsageObservation,
    },
}
impl State {
    fn check_paid_policy_record(
        &self,
        record: &super::WorkRecord,
        expected: Revision,
    ) -> Result<(), NodeStoreError> {
        record.caller.session().step_up()?;
        let owner = self
            .authority
            .grant(self.authority.root_grant())
            .ok_or(NodeStoreError::Malformed)?
            .spec()
            .subject;
        if record.caller.actor() != owner {
            return Err(hellas_auth::authority::AuthorityError::Denied.into());
        }
        if self
            .paid_policy
            .as_ref()
            .map_or(Revision(0), |policy| policy.revision)
            != expected
        {
            return Err(hellas_auth::authority::AuthorityError::Revision.into());
        }
        Ok(())
    }

    pub fn configuration(
        &self,
    ) -> Option<&crate::model::grant::configuration::ConfigurationDocument> {
        self.configuration.as_ref()
    }
    pub fn paid_policy(&self) -> Option<&hellas_channel::model::paid_policy::StoredPaidPolicy> {
        self.paid_policy.as_ref()
    }
    pub fn network(&self) -> NetworkId {
        self.network
    }
    pub fn authority(&self) -> &AuthorityState {
        &self.authority
    }
    /// Latest authenticated authority mutation.
    pub fn last_administration(&self) -> Option<&AdministrationRecord> {
        self.last_administration.as_ref()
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
        self.grants.values()
    }
    pub fn grant(&self, id: GrantId) -> Option<&GrantDef> {
        self.grants.get(&id)
    }
    pub fn channel(&self, id: ChannelId) -> Option<&Channel<GrantFunding>> {
        self.channels.get(&id.0)
    }
    pub fn channels(&self) -> impl Iterator<Item = &Channel<GrantFunding>> {
        self.channels.values()
    }
    pub fn admission(&self, channel: ChannelId, work: Digest) -> Option<&super::AdmissionRecord> {
        let book = self.channel(channel)?.job_book();
        if book.job_by_id(work).is_none() && book.terminal_by_id(work).is_none() {
            return None;
        }
        self.admissions.get(&work)
    }
    /// The node key whose signature `work` was admitted under, as recorded.
    fn admitted_signer(&self, work: Digest) -> Result<hellas_kernel::Key, NodeStoreError> {
        let record = self
            .admissions
            .get(&work)
            .ok_or(NodeStoreError::Malformed)?;
        Ok(ChannelClient::recorded(record.accepted().caller())?.signer())
    }
    pub fn channel_binding(&self, id: ChannelId) -> Option<&GrantChannelState> {
        self.channels.get(&id.0).map(|c| &c.funding)
    }
    pub fn now(&self) -> UnixMillis {
        UnixMillis(self.ledger.high_water())
    }
    pub fn generation(&self, grant: GrantId) -> Option<u64> {
        self.generations.get(&grant).copied()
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
    pub(super) fn authenticate_proposal(
        &self,
        a: &GrantJobAuthorizationV1,
        client: ChannelClient,
        client_signature: &Signature,
    ) -> Result<Digest, NodeStoreError> {
        let id = grant_work_id(self.network(), a);
        self.check_channel(a, client)?;
        hellas_auth::signature::verify_digest_signature(
            &client.node.public_key(),
            client_signature,
            id,
        )
        .map_err(|_| GrantError::Signature)?;
        Ok(id)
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
        for grant in self.grants.values() {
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
    pub(super) fn initialized(
        network: NetworkId,
        authority: AuthorityState,
        provider: Option<ProviderEnrollmentBundle>,
    ) -> Result<Self, NodeStoreError> {
        if let Some(provider) = &provider {
            check_grant_provider(provider)?;
        }
        let mut ledger = Book::default();
        ledger.advance(authority.now().0);
        Ok(Self {
            network,
            configuration: None,
            authority,
            last_administration: None,
            last_work_administration: None,
            paid_policy: None,
            provider,
            grants: BTreeMap::new(),
            generations: BTreeMap::new(),
            channels: BTreeMap::new(),
            admissions: BTreeMap::new(),
            ledger,
            history: BTreeMap::new(),
            resources: BTreeMap::new(),
            catalogue: BTreeMap::new(),
        })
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
        if self.channels.len() >= MAX_CHANNELS {
            return Err(GrantError::StateCapacity.into());
        }
        self.channels.insert(
            id.0,
            Channel {
                funding: GrantChannelState {
                    id,
                    grant,
                    generation,
                    client,
                },
                ledger: (),
                side: Role::Provider,
                book: JobBook::default(),
            },
        );
        Ok(())
    }

    pub(super) fn apply_changes<const RESTORE: bool>(
        &mut self,
        now: UnixMillis,
        changes: &[Change],
    ) -> Result<Applied, NodeStoreError> {
        if now < self.now() || changes.is_empty() || changes.len() > 3 * MAX_RESOURCES + 3 {
            return Err(NodeStoreError::Malformed);
        }
        self.ledger.advance(now.0);
        let mut applied = Applied::Redundant;
        for change in changes {
            if self.apply_change::<RESTORE>(change, now)? == Applied::Changed {
                applied = Applied::Changed;
            }
        }
        if !RESTORE
            && changes.iter().any(|change| {
                matches!(
                    change,
                    Change::Resource(_)
                        | Change::ResourceAvailability { .. }
                        | Change::Work(super::WorkRecord {
                            mutation: super::WorkMutation::PaidPolicy { .. },
                            ..
                        })
                )
            })
        {
            self.check_paid_resource()?;
        }
        Ok(applied)
    }
    fn apply_change<const RESTORE: bool>(
        &mut self,
        change: &Change,
        now: UnixMillis,
    ) -> Result<Applied, NodeStoreError> {
        match change {
            Change::Configure {
                expected,
                document,
                secrets,
            } => {
                if self
                    .configuration
                    .as_ref()
                    .map_or(Revision(0), |c| c.revision)
                    != *expected
                {
                    return Err(hellas_auth::authority::AuthorityError::Revision.into());
                }
                self.configuration =
                    Some(crate::model::grant::configuration::ConfigurationDocument {
                        revision: expected.next().ok_or(NodeStoreError::Malformed)?,
                        document: document.clone(),
                        secrets: secrets.clone(),
                    });
            }
            Change::Authority(record) => {
                if record.caller().at() != now {
                    return Err(NodeStoreError::Malformed);
                }
                self.authority.apply_administration(record)?;
                self.last_administration = Some(record.clone());
            }
            Change::Recover(command) => self.authority.recover(command, now)?,
            Change::BindProvider(record) => {
                if record.caller.at() != now {
                    return Err(NodeStoreError::Malformed);
                }
                if self.provider.is_some() {
                    return Err(NodeStoreError::ProviderBound);
                }
                record.caller.session().step_up()?;
                self.authority.authorize_recorded(
                    &record.caller,
                    record.authorization,
                    &crate::operations::Operation::named(crate::node::HOST_PROVIDER_BIND)?
                        .permission(self.authority.authority(), None)?,
                )?;
                check_grant_provider(&record.provider)?;
                self.provider = Some(record.provider.clone());
            }
            Change::Work(record) => {
                if record.caller.at() != now {
                    return Err(NodeStoreError::Malformed);
                }
                self.authority.authorize_recorded(
                    &record.caller,
                    record.authorization,
                    &crate::operations::Operation::named(record.mutation.operation())?
                        .permission(self.authority.authority(), None)?,
                )?;
                match &record.mutation {
                    super::WorkMutation::DisablePaidPolicy { expected } => {
                        self.check_paid_policy_record(record, *expected)?;
                        let current = self.paid_policy.as_mut().ok_or(NodeStoreError::Malformed)?;
                        current.revision = expected.next().ok_or(NodeStoreError::Malformed)?;
                        current.enabled = false;
                    }
                    super::WorkMutation::PaidPolicy {
                        expected,
                        policy_salt,
                        policy,
                    } => {
                        self.check_paid_policy_record(record, *expected)?;
                        policy.check()?;
                        self.paid_policy =
                            Some(hellas_channel::model::paid_policy::StoredPaidPolicy {
                                enabled: true,
                                revision: expected.next().ok_or(NodeStoreError::Malformed)?,
                                policy_salt: *policy_salt,
                                policy: policy.as_ref().clone(),
                            });
                    }
                    super::WorkMutation::Budget(def) => {
                        // The host configuration owns the machine and accounts.
                        if !matches!(def.node, BudgetNode::Pool(_) | BudgetNode::Subject { .. }) {
                            return Err(NodeStoreError::Malformed);
                        }
                        self.apply_change::<RESTORE>(&Change::Budget(def.clone()), now)?;
                    }
                    super::WorkMutation::Define(def) => {
                        self.apply_change::<RESTORE>(&Change::Define(def.as_ref().clone()), now)?;
                    }
                    super::WorkMutation::Generation { id, expected } => {
                        if self.generation(*id) != Some(*expected) {
                            return Err(GrantError::Generation.into());
                        }
                        let generation = expected.checked_add(1).ok_or(GrantError::Generation)?;
                        self.apply_change::<RESTORE>(
                            &Change::Generation {
                                grant: *id,
                                generation,
                            },
                            now,
                        )?;
                    }
                    super::WorkMutation::Repair { resource, expected } => {
                        if self
                            .resource_health(*resource)
                            .is_none_or(|health| health.revision != *expected)
                        {
                            return Err(hellas_auth::authority::AuthorityError::Revision.into());
                        }
                        self.apply_change::<RESTORE>(&Change::RepairResource(*resource), now)?;
                    }
                }
                self.last_work_administration = Some(record.clone());
            }
            Change::Clock => {}
            Change::RepairResource(id) => {
                let health = self.resources.get_mut(id).ok_or(GrantError::OutOfScope)?;
                *health = ResourceHealth {
                    configured: health.configured,
                    revision: health
                        .revision
                        .checked_add(1)
                        .ok_or(NodeStoreError::Malformed)?,
                    ..Default::default()
                };
            }
            Change::ResourceAvailability {
                resource,
                available,
            } => {
                self.resources
                    .get_mut(resource)
                    .ok_or(GrantError::OutOfScope)?
                    .configured = *available;
            }
            Change::Resource(policy) => {
                self.configure_resource(policy.clone())?;
                self.resources
                    .get_mut(&policy.resource)
                    .ok_or(GrantError::OutOfScope)?
                    .configured = true;
                let queued: Vec<_> = self
                    .channels
                    .iter()
                    .flat_map(|(id, channel)| {
                        channel
                            .book
                            .jobs()
                            .filter(|job| {
                                policy.config_change
                                    == crate::model::grant::records::ConfigChange::Release
                                    && job.phase() == JobPhase::Accepted
                                    && job.authorization().resource_id == policy.resource
                            })
                            .map(|job| (ChannelId(*id), job.work_id()))
                    })
                    .collect();
                for (channel, work) in queued {
                    self.end(
                        channel,
                        work,
                        GrantOutcome::Released,
                        None,
                        UsageObservation::Unknown,
                        now,
                    )?;
                }
            }
            Change::Budget(def) => {
                self.check_budget_meters(def.node, &def.limits)?;
                ledger::configure(&mut self.ledger, def.clone())?;
            }
            Change::Define(def) => {
                def.validate()?;
                self.check_resources(def, def.enabled)?;
                for id in ledger::path(&self.ledger, def.budget)? {
                    let node = self.ledger.node(id.key()).ok_or(LedgerError::UnknownNode)?;
                    for policy in &def.policies {
                        ledger::limits(node.spec())
                            .iter()
                            .try_for_each(|l| policy.check_limit(l))?;
                    }
                }
                let fresh = !self.grants.contains_key(&def.id);
                if let Some(old) = self.grants.get(&def.id) {
                    if old.budget != def.budget
                        || def.revision != old.revision.next().ok_or(NodeStoreError::Malformed)?
                    {
                        return Err(GrantError::Revision(old.revision).into());
                    }
                } else {
                    if def.revision != Revision(1) {
                        return Err(GrantError::Malformed.into());
                    }
                    if self.grants.len() >= MAX_ALLOWANCES {
                        return Err(GrantError::StateCapacity.into());
                    }
                }
                if let Some(old) = self.grants.insert(def.id, def.clone()) {
                    self.history.insert((old.id, old.revision), old);
                }
                if fresh {
                    self.generations.insert(def.id, 0);
                }
                {
                    let queued: Vec<_> = self
                        .channels
                        .iter()
                        .filter(|(_, c)| c.funding.grant == def.id)
                        .flat_map(|(id, c)| {
                            c.book
                                .jobs()
                                .filter(|j| {
                                    j.phase() == JobPhase::Accepted
                                        && (!def.enabled
                                            || self.check_resource(j.authorization()).is_err())
                                })
                                .map(|j| (ChannelId(*id), j.work_id()))
                        })
                        .collect();
                    for (channel, work) in queued {
                        self.end(
                            channel,
                            work,
                            GrantOutcome::Released,
                            None,
                            UsageObservation::Unknown,
                            now,
                        )?;
                    }
                }
            }
            Change::Generation { grant, generation } => {
                if self.generation(*grant).and_then(|n| n.checked_add(1)) != Some(*generation) {
                    return Err(GrantError::Generation.into());
                }
                self.generations.insert(*grant, *generation);
            }
            Change::Accepted {
                authorization: a,
                client_signature,
                provider_signature,
                charge,
                selection,
                execution,
            } => {
                let id = grant_work_id(self.network, a);
                if let Some(job) = self
                    .channels
                    .get(&a.channel_id.0)
                    .and_then(|c| c.book.job_by_id(id))
                {
                    if job.authorization() == a
                        && job.client_signature() == *client_signature
                        && job.provider_signature() == Some(*provider_signature)
                        && self.admissions.get(&id).is_some_and(|record| {
                            record.accepted == *execution
                                && record.reserved == *charge
                                && record.selection == *selection
                        })
                    {
                        return Ok(Applied::Redundant);
                    }
                    return Err(NodeStoreError::Malformed);
                }
                execution.check_authorization(self, a.grant_id, now)?;
                let client = ChannelClient::recorded(execution.caller())?;
                self.check_terms(a, client, now)?;
                self.mount(a.grant_id, client)?;
                verify(client.signer(), *client_signature, id)?;
                verify(grant_producer(self.provider()?)?, *provider_signature, id)?;
                if super::admission::reserve_for_selection(self.policy_for(a)?, *selection, a)?
                    != *charge
                {
                    return Err(NodeStoreError::Malformed);
                }
                let budget = self
                    .grant(a.grant_id)
                    .ok_or(GrantError::Unauthorized)?
                    .budget;
                // The offline reader restores already-authorized holds.
                // Every live proposal goes through fresh admission.
                ledger::path(&self.ledger, budget)?;
                let ask = Ask::immediate(ledger::hold(id), budget.key(), *charge);
                if RESTORE {
                    self.ledger.restore(ask.id, &ask.preferred, now.0)
                } else {
                    self.ledger
                        .admit(&Queue::default(), &ask, now.0)
                        .map(|_| ())
                }
                .map_err(NodeStoreError::Refused)?;
                let book = &mut self
                    .channels
                    .get_mut(&a.channel_id.0)
                    .ok_or(GrantError::Unauthorized)?
                    .book;
                book.propose(
                    JobState {
                        selection: None,
                        authorization: *a,
                        work_id: id,
                        prepared_input: bytes::Bytes::new(),
                        client_signature: *client_signature,
                        provider_signature: None,
                        phase: JobPhase::HalfSigned,
                        result: None,
                        transcript: bytes::Bytes::new(),
                    },
                    Role::Provider,
                )?;
                book.accept(id, *provider_signature)?;
                if self
                    .admissions
                    .insert(
                        id,
                        super::AdmissionRecord {
                            accepted: execution.clone(),
                            dispatched: None,
                            reserved: *charge,
                            selection: *selection,
                            exchange: None,
                        },
                    )
                    .is_some()
                {
                    return Err(NodeStoreError::Malformed);
                }
            }
            Change::Dispatched {
                channel,
                work,
                execution,
            } => {
                let grant = self
                    .channels
                    .get(&channel.0)
                    .ok_or(GrantError::Unauthorized)?
                    .funding
                    .grant;
                let admission = self
                    .admission(*channel, *work)
                    .ok_or(NodeStoreError::Malformed)?;
                if !admission.accepted.same_application(execution) {
                    return Err(NodeStoreError::Malformed);
                }
                if let Some(previous) = &admission.dispatched {
                    return if previous == execution {
                        Ok(Applied::Redundant)
                    } else {
                        Err(NodeStoreError::Malformed)
                    };
                }
                let job = self
                    .channel(*channel)
                    .and_then(|c| c.job_book().job_by_id(*work))
                    .ok_or(GrantError::OutOfScope)?;
                self.check_resource(job.authorization())?;
                let deadline = job.authorization().terminal_deadline_ms;
                execution.check_authorization(self, grant, now)?;
                self.grants
                    .get(&grant)
                    .ok_or(GrantError::Unauthorized)?
                    .admit()?;
                if self
                    .channels
                    .get_mut(&channel.0)
                    .ok_or(GrantError::Unauthorized)?
                    .book
                    .run(*work, now, deadline)?
                    == Applied::Redundant
                {
                    return Err(NodeStoreError::Malformed);
                }
                self.admissions
                    .get_mut(work)
                    .ok_or(NodeStoreError::Malformed)?
                    .dispatched = Some(execution.clone());
            }
            Change::Terminal {
                channel,
                work,
                outcome,
                result,
                observation,
            } => {
                self.end(*channel, *work, *outcome, result.clone(), *observation, now)?;
            }
        }
        self.prune();
        Ok(Applied::Changed)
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
        let policy = self.policy_for(a)?;
        self.check_resource(a)?;
        if self
            .resources
            .get(&policy.resource)
            .is_some_and(|r| r.quarantined)
        {
            return Err(GrantError::Quarantined.into());
        }
        Ok(())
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
        self.resources.get(&id).copied()
    }
    #[allow(clippy::too_many_arguments)]
    fn end(
        &mut self,
        channel: ChannelId,
        work: Digest,
        outcome: GrantOutcome,
        result: Option<SignedResult>,
        observation: UsageObservation,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let auth = *self
            .channels
            .get(&channel.0)
            .ok_or(GrantError::Unauthorized)?
            .book
            .job_by_id(work)
            .ok_or(NodeStoreError::Malformed)?
            .authorization();
        let policy = self.policy_for(&auth)?;
        let resource = policy.resource;
        let (usage, fault) = observation.journal_fields();
        if outcome == GrantOutcome::Indeterminate && (fault || usage.is_some()) {
            let admission = self
                .admission(channel, work)
                .ok_or(NodeStoreError::Malformed)?;
            if !fault
                || admission.reserved.get(Meter::InputTokens) == 0
                || usage != admission.recovery_charge()
            {
                return Err(NodeStoreError::Malformed);
            }
        }
        let usage = usage
            .map(|charge| policy.pricing.settle(charge))
            .transpose()
            .map_err(|_| NodeStoreError::Malformed)?;
        let admission = self
            .admissions
            .get_mut(&work)
            .ok_or(NodeStoreError::Malformed)?;
        let mut usage = usage;
        if let UsageObservation::Fetch(exchange) = observation {
            if result.is_none()
                && !(outcome == GrantOutcome::Failed && now > auth.terminal_deadline_ms)
            {
                return Err(NodeStoreError::Malformed);
            }
            admission.exchange = Some(exchange);
            if let Some(debit) = &mut usage {
                debit.set(Meter::Requests, u64::from(exchange.quota));
            }
        }
        let selection = admission.selection;
        let provider_key = grant_producer(self.provider()?)?;
        let book = &mut self
            .channels
            .get_mut(&channel.0)
            .ok_or(GrantError::Unauthorized)?
            .book;
        let job = book
            .job_by_id(work)
            .ok_or(NodeStoreError::Malformed)?
            .clone();
        if outcome == GrantOutcome::Released {
            if job.phase() != JobPhase::Accepted || result.is_some() || usage.is_some() {
                return Err(NodeStoreError::Malformed);
            }
        } else if !matches!(job.phase(), JobPhase::Running | JobPhase::Streaming) {
            return Err(NodeStoreError::Malformed);
        }
        // A request the classifier does not count is charged nothing.
        if usage.is_some_and(|c| c.get(Meter::Requests) > 1) {
            return Err(NodeStoreError::Malformed);
        }
        if let Some(r) = &result {
            if let Some(selected) = selection
                && selected
                    .commitment()
                    .map_err(|_| NodeStoreError::Malformed)?
                    != r.result.route_commitment
            {
                return Err(NodeStoreError::Malformed);
            }
            if r.result.work_id != work
                || (r.result.outcome == hellas_channel::model::work::WorkResultOutcome::Finished)
                    != (outcome == GrantOutcome::Finished)
                || matches!(
                    outcome,
                    GrantOutcome::Released | GrantOutcome::Indeterminate
                )
            {
                return Err(NodeStoreError::Malformed);
            }
            verify(
                provider_key,
                r.signature,
                r.result.digest(self.network, channel.0),
            )?;
        } else if outcome == GrantOutcome::Finished {
            return Err(NodeStoreError::Malformed);
        }
        let hold = ledger::hold(work);
        if outcome == GrantOutcome::Released {
            if self.ledger.release(hold) == Discharged::Gone {
                return Err(LedgerError::UnknownReservation.into());
            }
        } else {
            let reserved = self
                .ledger
                .hold(hold)
                .and_then(Reservation::uniform_charge)
                .ok_or(LedgerError::UnknownReservation)?;
            let observed = usage.map_or(Usage::Unknown, Usage::Observed);
            let Discharged::Charged { .. } = self.ledger.charge(hold, observed, now.0) else {
                return Err(LedgerError::UnknownReservation.into());
            };
            let overrun = usage.is_some_and(|actual| overran(actual, reserved));
            let health = self
                .resources
                .get_mut(&resource)
                .ok_or(NodeStoreError::Malformed)?;
            health.revision = health
                .revision
                .checked_add(1)
                .ok_or(NodeStoreError::Malformed)?;
            health.quarantined |= overrun;
        }
        book.rest_at(JobTerminal {
            proposal: (),
            work_id: work,
            phase: job.phase(),
            outcome: GrantTerminal {
                outcome,
                authorization: *job.authorization(),
                client_signature: job.client_signature(),
                provider_signature: job.provider_signature().ok_or(NodeStoreError::Malformed)?,
                result,
            },
        });
        Ok(())
    }
}
fn verify(
    key: hellas_kernel::Key,
    signature: Signature,
    digest: Digest,
) -> Result<(), NodeStoreError> {
    hellas_auth::signature::verify_digest_signature(
        &PublicKey::Secp256k1(key.to_bytes()),
        &signature,
        digest,
    )
    .map_err(|_| GrantError::Signature.into())
}

impl State {
    /// Check the durable tree and evidence together, including historical
    /// policy, generation and signer bindings of jobs that outlived a change.
    pub(super) fn validate(&self) -> Result<(), NodeStoreError> {
        let state = self;
        if state.grants.len() > MAX_ALLOWANCES
            || !state.generations.keys().eq(state.grants.keys())
            || state.channels.len() > MAX_CHANNELS
            || state.catalogue.len() > MAX_RESOURCES
            || !state.catalogue.keys().eq(state.resources.keys())
            || state.ledger.high_water() < state.authority.now().0
            || state.ledger.holds().count() > super::store::MAX_OPEN_JOBS
        {
            return Err(NodeStoreError::Malformed);
        }
        if state.last_administration.as_ref().is_some_and(|record| {
            record.caller().authority() != state.authority.authority()
                || record.caller().generation() == 0
                || record.caller().generation() > state.authority.generation()
                || record.caller().before().0 == 0
                || record.caller().before() >= state.authority.revision()
                || record.caller().at().0 > state.ledger.high_water()
        }) {
            return Err(NodeStoreError::Malformed);
        }
        if state
            .configuration
            .as_ref()
            .is_some_and(|c| c.revision.0 == 0)
        {
            return Err(NodeStoreError::Malformed);
        }
        if state
            .last_work_administration
            .as_ref()
            .is_some_and(|record| {
                record.caller.authority() != state.authority.authority()
                    || record.caller.generation() == 0
                    || record.caller.generation() > state.authority.generation()
                    || record.caller.before().0 == 0
                    || record.caller.before() > state.authority.revision()
                    || record.caller.at().0 > state.ledger.high_water()
            })
        {
            return Err(NodeStoreError::Malformed);
        }
        if let Some(policy) = &state.paid_policy {
            if policy.revision.0 == 0 {
                return Err(NodeStoreError::Malformed);
            }
            policy.policy.check()?;
        }
        for def in state.history.values() {
            def.validate()?;
        }
        let mut names = std::collections::BTreeSet::new();
        for policy in state.catalogue.values() {
            policy.validate()?;
            if state
                .ledger
                .node(BudgetNode::Account(policy.account).key())
                .is_none()
                || !names.insert(&policy.name)
            {
                return Err(NodeStoreError::Malformed);
            }
        }
        for def in state.grants.values() {
            def.validate()?;
        }
        for c in state.channels.values() {
            let id = grant_channel_id(
                state.network,
                state.provider()?.content_id(),
                c.funding.grant,
                c.funding.client,
                c.funding.generation,
            );
            if id != c.funding.id
                || state
                    .generation(c.funding.grant)
                    .is_none_or(|g| c.funding.generation > g)
            {
                return Err(NodeStoreError::Malformed);
            }
            let verify_job = |work, a: &GrantJobAuthorizationV1, client, provider| {
                if grant_work_id(state.network, a) != work
                    || a.channel_id != id
                    || a.generation != c.funding.generation
                    || a.proposal_nonce > c.book.proposal_nonce_high_water(())
                    || a.grant_id != c.funding.grant
                {
                    return Err(NodeStoreError::Malformed);
                }
                verify(state.admitted_signer(work)?, client, work)?;
                verify(grant_producer(state.provider()?)?, provider, work)
            };
            for job in c.book.jobs() {
                if !matches!(
                    job.phase(),
                    JobPhase::Accepted | JobPhase::Running | JobPhase::Streaming
                ) {
                    return Err(NodeStoreError::Malformed);
                }
                verify_job(
                    job.work_id(),
                    job.authorization(),
                    job.client_signature(),
                    job.provider_signature().ok_or(NodeStoreError::Malformed)?,
                )?;
            }
            for t in c.book.terminals() {
                let work = t.work_id;
                let terminal = &t.outcome;
                verify_job(
                    work,
                    &terminal.authorization,
                    terminal.client_signature,
                    terminal.provider_signature,
                )?;
                if let Some(r) = &terminal.result {
                    if let Some(selection) = state.admissions.get(&work).and_then(|a| a.selection)
                        && selection
                            .commitment()
                            .map_err(|_| NodeStoreError::Malformed)?
                            != r.result.route_commitment
                    {
                        return Err(NodeStoreError::Malformed);
                    }
                    if r.result.work_id != work {
                        return Err(NodeStoreError::Malformed);
                    }
                    verify(
                        grant_producer(state.provider()?)?,
                        r.signature,
                        r.result.digest(state.network, id.0),
                    )?;
                }
            }
        }
        let mut versions = BTreeMap::new();
        for policy in state.catalogue.values().chain(
            state
                .grants
                .values()
                .chain(state.history.values())
                .flat_map(|g| &g.policies),
        ) {
            if versions
                .insert((policy.resource, policy.revision), policy)
                .is_some_and(|old| old != policy)
            {
                return Err(NodeStoreError::Malformed);
            }
        }
        for def in state.grants.values().chain(state.history.values()) {
            let current = state.grant(def.id).ok_or(NodeStoreError::Malformed)?;
            if current.budget != def.budget || current.revision < def.revision {
                return Err(NodeStoreError::Malformed);
            }
            state.check_resources(def, false)?;
        }
        let mut retained = std::collections::BTreeSet::new();
        for c in state.channels.values() {
            let current = state
                .grant(c.funding.grant)
                .ok_or(NodeStoreError::Malformed)?;
            let mut nonces = std::collections::BTreeSet::new();
            for (a, dispatched, active) in c
                .book
                .jobs()
                .map(|j| (j.authorization(), j.phase() != JobPhase::Accepted, true))
                .chain(c.book.terminals().map(|t| {
                    (
                        &t.outcome.authorization,
                        t.phase != JobPhase::Accepted,
                        false,
                    )
                }))
            {
                let work = grant_work_id(state.network, a);
                if !retained.insert(work) {
                    return Err(NodeStoreError::Malformed);
                }
                let admission = state
                    .admission(c.funding.id, work)
                    .ok_or(NodeStoreError::Malformed)?;
                admission.validate_history(state, a, dispatched)?;
                if ChannelClient::recorded(admission.accepted().caller())? != c.funding.client {
                    return Err(NodeStoreError::Malformed);
                }
                if active
                    && state
                        .ledger
                        .hold(ledger::hold(work))
                        .and_then(Reservation::uniform_charge)
                        != Some(admission.reserved)
                {
                    return Err(NodeStoreError::Malformed);
                }
                if active {
                    let policy = state.policy_for(a)?;
                    for id in ledger::path(&state.ledger, current.budget)? {
                        let node = state
                            .ledger
                            .node(id.key())
                            .ok_or(LedgerError::UnknownNode)?;
                        ledger::limits(node.spec())
                            .iter()
                            .try_for_each(|l| policy.check_limit(l))?;
                    }
                }
            }
            for a in c
                .book
                .jobs()
                .map(|j| j.authorization())
                .chain(c.book.terminals().map(|t| &t.outcome.authorization))
            {
                if a.proposal_nonce == 0
                    || !nonces.insert(a.proposal_nonce)
                    || a.resource_revision.0 == 0
                    || a.pricing_revision.0 == 0
                    || a.acceptance_deadline_ms >= a.terminal_deadline_ms
                    || a.terminal_deadline_ms >= a.delivery_deadline_ms
                    || a.delivery_deadline_ms.0 - a.terminal_deadline_ms.0 > 300_000
                {
                    return Err(NodeStoreError::Malformed);
                }
            }
            for terminal in c.book.terminals() {
                let t = &terminal.outcome;
                let valid_phase = match t.outcome {
                    GrantOutcome::Released => {
                        terminal.phase == JobPhase::Accepted && t.result.is_none()
                    }
                    GrantOutcome::Indeterminate => {
                        matches!(terminal.phase, JobPhase::Running | JobPhase::Streaming)
                            && t.result.is_none()
                    }
                    GrantOutcome::Finished => {
                        matches!(terminal.phase, JobPhase::Running | JobPhase::Streaming)
                            && t.result.as_ref().is_some_and(|r| {
                                r.result.outcome
                                    == hellas_channel::model::work::WorkResultOutcome::Finished
                            })
                    }
                    GrantOutcome::Failed => {
                        matches!(terminal.phase, JobPhase::Running | JobPhase::Streaming)
                            && t.result.as_ref().is_none_or(|r| {
                                r.result.outcome
                                    == hellas_channel::model::work::WorkResultOutcome::Failed
                            })
                    }
                };
                if !valid_phase {
                    return Err(NodeStoreError::Malformed);
                }
            }
        }
        ledger::validate_definitions(&state.ledger, state.grants.values())?;
        if retained.len() != state.admissions.len() {
            return Err(NodeStoreError::Malformed);
        }
        let mut reservations = Vec::new();
        for channel in state.channels.values() {
            let grant = state
                .grant(channel.funding.grant)
                .ok_or(GrantError::Unauthorized)?;
            reservations.extend(channel.book.jobs().map(|j| (j.work_id(), grant.budget)));
        }
        ledger::validate_reservations(&state.ledger, reservations.into_iter())?;
        Ok(())
    }
}
