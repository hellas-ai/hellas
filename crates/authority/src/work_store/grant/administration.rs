//! What the owner changes: the configuration, the paid terms and the provider.
use super::{NodeStore, NodeStoreError, State, ledger};
use crate::model::grant::{
    configuration::{ConfigurationDocument, NodeConfiguration},
    records::{GrantError, check_grant_provider},
};
use hellas_admission::Revision;
use hellas_auth::authority::{
    AuthenticatedCaller, AuthorityError, GrantId, ResourceId, UnixMillis,
};
use hellas_channel::model::paid_policy::{PaidPolicy, StoredPaidPolicy};

pub const WORK_ALLOWANCE_READ: &str = "work.allowance.read";
pub const WORK_ALLOWANCE_CONFIGURE: &str = "work.allowance.configure";
pub const WORK_BUDGET_CONFIGURE: &str = "work.budget.configure";
pub const WORK_OFFER_EXPORT: &str = "work.offer.export";
pub const WORK_GENERATION_RESET: &str = "work.generation.reset";
pub const WORK_RESOURCE_REPAIR: &str = "work.resource.repair";
pub const WORK_PAID_POLICY_CONFIGURE: &str = "work.paid.configure";

impl NodeStore {
    /// Set the terms of paid offers, or withdraw them. Returns their revision,
    /// which stays when they are the same already.
    pub(crate) async fn configure_paid_policy(
        &mut self,
        caller: &AuthenticatedCaller,
        authorization: GrantId,
        expected: Option<Revision>,
        policy: Option<PaidPolicy>,
        now: UnixMillis,
    ) -> Result<Revision, NodeStoreError> {
        self.authorize_paid(caller, authorization, now)?;
        self.commit(now, |next, _| {
            let revision = next.set_paid_policy(expected, policy)?;
            next.check_paid_resource()?;
            Ok(revision)
        })
        .await
    }

    /// Only the owner decides paid terms, and only with the passkey.
    fn authorize_paid(
        &self,
        caller: &AuthenticatedCaller,
        authorization: GrantId,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let authority = self.state().authority();
        authority.authorize_caller(
            caller,
            authorization,
            &crate::operations::Operation::named(WORK_PAID_POLICY_CONFIGURE)?
                .permission(authority.authority(), None)?,
            now,
        )?;
        caller.session().step_up()?;
        let owner = authority
            .grant(authority.root_grant())
            .ok_or(NodeStoreError::Malformed)?
            .spec()
            .subject;
        if caller.subject() != owner {
            return Err(AuthorityError::Denied.into());
        }
        Ok(())
    }

    /// Callers verify the root proof and the right first. Rebinding the bound
    /// enrollment is a no-op so a lost reply can be retried; any other
    /// enrollment is refused.
    pub(crate) async fn bind_provider(
        &mut self,
        caller: &AuthenticatedCaller,
        provider: hellas_rpc::ProviderEnrollmentBundle,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        match &self.state().provider {
            Some(bound) if *bound == provider => return Ok(()),
            Some(_) => return Err(NodeStoreError::ProviderBound),
            None => {}
        }
        caller.session().step_up()?;
        check_grant_provider(&provider)?;
        self.commit(now, |next, _| {
            next.provider = Some(provider);
            Ok(())
        })
        .await
    }

    /// Save the document together with every budget and resource it sets.
    /// `document` carries the revision it replaces.
    pub(crate) async fn configure(
        &mut self,
        document: ConfigurationDocument,
        configuration: &NodeConfiguration,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.commit(now, |next, now| {
            next.configure(document, configuration, now)?;
            next.check_paid_resource()
        })
        .await
    }

    /// [`Self::configure`] together with the paid terms the owner set.
    pub(crate) async fn configure_with_paid(
        &mut self,
        document: ConfigurationDocument,
        configuration: &NodeConfiguration,
        caller: &AuthenticatedCaller,
        authorization: GrantId,
        paid: Option<PaidPolicy>,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        self.authorize_paid(caller, authorization, now)?;
        self.commit(now, |next, now| {
            next.configure(document, configuration, now)?;
            next.set_paid_policy(None, paid)?;
            next.check_paid_resource()
        })
        .await
    }
}

impl State {
    fn configure(
        &mut self,
        mut document: ConfigurationDocument,
        configuration: &NodeConfiguration,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let current = self
            .configuration
            .as_ref()
            .map_or(Revision(0), |current| current.revision);
        if document.revision != current {
            return Err(AuthorityError::Revision.into());
        }
        document.revision = current.next().ok_or(NodeStoreError::Malformed)?;
        self.configuration = Some(document);
        for budget in configuration.budget_changes(|node| ledger::definition(&self.ledger, node))? {
            self.set_budget(budget)?;
        }
        let configured = configuration.resources();
        for (id, resource) in &mut self.resources {
            resource.health.configured = configured.iter().any(|policy| policy.resource == *id);
        }
        for policy in configured {
            if let Some(policy) = policy.changed(self.resource(policy.resource))? {
                self.set_resource(policy, now)?;
            }
        }
        Ok(())
    }

    fn set_paid_policy(
        &mut self,
        expected: Option<Revision>,
        policy: Option<PaidPolicy>,
    ) -> Result<Revision, NodeStoreError> {
        let revision = self
            .paid_policy
            .as_ref()
            .map_or(Revision(0), |current| current.revision);
        if expected.is_some_and(|expected| expected != revision) {
            return Err(AuthorityError::Revision.into());
        }
        let current = self.paid_policy.as_ref().filter(|current| current.enabled);
        if current.map(|current| &current.policy) == policy.as_ref() {
            return Ok(revision);
        }
        let revision = revision.next().ok_or(NodeStoreError::Malformed)?;
        if let Some(policy) = policy {
            policy.check()?;
            let mut policy_salt = [0; 32];
            getrandom::fill(&mut policy_salt).map_err(|_| AuthorityError::Entropy)?;
            self.paid_policy = Some(StoredPaidPolicy {
                enabled: true,
                revision,
                policy_salt,
                policy,
            });
        } else if let Some(current) = &mut self.paid_policy {
            current.enabled = false;
            current.revision = revision;
        }
        Ok(revision)
    }

    /// Lift a quarantine. `expected` names the state the owner looked at.
    pub(crate) fn repair(
        &mut self,
        resource: ResourceId,
        expected: u64,
    ) -> Result<(), NodeStoreError> {
        let health = &mut self
            .resources
            .get_mut(&resource)
            .ok_or(GrantError::OutOfScope)?
            .health;
        if health.revision != expected {
            return Err(AuthorityError::Revision.into());
        }
        health.revision = expected.checked_add(1).ok_or(NodeStoreError::Malformed)?;
        health.quarantined = false;
        Ok(())
    }
}
