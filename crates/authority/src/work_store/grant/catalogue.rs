//! Stable resource ownership and current policy; accepted policies stay in grant history.
use super::{NodeStoreError, State, state::Resource};
use crate::model::grant::{
    GrantJobAuthorizationV1,
    budget::BudgetNode,
    records::{ConfigChange, GrantDef, GrantError, GrantPolicy},
};
use hellas_admission::Revision;
use hellas_auth::authority::{ResourceId, UnixMillis};

impl State {
    pub fn catalogue(&self) -> impl Iterator<Item = &GrantPolicy> {
        self.resources
            .values()
            .filter(|resource| resource.health.configured)
            .map(|resource| &resource.policy)
    }

    /// An enabled paid Fetch offer signs exactly a configured resource's
    /// invocation policy, operations included, so admission holds a buyer to
    /// the same operations, models and output caps as a grantee.
    pub(crate) fn check_paid_resource(&self) -> Result<(), NodeStoreError> {
        use hellas_rpc::protocol::invocation::Admission;
        let Some(stored) = self.paid_policy().filter(|p| p.enabled) else {
            return Ok(());
        };
        let paid = &stored.policy.invocation_policy;
        for entry in &paid.admissions {
            let Admission::Fetch { admission } = entry else {
                continue;
            };
            let Some(binding) = &admission.resource else {
                // The operator signed the generic product's egress policy.
                continue;
            };
            self.catalogue()
                .find(|resource| resource.resource == binding.resource)
                .filter(|resource| resource.invocation_policy == *paid)
                .ok_or(NodeStoreError::PaidResource)?;
        }
        Ok(())
    }
    pub fn resource(&self, id: ResourceId) -> Option<&GrantPolicy> {
        self.resources.get(&id).map(|resource| &resource.policy)
    }

    /// Offer a resource on these terms. Jobs that were accepted on earlier ones
    /// keep them, unless the owner chose to release those not yet started.
    pub(super) fn set_resource(
        &mut self,
        policy: GrantPolicy,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        policy.validate()?;
        if self
            .ledger
            .node(BudgetNode::Account(policy.account).key())
            .is_none()
            || self
                .resources
                .iter()
                .any(|(id, other)| *id != policy.resource && other.policy.name == policy.name)
        {
            return Err(GrantError::OutOfScope.into());
        }
        if let Some(old) = self.resource(policy.resource) {
            if old.account != policy.account {
                return Err(GrantError::OutOfScope.into());
            }
            if old.pricing != policy.pricing
                && !policy.pricing.revision.follows(Some(old.pricing.revision))
            {
                return Err(GrantError::Revision(old.pricing.revision).into());
            }
            if !policy.revision.follows(Some(old.revision)) {
                return Err(GrantError::Revision(old.revision).into());
            }
        } else if policy.revision != Revision(1) || policy.pricing.revision != Revision(1) {
            return Err(GrantError::StateCapacity.into());
        }
        let (id, change) = (policy.resource, policy.config_change);
        let mut health = self.resource_health(id).unwrap_or_default();
        health.configured = true;
        self.resources.insert(id, Resource { policy, health });
        if change == ConfigChange::Release {
            self.release(now, |_, a| a.resource_id == id)?;
        }
        Ok(())
    }

    pub(super) fn check_resources(
        &self,
        grant: &GrantDef,
        current: bool,
    ) -> Result<(), NodeStoreError> {
        let BudgetNode::Subject { pool, .. } = grant.budget else {
            return Err(GrantError::OutOfScope.into());
        };
        let pool = super::ledger::definition(&self.ledger, BudgetNode::Pool(pool))
            .ok_or(GrantError::OutOfScope)?;
        for policy in &grant.policies {
            if current
                && self
                    .resource_health(policy.resource)
                    .is_none_or(|health| !health.configured)
            {
                return Err(GrantError::OutOfScope.into());
            }
            let configured = self
                .resource(policy.resource)
                .ok_or(GrantError::OutOfScope)?;
            if pool.parent != Some(BudgetNode::Account(policy.account))
                || policy.account != configured.account
                || policy.revision > configured.revision
                || policy.pricing.revision > configured.pricing.revision
                || (policy.pricing.revision == configured.pricing.revision
                    && policy.pricing != configured.pricing)
                || ((current || policy.revision == configured.revision) && policy != configured)
            {
                return Err(GrantError::OutOfScope.into());
            }
        }
        Ok(())
    }

    /// New proposals require the current policy. Admitted work may retain its
    /// recorded terms; grant authority, deadlines and health are checked separately.
    pub(crate) fn check_resource(&self, a: &GrantJobAuthorizationV1) -> Result<(), NodeStoreError> {
        let Resource {
            policy: current,
            health,
        } = self
            .resources
            .get(&a.resource_id)
            .ok_or(GrantError::OutOfScope)?;
        if health.quarantined {
            return Err(GrantError::Quarantined.into());
        }
        let accepted = self.policy_for(a)?;
        let work = crate::model::grant::grant_work_id(self.network, a);
        let admitted = self.admission(a.channel_id, work).is_some();
        if admitted
            && current.config_change == ConfigChange::Keep
            && self
                .grant(a.grant_id)
                .is_some_and(|g| g.policies.iter().any(|p| p.resource == a.resource_id))
        {
            return Ok(());
        }
        if !health.configured
            || current != accepted
            || self
                .grant(a.grant_id)
                .is_none_or(|g| !g.policies.contains(accepted))
        {
            return Err(GrantError::OutOfScope.into());
        }
        Ok(())
    }
}
