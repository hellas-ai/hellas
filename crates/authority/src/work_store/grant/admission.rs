//! Persisted execution authority is audit data, never a reusable permission.
use super::{NodeStoreError, State};
use crate::model::grant::{GrantJobAuthorizationV1, budget::Charge};
use hellas_admission::Revision;
use hellas_auth::authority::UnixMillis;
use hellas_auth::authority::{
    AuthenticatedCaller, CallerRecord, GrantId, MAX_DELEGATION_DEPTH, Permission,
};
use hellas_rpc::protocol::invocation::Admission;
use serde::{Deserialize, Serialize};

/// The exact caller and live grant lineage checked for one grant transition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRecord {
    caller: CallerRecord,
    lineage: Vec<(GrantId, Revision)>,
}
impl ExecutionRecord {
    pub fn caller(&self) -> &CallerRecord {
        &self.caller
    }
    pub fn lineage(&self) -> &[(GrantId, Revision)] {
        &self.lineage
    }

    pub(crate) fn capture(
        state: &State,
        application: (&AuthenticatedCaller, GrantId),
        allowance: GrantId,
        now: UnixMillis,
    ) -> Result<Self, NodeStoreError> {
        let (caller, grant) = application;
        let permission = permission(state, allowance)?;
        let lineage = state
            .authority
            .authorize_caller(caller, grant, &permission, now)?;
        Ok(Self {
            caller: state.authority.record_caller(caller, now)?,
            lineage,
        })
    }
    pub(super) fn check_authorization(
        &self,
        state: &State,
        allowance: GrantId,
        now: UnixMillis,
    ) -> Result<(), NodeStoreError> {
        let grant = self.lineage.first().ok_or(NodeStoreError::Malformed)?.0;
        if self.caller.at() != now
            || state.authority.authorize_recorded(
                &self.caller,
                grant,
                &permission(state, allowance)?,
            )? != self.lineage
        {
            return Err(NodeStoreError::Malformed);
        }
        Ok(())
    }
    pub(super) fn same_application(&self, other: &Self) -> bool {
        self.caller.authority() == other.caller.authority()
            && self.caller.generation() == other.caller.generation()
            && self.caller.actor() == other.caller.actor()
            && self.caller.credential() == other.caller.credential()
            && self.lineage.first().map(|g| g.0) == other.lineage.first().map(|g| g.0)
    }
    fn validate_history(&self, state: &State, allowance: GrantId) -> Result<(), NodeStoreError> {
        // Recovery may have replaced authority or revoked every referenced credential.
        // At the original authority revision require the exact authorization.
        // Later revisions may revoke it without invalidating its historical use.
        if self.caller.authority() != state.authority.authority()
            || self.caller.generation() == 0
            || self.caller.generation() > state.authority.generation()
            || self.caller.before().0 == 0
            || self.caller.before() > state.authority.revision()
            || self.caller.credential_revision().0 == 0
            || self.caller.credential_revision() > self.caller.before()
            || self.caller.at() > state.now()
            || self.lineage.is_empty()
            || self.lineage.len() > usize::from(MAX_DELEGATION_DEPTH) + 1
            || self
                .lineage
                .iter()
                .any(|(_, revision)| revision.0 == 0 || *revision > self.caller.before())
            || !hellas_rpc::protocol::value::all_distinct(self.lineage.iter().map(|(id, _)| *id))
        {
            return Err(NodeStoreError::Malformed);
        }
        if self.caller.before() == state.authority.revision() {
            self.check_authorization(state, allowance, self.caller.at())?;
        } else {
            // A later mutation can replace or reclaim an ancestor. Any grant
            // still at its historical revision must match the original path.
            for (i, (id, revision)) in self.lineage.iter().enumerate() {
                use hellas_auth::authority::GrantOrigin;
                let Some(grant) = state
                    .authority
                    .grant(*id)
                    .filter(|g| g.revision() <= self.caller.before())
                else {
                    continue;
                };
                let parent = match grant.origin() {
                    GrantOrigin::Delegated { parent } => Some(parent),
                    GrantOrigin::Node { .. } => None,
                };
                if grant.revision() != *revision || self.lineage.get(i + 1).map(|p| p.0) != parent {
                    return Err(NodeStoreError::Malformed);
                }
            }
        }
        Ok(())
    }
}
fn permission(state: &State, allowance: GrantId) -> Result<Permission, NodeStoreError> {
    Ok(
        crate::operations::Operation::named(crate::grant_service::WORK_EXECUTE)?
            .permission(state.authority.authority(), Some(allowance))?,
    )
}

/// Provider-local metadata bound to the existing signed job identity. Its lifetime
/// follows that job and its terminal receipt; it contains no request or response body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionRecord {
    pub(super) accepted: ExecutionRecord,
    pub(super) dispatched: Option<ExecutionRecord>,
    pub(super) reserved: Charge,
    pub exchange: Option<hellas_fetch::outcome::Outcome>,
    pub selection: Option<hellas_rpc::protocol::invocation::fetch::FetchSelection>,
}
impl AdmissionRecord {
    pub fn accepted(&self) -> &ExecutionRecord {
        &self.accepted
    }
    pub fn dispatched(&self) -> Option<&ExecutionRecord> {
        self.dispatched.as_ref()
    }
    /// Replayable health decision for the seller that dispatched this work. The
    /// account owner resolves the selection against the account pinned to the job.
    pub fn seller_health(
        &self,
    ) -> Option<(
        hellas_rpc::protocol::invocation::fetch::FetchSelection,
        hellas_fetch::outcome::Health,
    )> {
        Some((self.selection?, self.exchange?.health?))
    }
    pub fn reserved(&self) -> Charge {
        self.reserved
    }
    pub(super) fn recovery_charge(&self) -> Option<Charge> {
        self.selection
            .and_then(|s| s.metered())
            .map(|(_, size)| super::store::charge_for_request_size(self.reserved, size))
    }
    pub(super) fn validate_history(
        &self,
        state: &State,
        a: &GrantJobAuthorizationV1,
        dispatched: bool,
    ) -> Result<(), NodeStoreError> {
        self.accepted.validate_history(state, a.grant_id)?;
        if self.accepted.caller.at() > a.acceptance_deadline_ms
            || reserve_for_selection(state.policy_for(a)?, self.selection, a)? != self.reserved
            || self.dispatched.is_some() != dispatched
        {
            return Err(NodeStoreError::Malformed);
        }
        if let Some(dispatch) = &self.dispatched {
            dispatch.validate_history(state, a.grant_id)?;
            if !self.accepted.same_application(dispatch)
                || dispatch.caller.at() < self.accepted.caller.at()
                || dispatch.caller.at() > a.terminal_deadline_ms
                || dispatch.caller.before() < self.accepted.caller.before()
            {
                return Err(NodeStoreError::Malformed);
            }
        }
        Ok(())
    }
}

pub(super) fn reserve_for_selection(
    policy: &crate::model::grant::records::GrantPolicy,
    selection: Option<hellas_rpc::protocol::invocation::fetch::FetchSelection>,
    auth: &GrantJobAuthorizationV1,
) -> Result<Charge, NodeStoreError> {
    if let Some(selected) = selection {
        let (admission, _) = selected
            .resolve(&policy.invocation_policy)
            .map_err(|_| NodeStoreError::Malformed)?;
        if admission.contract.manifest_id() != auth.environment_commitment {
            return Err(NodeStoreError::Malformed);
        }
    } else if policy.invocation_policy.admissions.iter().any(|entry| {
        matches!(entry, Admission::Fetch { admission }
            if admission.contract.manifest_id() == auth.environment_commitment)
    }) {
        return Err(NodeStoreError::Malformed);
    }
    policy
        .pricing
        .reserve(super::store::resource_charge(selection))
        .map_err(|_| crate::model::grant::records::GrantError::Limits.into())
}

#[cfg(test)]
mod tests;
