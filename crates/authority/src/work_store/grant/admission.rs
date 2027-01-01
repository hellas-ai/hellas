//! Persisted execution authority is audit data, never a reusable permission.
use super::{NodeStoreError, State};
use crate::model::grant::{GrantJobAuthorizationV1, budget::Charge};
use hellas_admission::Revision;
use hellas_auth::authority::UnixMillis;
use hellas_auth::authority::{AuthenticatedCaller, CallerRecord, GrantId, Permission};
use hellas_rpc::protocol::invocation::Admission;
use serde::{Deserialize, Serialize};

/// The exact caller and live grant lineage checked for one step of a job.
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
    pub(super) fn same_application(&self, other: &Self) -> bool {
        self.caller.authority() == other.caller.authority()
            && self.caller.generation() == other.caller.generation()
            && self.caller.actor() == other.caller.actor()
            && self.caller.credential() == other.caller.credential()
            && self.lineage.first().map(|g| g.0) == other.lineage.first().map(|g| g.0)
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionRecord {
    pub(super) accepted: ExecutionRecord,
    pub(super) dispatched: Option<ExecutionRecord>,
    pub(super) reserved: Charge,
    pub selection: Option<hellas_rpc::protocol::invocation::fetch::FetchSelection>,
}
impl AdmissionRecord {
    pub fn accepted(&self) -> &ExecutionRecord {
        &self.accepted
    }
    pub fn reserved(&self) -> Charge {
        self.reserved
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
