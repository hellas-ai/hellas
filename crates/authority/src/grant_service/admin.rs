//! Checked Work administration; user and role administration belongs to Auth.
use super::{GrantService, NodeStore, NodeStoreError};
use crate::model::grant::{admin::*, records::*, *};
use crate::operations::Operation;
use crate::work_store::grant::{
    Granted, WORK_ALLOWANCE_CONFIGURE, WORK_ALLOWANCE_READ, WORK_BUDGET_CONFIGURE,
    WORK_GENERATION_RESET, WORK_OFFER_EXPORT, WORK_RESOURCE_REPAIR,
};
use hellas_admission::Revision;
use hellas_auth::authority::{AuthenticatedCaller, GrantId as Authorization};
use hellas_auth::authority::{GrantId, UnixMillis};
use std::num::NonZeroU64;

/// One Work administration service assembled with the host's validated
/// configuration. Callers supply operations, never a replacement catalogue,
/// budget tree or writer.
#[derive(Clone)]
pub struct WorkAdministration {
    service: GrantService,
    max_job_millis: NonZeroU64,
}

impl WorkAdministration {
    pub fn new(service: GrantService, max_job_millis: NonZeroU64) -> Self {
        Self {
            service,
            max_job_millis,
        }
    }

    pub fn node(&self) -> crate::node::NodeCoordinator {
        self.service.node()
    }

    pub async fn execute(
        &self,
        caller: &AuthenticatedCaller,
        authorization: Authorization,
        command: WorkControlCommand,
    ) -> Result<WorkControlReply, NodeStoreError> {
        let operation = match &command {
            WorkControlCommand::SetPaidPolicy { .. }
            | WorkControlCommand::DisablePaidPolicy { .. }
            | WorkControlCommand::CloseChannel { .. } => {
                crate::work_store::grant::WORK_PAID_POLICY_CONFIGURE
            }
            WorkControlCommand::List { .. }
            | WorkControlCommand::Catalogue
            | WorkControlCommand::InspectBudget { .. }
            | WorkControlCommand::Inspect { .. }
            | WorkControlCommand::InspectResource { .. } => WORK_ALLOWANCE_READ,
            WorkControlCommand::Offer { .. } => WORK_OFFER_EXPORT,
            WorkControlCommand::Create { .. } | WorkControlCommand::Revise { .. } => {
                WORK_ALLOWANCE_CONFIGURE
            }
            WorkControlCommand::NewGeneration { .. } => WORK_GENERATION_RESET,
            WorkControlCommand::RepairResource { .. } => WORK_RESOURCE_REPAIR,
            WorkControlCommand::ConfigureBudget { .. } => WORK_BUDGET_CONFIGURE,
        };
        let mut decision =
            crate::audit::Decision::new(operation, Some(authorization), Some(caller.credential()));
        let result = self
            .service
            .administer(async |store, now| {
                decision.observe(store.state().authority(), Some(caller), now);
                let authority = store.state().authority();
                authority.authorize_caller(
                    caller,
                    authorization,
                    &Operation::named(operation)?.permission(authority.authority(), None)?,
                    now,
                )?;
                match command {
                    WorkControlCommand::SetPaidPolicy {
                        expected_revision,
                        policy,
                    } => {
                        let revision = store
                            .configure_paid_policy(
                                caller,
                                authorization,
                                Some(expected_revision),
                                Some(*policy),
                                now,
                            )
                            .await?;
                        Ok(WorkControlReply::PaidPolicyChanged { revision })
                    }
                    WorkControlCommand::DisablePaidPolicy { expected_revision } => {
                        let revision = store
                            .configure_paid_policy(
                                caller,
                                authorization,
                                Some(expected_revision),
                                None,
                                now,
                            )
                            .await?;
                        Ok(WorkControlReply::PaidPolicyChanged { revision })
                    }
                    WorkControlCommand::CloseChannel { channel } => {
                        Ok(WorkControlReply::CloseRequested { channel })
                    }
                    WorkControlCommand::Catalogue => Ok(WorkControlReply::Catalogue(
                        store.state().catalogue().cloned().collect(),
                    )),
                    WorkControlCommand::ConfigureBudget { definition } => {
                        // The host configuration owns the machine and accounts.
                        if !matches!(
                            definition.node,
                            budget::BudgetNode::Pool(_) | budget::BudgetNode::Subject { .. }
                        ) {
                            return Err(GrantError::OutOfScope.into());
                        }
                        let (node, revision) = (definition.node, definition.revision);
                        store
                            .commit(now, |next, _| next.set_budget(definition))
                            .await?;
                        Ok(WorkControlReply::BudgetChanged { node, revision })
                    }
                    WorkControlCommand::InspectBudget { node } => budget_status(store, node, now),
                    WorkControlCommand::List { after } => {
                        let mut records: Vec<_> = store
                            .state()
                            .granted_after(after)
                            .take(ALLOWANCE_PAGE_SIZE + 1)
                            .map(summary)
                            .collect();
                        let more = records.len() > ALLOWANCE_PAGE_SIZE;
                        records.truncate(ALLOWANCE_PAGE_SIZE);
                        let next = records.last().filter(|_| more).map(|last| last.id);
                        Ok(WorkControlReply::Allowances { records, next })
                    }
                    WorkControlCommand::Inspect { id } => Ok(match store.state().granted(id) {
                        Some(granted) => WorkControlReply::Status {
                            allowance: summary(granted),
                            now,
                            nodes: store.allowances(granted.definition.budget, now)?,
                        },
                        None => WorkControlReply::Missing { id },
                    }),
                    WorkControlCommand::Offer { id } => {
                        let granted = store.state().granted(id).ok_or(GrantError::Unauthorized)?;
                        granted.definition.admit()?;
                        let addresses = self.service.addresses.as_ref().clone();
                        let offer = store.offer(granted, &self.service.signer, addresses, now)?;
                        Ok(WorkControlReply::Offer(Box::new(offer)))
                    }
                    WorkControlCommand::Create { id, terms } => {
                        if store.state().grant(id).is_some() {
                            return Err(GrantError::Malformed.into());
                        }
                        let definition = self.definition((id, Revision(1)), terms, store)?;
                        define(store, definition, now).await
                    }
                    WorkControlCommand::Revise {
                        id,
                        expected_revision,
                        terms,
                    } => {
                        store.state().grant(id).ok_or(GrantError::Unauthorized)?;
                        let revision = expected_revision.next().ok_or(GrantError::StateCapacity)?;
                        let definition = self.definition((id, revision), terms, store)?;
                        define(store, definition, now).await
                    }
                    WorkControlCommand::NewGeneration {
                        id,
                        expected_generation,
                    } => {
                        store
                            .commit(now, |next, _| {
                                next.start_generation(id, expected_generation)
                            })
                            .await?;
                        changed(store, id)
                    }
                    WorkControlCommand::InspectResource { policy } => {
                        resource_status(store, &policy)
                    }
                    WorkControlCommand::RepairResource {
                        policy,
                        expected_revision,
                    } => {
                        let resource = configured_resource(store, &policy)?.resource;
                        store
                            .commit(now, |next, _| next.repair(resource, expected_revision))
                            .await?;
                        resource_status(store, &policy)
                    }
                }
            })
            .await;
        decision.finish(result)
    }

    fn definition(
        &self,
        identity: (GrantId, Revision),
        terms: AllowanceTerms,
        store: &NodeStore,
    ) -> Result<GrantDef, NodeStoreError> {
        let (id, revision) = identity;
        if terms.policies.len() > MAX_WORK_POLICIES || terms.max_job_millis > self.max_job_millis {
            return Err(GrantError::Limits.into());
        }
        let policies = terms
            .policies
            .iter()
            .map(|name| configured_resource(store, name).cloned())
            .collect::<Result<_, _>>()?;
        Ok(GrantDef {
            id,
            revision,
            policies,
            budget: terms.budget,
            max_job_millis: terms.max_job_millis,
            allow_account_backed: terms.allow_account_backed,
            enabled: terms.enabled,
        })
    }
}
async fn define(
    store: &mut NodeStore,
    definition: GrantDef,
    now: UnixMillis,
) -> Result<WorkControlReply, NodeStoreError> {
    let id = definition.id;
    store
        .commit(now, |next, now| next.define(definition, now))
        .await?;
    changed(store, id)
}
fn changed(store: &NodeStore, id: GrantId) -> Result<WorkControlReply, NodeStoreError> {
    let granted = store.state().granted(id).ok_or(GrantError::Unauthorized)?;
    Ok(WorkControlReply::Changed {
        id,
        revision: granted.definition.revision,
        generation: granted.generation,
    })
}
fn resource_status(store: &NodeStore, name: &str) -> Result<WorkControlReply, NodeStoreError> {
    let health = store
        .state()
        .resource_health(configured_resource(store, name)?.resource)
        .ok_or(GrantError::OutOfScope)?;
    Ok(WorkControlReply::Resource {
        revision: health.revision,
        quarantined: health.quarantined,
    })
}
fn budget_status(
    store: &NodeStore,
    node: budget::BudgetNode,
    now: UnixMillis,
) -> Result<WorkControlReply, NodeStoreError> {
    Ok(WorkControlReply::Budget {
        // The machine belongs to host configuration, not Work control.
        definition: crate::work_store::grant::ledger::definition(store.state().ledger(), node)
            .filter(|d| d.parent.is_some())
            .ok_or(GrantError::OutOfScope)?,
        now,
        allowance: store.allowance(node, now)?,
    })
}
fn summary(granted: &Granted) -> AllowanceSummary {
    let g = &granted.definition;
    AllowanceSummary {
        id: g.id,
        budget: g.budget,
        revision: g.revision,
        policies: g.policies.iter().map(|p| p.name.clone()).collect(),
        enabled: g.enabled,
        generation: granted.generation,
    }
}

fn configured_resource<'a>(
    store: &'a NodeStore,
    name: &str,
) -> Result<&'a GrantPolicy, GrantError> {
    store
        .state()
        .catalogue()
        .find(|p| p.name == name)
        .ok_or(GrantError::OutOfScope)
}

#[cfg(test)]
mod tests;
