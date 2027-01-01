//! Typed Work administration. Application authority belongs to hellas-auth.
use super::{
    budget::{BudgetDef, BudgetNode},
    records::*,
    standing::NodeAllowance,
    *,
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;

pub const MAX_ADMIN_BYTES: usize = 512 * 1024;
/// How many grants one reply lists. They fit its size with the longest names.
pub const ALLOWANCE_PAGE_SIZE: usize = 256;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceTerms {
    pub policies: Vec<String>,
    pub budget: BudgetNode,
    pub max_job_millis: NonZeroU64,
    pub enabled: bool,
    pub allow_account_backed: bool,
}

fn owner_paid_policy<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Box<hellas_channel::model::paid_policy::PaidPolicy>, D::Error> {
    hellas_channel::model::paid_policy::deserialize_owner_config(deserializer).map(Box::new)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WorkControlCommand {
    DisablePaidPolicy {
        expected_revision: Revision,
    },
    /// Start a unilateral close of one of this provider's paid channels.
    /// The authority checks the right; the host's channel watcher closes it.
    CloseChannel {
        channel: hellas_auth::Digest,
    },
    SetPaidPolicy {
        expected_revision: Revision,
        #[serde(deserialize_with = "owner_paid_policy")]
        policy: Box<hellas_channel::model::paid_policy::PaidPolicy>,
    },
    Catalogue,
    ConfigureBudget {
        definition: BudgetDef,
    },
    InspectBudget {
        node: BudgetNode,
    },
    /// Grants in the order of their IDs, from the one behind `after`.
    List {
        after: Option<GrantId>,
    },
    Inspect {
        id: GrantId,
    },
    /// The signed offer of an enabled grant.
    Offer {
        id: GrantId,
    },
    Create {
        id: GrantId,
        terms: AllowanceTerms,
    },
    Revise {
        id: GrantId,
        expected_revision: Revision,
        terms: AllowanceTerms,
    },
    NewGeneration {
        id: GrantId,
        expected_generation: u64,
    },
    InspectResource {
        policy: String,
    },
    RepairResource {
        policy: String,
        expected_revision: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowanceSummary {
    pub id: GrantId,
    pub budget: BudgetNode,
    pub revision: Revision,
    pub policies: Vec<String>,
    pub enabled: bool,
    pub generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WorkControlReply {
    PaidPolicyChanged {
        revision: Revision,
    },
    /// The channel's watcher will open its close at its next certified read.
    CloseRequested {
        channel: hellas_auth::Digest,
    },
    Catalogue(Vec<GrantPolicy>),
    BudgetChanged {
        node: BudgetNode,
        revision: Revision,
    },
    Budget {
        definition: BudgetDef,
        now: UnixMillis,
        allowance: NodeAllowance,
    },
    /// `next` is the `after` of the following page.
    Allowances {
        records: Vec<AllowanceSummary>,
        next: Option<GrantId>,
    },
    Changed {
        id: GrantId,
        revision: Revision,
        generation: u64,
    },
    Status {
        allowance: AllowanceSummary,
        now: UnixMillis,
        nodes: Vec<NodeAllowance>,
    },
    /// No grant has the ID that was inspected.
    Missing {
        id: GrantId,
    },
    Offer(Box<SignedOffer>),
    Resource {
        revision: u64,
        quarantined: bool,
    },
}
