//! Grant budget identities and their definitions; the counter vocabulary is the admission core's.
use hellas_admission::Revision;
use hellas_admission::{Id33, Key};
use hellas_auth::authority::PrincipalId;
use hellas_auth::authority::ResourceId;
use serde::{Deserialize, Serialize};

pub use hellas_admission::{Charge, Limit, Meter, Usage, Window};

/// Machine, account and pool plus at most eight delegated subjects.
pub const MAX_BUDGET_PATH_LEN: usize = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PoolId(pub [u8; 16]);
impl std::str::FromStr for PoolId {
    type Err = hex::FromHexError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        hellas_auth::hex::parse::<16>(text).map(Self)
    }
}
impl std::fmt::Display for PoolId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}
hellas_auth::printable_identifier!(PoolId, [u8; 16]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum BudgetNode {
    Machine,
    Account(ResourceId),
    Pool(PoolId),
    Subject { pool: PoolId, subject: PrincipalId },
}

/// Explicit, revisioned budget configuration. Parentage is immutable; replacing
/// a Work grant or application credential never creates another subject counter.
/// Only the machine has no parent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetDef {
    pub node: BudgetNode,
    pub parent: Option<BudgetNode>,
    pub revision: Revision,
    pub limits: Vec<Limit>,
    pub max_in_flight: std::num::NonZeroU16,
}
impl BudgetNode {
    pub fn valid_parent(self, parent: Self) -> bool {
        match (self, parent) {
            (BudgetNode::Account(_), BudgetNode::Machine)
            | (BudgetNode::Pool(_), BudgetNode::Account(_)) => true,
            (BudgetNode::Subject { pool, .. }, BudgetNode::Pool(parent)) => pool == parent,
            (
                BudgetNode::Subject { pool, subject },
                BudgetNode::Subject {
                    pool: parent,
                    subject: ancestor,
                },
            ) => pool == parent && subject != ancestor,
            _ => false,
        }
    }
    pub fn key(self) -> Key {
        match self {
            Self::Machine => Key::Machine,
            Self::Account(id) => Key::Account(*id.0.as_bytes()),
            Self::Pool(pool) => Key::Pool(pool.0),
            Self::Subject { pool, subject } => Key::Subject(pool.0, Id33(*subject.as_bytes())),
        }
    }
    pub fn from_key(key: Key) -> Option<Self> {
        Some(match key {
            Key::Machine => Self::Machine,
            Key::Account(id) => Self::Account(ResourceId(hellas_auth::Digest::from_bytes(id))),
            Key::Pool(pool) => Self::Pool(PoolId(pool)),
            Key::Subject(pool, subject) => Self::Subject {
                pool: PoolId(pool),
                subject: PrincipalId::from_public_key(hellas_auth::PublicKey::P256(subject.0))
                    .ok()?,
            },
            _ => return None,
        })
    }
}
/// Whether verified usage exceeded what admission reserved on a meter that
/// admission bounds. Input tokens are known only after the work ran (built-in
/// vendor tools add input that the signed request does not contain), so
/// admission reserves one, enough to refuse once a budget is used up, and
/// settlement charges the reported count in full, cached, cache-written and
/// uncached input alike. Exceeding that floor is expected and never an overrun.
pub(crate) fn overran(mut actual: Charge, reserved: Charge) -> bool {
    actual.set(Meter::InputTokens, 0);
    actual.set(Meter::CachedInputTokens, 0);
    actual.set(Meter::CacheWriteTokens, 0);
    actual.exceeds(reserved)
}
/// What an ended job used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UsageObservation {
    Observed(Charge),
    Fetch(hellas_fetch::outcome::Outcome),
    /// Nothing that can be accounted for: it is charged its reservation.
    Unknown,
}
impl UsageObservation {
    /// The charge, if it is not the reservation.
    pub(crate) fn charge(self) -> Option<Charge> {
        match self {
            Self::Fetch(outcome) => {
                use hellas_fetch::outcome::Payment;
                let mut charge = Charge::default();
                charge.set(Meter::Requests, u64::from(outcome.payment != Payment::Zero));
                if let Payment::Usage(t) = outcome.payment {
                    charge.set(Meter::InputTokens, t.input);
                    charge.set(Meter::CachedInputTokens, t.cached);
                    charge.set(Meter::CacheWriteTokens, t.cache_write);
                    charge.set(Meter::OutputTokens, t.output);
                }
                Some(charge)
            }
            Self::Observed(charge) => Some(charge),
            Self::Unknown => None,
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn for_test(usage: Usage) -> Self {
        match usage {
            Usage::Observed(charge) => Self::Observed(charge),
            Usage::Unknown => Self::Unknown,
        }
    }
}
