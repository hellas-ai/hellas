use super::*;

const MAX_SCOPES: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Settlement {
    /// Retain verified use, including overruns.
    #[default]
    Observed,
    /// Charge the reservation.
    Reserved,
    /// Charge verified use up to the reservation on each meter.
    Capped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Debit {
    pub reserved: Charge,
    pub settle: Settlement,
}
impl Debit {
    pub fn observed(reserved: Charge) -> Self {
        Self {
            reserved,
            settle: Settlement::Observed,
        }
    }
    pub(super) fn actual(self, usage: Usage) -> Charge {
        match (self.settle, usage) {
            (_, Usage::Unknown) | (Settlement::Reserved, _) => self.reserved,
            (Settlement::Observed, Usage::Observed(actual)) => actual,
            (Settlement::Capped, Usage::Observed(actual)) => {
                Charge(std::array::from_fn(|i| actual.0[i].min(self.reserved.0[i])))
            }
        }
    }
}

/// All leaves required for one assignment. Overrides are keyed by expanded scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub leaf: Key,
    pub additional: Vec<Key>,
    pub charge: Charge,
    #[serde(with = "super::entries")]
    pub overrides: BTreeMap<Key, Debit>,
}

impl Candidate {
    pub fn path(leaf: Key, charge: Charge) -> Self {
        Self {
            leaf,
            additional: vec![],
            charge,
            overrides: BTreeMap::new(),
        }
    }

    pub(super) fn expand(&self, book: &Book) -> Result<Expanded, Refusal> {
        let invalid = |at, why| Refusal {
            at,
            why,
            retry_at: None,
        };
        let mut path = vec![];
        let mut owners = BTreeMap::new();
        for leaf in std::iter::once(&self.leaf).chain(&self.additional) {
            let keys = book
                .path(*leaf)
                .map_err(|at| invalid(at, Why::UnknownKey))?;
            let owner = book.owner(&keys);
            for key in keys {
                let entry = owners.entry(key).or_insert_with(|| {
                    path.push(key);
                    owner
                });
                // Shared headroom requires privilege on every contributing path.
                *entry &= owner;
            }
            if path.len() > MAX_SCOPES {
                return Err(invalid(*leaf, Why::InvalidScopes));
            }
        }
        if let Some(key) = self.overrides.keys().find(|k| !owners.contains_key(k)) {
            return Err(invalid(*key, Why::InvalidScopes));
        }
        Ok(Expanded {
            reservation: Reservation {
                path,
                charge: self.charge,
                overrides: self.overrides.clone(),
            },
            owners,
        })
    }
}

pub(super) struct Expanded {
    pub reservation: Reservation,
    pub owners: BTreeMap<Key, bool>,
}

/// Journal this set with the chosen account and accepted work. A uniform grant
/// path retains its original checkpoint encoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reservation {
    pub(super) path: Vec<Key>,
    charge: Charge,
    #[serde(
        default,
        with = "super::entries",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    overrides: BTreeMap<Key, Debit>,
}
impl Reservation {
    pub fn scopes(&self) -> &[Key] {
        &self.path
    }
    pub(super) fn debit(&self, key: Key) -> Debit {
        self.overrides
            .get(&key)
            .copied()
            .unwrap_or(Debit::observed(self.charge))
    }
    pub fn debits(&self) -> impl Iterator<Item = (Key, Debit)> + '_ {
        self.path.iter().map(|&key| (key, self.debit(key)))
    }
    pub fn uniform_charge(&self) -> Option<Charge> {
        self.overrides.is_empty().then_some(self.charge)
    }
}
