//! Pure capacity decisions over downstream and upstream scopes.
//! The caller supplies the clock and journals reservations and binding changes.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub mod binding;
mod pricing;
mod queue;
mod reservation;
pub use queue::Queue;
pub use reservation::{Candidate, Debit, Reservation, Settlement};
#[cfg(test)]
mod tests;

pub use pricing::{Pricing, PricingError, UnitPrice};

pub type Millis = u64;
const HOUR: Millis = 3_600_000;
const DAY: Millis = 86_400_000;

/// A record's revision, as an owner advances it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Revision(pub u64);

impl Revision {
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }

    /// A new record starts at one; updates advance exactly once without wrapping.
    pub fn follows(self, previous: Option<Self>) -> bool {
        previous.unwrap_or(Self(0)).next() == Some(self)
    }
}

/// One reservation. Ids are per role, so one task holding two reservations
/// uses two ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HoldId(pub [u8; 32]);

/// A compressed public key; serde implements no 33-byte array.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(from = "(u8, [u8; 32])", into = "(u8, [u8; 32])")]
pub struct Id33(pub [u8; 33]);
impl From<(u8, [u8; 32])> for Id33 {
    fn from((head, tail): (u8, [u8; 32])) -> Self {
        let mut bytes = [head; 33];
        bytes[1..].copy_from_slice(&tail);
        Self(bytes)
    }
}
impl From<Id33> for (u8, [u8; 32]) {
    fn from(id: Id33) -> Self {
        let mut tail = [0; 32];
        tail.copy_from_slice(&id.0[1..]);
        (id.0[0], tail)
    }
}

/// Namespaces for grant, buyer and upstream capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Key {
    Machine,
    Account([u8; 32]),
    Pool([u8; 16]),
    Subject([u8; 16], Id33),
    Downstream,
    Grant([u8; 32]),
    Channel([u8; 32]),
    Buyer([u8; 32]),
    Delegated(ScopedId),
    Upstreams,
    Upstream([u8; 32]),
    UpstreamAccount(ScopedId),
    AccountModel(ScopedId),
    Model(ScopedId),
}

/// An account, model or delegated subject in its parent's namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ScopedId(pub [u8; 32]);

impl ScopedId {
    pub fn child(parent: [u8; 32], local: &[u8]) -> Self {
        use sha2::{Digest, Sha256};
        Self(
            Sha256::new()
                .chain_update(b"hellas.admission.scope.v1")
                .chain_update(parent)
                .chain_update(local)
                .finalize()
                .into(),
        )
    }
}

/// Counted quantities. Gauges are deliberately not meters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Meter {
    Requests,
    InputTokens,
    OutputTokens,
    DeviceMillis,
    UsdMicros,
    /// Input the vendor served from its prompt cache; `InputTokens` then
    /// counts only the rest.
    CachedInputTokens,
    /// Input the vendor wrote to its prompt cache, billed above plain input.
    /// `InputTokens` does not count it.
    CacheWriteTokens,
}
impl Meter {
    pub const ALL: [Self; 7] = [
        Self::Requests,
        Self::InputTokens,
        Self::OutputTokens,
        Self::DeviceMillis,
        Self::UsdMicros,
        Self::CachedInputTokens,
        Self::CacheWriteTokens,
    ];
    pub const fn index(self) -> usize {
        self as usize
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Window {
    /// Live holds plus unexpired occupancy.
    Held,
    /// Up to `amount` tokens, refilling one every `every` ms.
    Bucket {
        every: Millis,
        #[serde(default, skip_serializing_if = "BucketBasis::is_exposure")]
        basis: BucketBasis,
    },
    Hour,
    Day,
    Week,
    Total,
}
/// The event that spends a token. Exposure preserves the admission-time debit.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum BucketBasis {
    /// Each successful admission spends tokens, including work subsequently released.
    Attempts,
    /// Admission spends the reservation; conclusive release refunds it.
    #[default]
    Exposure,
    /// Live holds reserve room. Completion spends the settled quantity.
    Actual,
}
impl BucketBasis {
    fn is_exposure(&self) -> bool {
        *self == Self::Exposure
    }
}
impl Window {
    /// The windows with persisted counters, in counter order.
    pub const CALENDAR: [Self; 4] = [Self::Hour, Self::Day, Self::Week, Self::Total];
    /// ISO weeks start Monday; Unix epoch was Thursday. The offset also handles
    /// the partial first week without negative or wrapping arithmetic.
    pub const fn id(self, time: Millis) -> u64 {
        match self {
            Self::Hour => time / HOUR,
            Self::Day => time / DAY,
            Self::Week => (time / DAY + 3) / 7,
            Self::Held | Self::Bucket { .. } | Self::Total => 0,
        }
    }
    const fn counter(self) -> Option<usize> {
        match self {
            Self::Hour => Some(0),
            Self::Day => Some(1),
            Self::Week => Some(2),
            Self::Total => Some(3),
            Self::Held | Self::Bucket { .. } => None,
        }
    }
    /// Start and end of the calendar window containing `time`.
    fn bounds(self, time: Millis) -> Option<(Millis, Millis)> {
        let id = self.id(time);
        match self {
            Self::Hour => Some((id * HOUR, (id + 1).saturating_mul(HOUR))),
            Self::Day => Some((id * DAY, (id + 1).saturating_mul(DAY))),
            Self::Week => Some((
                (id * 7).saturating_sub(3) * DAY,
                (id * 7 + 4).saturating_mul(DAY),
            )),
            Self::Held | Self::Bucket { .. } | Self::Total => None,
        }
    }
    /// Two limits on one meter must differ in kind; a bucket's rate is not a kind.
    const fn kind(self) -> Self {
        match self {
            Self::Bucket { .. } => Self::Bucket {
                every: 0,
                basis: BucketBasis::Exposure,
            },
            other => other,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limit {
    pub meter: Meter,
    pub window: Window,
    pub amount: u64,
    /// Headroom only asks through an owner node may use.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reserve: u64,
    /// Linear schedule for Hour/Day/Week: `min(t, pace + t·elapsed/len)`. It
    /// stops running ahead of the schedule; it does not bound bursts after idleness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pace: Option<u64>,
}
fn is_zero(value: &u64) -> bool {
    *value == 0
}
/// For example "100000 input tokens per day".
impl std::fmt::Display for Limit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let meter = match self.meter {
            Meter::Requests => "requests",
            Meter::InputTokens => "input tokens",
            Meter::OutputTokens => "output tokens",
            Meter::DeviceMillis => "device milliseconds",
            Meter::UsdMicros => "USD micros",
            Meter::CachedInputTokens => "cached input tokens",
            Meter::CacheWriteTokens => "cache write tokens",
        };
        write!(f, "{} {meter} ", self.amount)?;
        match self.window {
            Window::Held => f.write_str("at once"),
            Window::Bucket { every, .. } => write!(f, "refilling one every {every} ms"),
            Window::Hour => f.write_str("per hour"),
            Window::Day => f.write_str("per day"),
            Window::Week => f.write_str("per week"),
            Window::Total => f.write_str("in total"),
        }
    }
}
impl Limit {
    pub const fn new(meter: Meter, window: Window, amount: u64) -> Self {
        Self {
            meter,
            window,
            amount,
            reserve: 0,
            pace: None,
        }
    }
    const fn threshold(&self, owner: bool) -> u64 {
        if owner {
            self.amount
        } else {
            self.amount.saturating_sub(self.reserve)
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Charge(pub [u64; Meter::ALL.len()]);
impl Charge {
    pub const fn get(self, meter: Meter) -> u64 {
        self.0[meter.index()]
    }
    pub fn set(&mut self, meter: Meter, value: u64) {
        self.0[meter.index()] = value;
    }
    pub fn exceeds(self, bound: Self) -> bool {
        self.0
            .iter()
            .zip(bound.0)
            .any(|(actual, reserved)| *actual > reserved)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Usage {
    Observed(Charge),
    /// Charges the reserved amount.
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    /// Immutable once configured.
    pub parent: Option<Key>,
    /// The configuring caller's version; never interpreted here.
    pub revision: u64,
    pub limits: Vec<Limit>,
    /// Maximum queue depth when this scope prevents admission.
    pub queue: u16,
    /// Asks through an owner node may use every limit's `reserve`, and go
    /// ahead of ordinary waiters.
    pub owner: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    pub id: HoldId,
    /// Existing binding first, otherwise the rendezvous winner.
    pub preferred: Candidate,
    pub alternatives: Vec<Candidate>,
    /// `false` is "immediate only"; never encode it as a deadline of now.
    pub wait: bool,
    pub deadline: Option<Millis>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Admit(usize),
    /// `not_before` is a recheck time, not a promise.
    Wait {
        not_before: Option<Millis>,
    },
    Refuse(Refusal),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub at: Key,
    pub why: Why,
    pub retry_at: Option<Millis>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The meter, window and amount of the limit that did not fit.
    Limit(Meter, Window, u64),
    Blocked(u16),
    QueueFull,
    Deadline,
    /// The limit can never admit this charge.
    Impossible(Meter, Window, u64),
    UnknownKey,
    /// The id already holds a reservation.
    Duplicate,
    InvalidScopes,
    NeedsSignIn,
}
impl std::fmt::Display for Why {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Limit(meter, window, amount) => write!(
                f,
                "not enough remains of the limit of {}",
                Limit::new(*meter, *window, *amount)
            ),
            Self::Impossible(meter, window, amount) => write!(
                f,
                "the request needs more than the limit of {}",
                Limit::new(*meter, *window, *amount)
            ),
            Self::Blocked(status) => {
                write!(f, "admission is paused after upstream status {status}")
            }
            Self::QueueFull => f.write_str("the admission queue is full"),
            Self::Deadline => f.write_str("the admission deadline passed"),
            Self::UnknownKey => f.write_str("the budget is not configured"),
            Self::NeedsSignIn => f.write_str("the account needs sign-in"),
            Self::InvalidScopes => f.write_str("invalid reservation scopes"),
            Self::Duplicate => f.write_str("the reservation already exists"),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Discharged {
    /// Unknown id: already discharged, or never held. Nothing changed.
    Gone,
    Released,
    Charged {
        overrun: bool,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    Limits,
    /// Missing parent, a cycle, or a changed parent.
    Parent,
    /// Holds, occupancy, children or current usage remain; set limits to 0 instead.
    InUse,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counter {
    pub window_id: u64,
    pub used: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Tokens {
    meter: Meter,
    tokens: u64,
    at: Millis,
    #[serde(default, skip_serializing_if = "is_zero")]
    debt: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    spec: Spec,
    counters: [[Counter; 4]; Meter::ALL.len()],
    buckets: Vec<Tokens>,
    block: Option<(Millis, u16)>,
    #[serde(default, skip_serializing_if = "is_zero")]
    block_since: Millis,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    needs_sign_in: bool,
}
impl Node {
    pub fn spec(&self) -> &Spec {
        &self.spec
    }
    /// The persisted counter; zero for windows without one.
    pub fn counter(&self, meter: Meter, window: Window) -> Counter {
        window
            .counter()
            .map_or_else(Counter::default, |w| self.counters[meter.index()][w])
    }
    pub fn counter_at(&self, meter: Meter, window: Window, time: Millis) -> Counter {
        let counter = self.counter(meter, window);
        let next = window.id(time);
        if next > counter.window_id {
            Counter {
                window_id: next,
                used: 0,
            }
        } else {
            counter
        }
    }
    fn advance(&mut self, time: Millis) {
        for meter in Meter::ALL {
            for (w, window) in Window::CALENDAR.into_iter().enumerate() {
                self.counters[meter.index()][w] = self.counter_at(meter, window, time);
            }
        }
    }
    /// Integer refill; a partial interval carries over until the bucket is full.
    fn tokens(&self, meter: Meter, amount: u64, every: Millis, now: Millis) -> Tokens {
        let t = self
            .buckets
            .iter()
            .find(|b| b.meter == meter)
            .copied()
            .unwrap_or(Tokens {
                meter,
                tokens: amount,
                at: now,
                debt: 0,
            });
        let count = now.saturating_sub(t.at) / every;
        let refill = count.saturating_sub(t.debt);
        Tokens {
            tokens: t.tokens.saturating_add(refill).min(amount),
            debt: t.debt.saturating_sub(count),
            at: if refill >= amount {
                now
            } else {
                t.at + count * every
            },
            ..t
        }
    }
}
/// Scope hierarchies and live reservations. The durable owner commits the
/// selected candidate, binding change and work id together.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Book {
    #[serde(with = "entries")]
    nodes: BTreeMap<Key, Node>,
    #[serde(with = "entries")]
    holds: BTreeMap<HoldId, Reservation>,
    /// Charged work that still occupies `Held` capacity until its deadline.
    /// The owner derives it again after a restore; it is never charged.
    #[serde(skip)]
    occupancy: BTreeMap<HoldId, (Reservation, Millis)>,
    high_water: Millis,
}
impl Book {
    pub fn high_water(&self) -> Millis {
        self.high_water
    }
    pub fn node(&self, key: Key) -> Option<&Node> {
        self.nodes.get(&key)
    }
    pub fn nodes(&self) -> impl Iterator<Item = (&Key, &Node)> {
        self.nodes.iter()
    }
    pub fn holds(&self) -> impl Iterator<Item = (&HoldId, &Reservation)> {
        self.holds.iter()
    }
    pub fn hold(&self, id: HoldId) -> Option<&Reservation> {
        self.holds.get(&id)
    }
    /// Root first. An unknown key or a cycle returns the offending key.
    pub fn path(&self, leaf: Key) -> Result<Vec<Key>, Key> {
        let mut path = Vec::new();
        let mut next = Some(leaf);
        while let Some(key) = next {
            let node = self.nodes.get(&key).ok_or(key)?;
            if path.contains(&key) {
                return Err(key);
            }
            path.push(key);
            next = node.spec.parent;
        }
        path.reverse();
        Ok(path)
    }
    fn owner(&self, path: &[Key]) -> bool {
        path.iter()
            .any(|key| self.nodes.get(key).is_some_and(|n| n.spec.owner))
    }
    /// Live reservations through `key`.
    pub fn reserved(&self, key: Key, meter: Meter) -> u64 {
        self.holds
            .values()
            .filter(|h| h.path.contains(&key))
            .fold(0, |n, h| n.saturating_add(h.debit(key).reserved.get(meter)))
    }
    /// Unexpired occupancy through `key`.
    pub fn occupied(&self, key: Key, meter: Meter, now: Millis) -> u64 {
        self.occupancy
            .values()
            .filter(|(h, until)| *until > now && h.path.contains(&key))
            .fold(0, |n, (h, _)| {
                n.saturating_add(h.debit(key).reserved.get(meter))
            })
    }
    /// Changes limits only. Counters, holds and occupancy are untouched, so a
    /// lowered limit still counts work already admitted. A hold does not record
    /// how its bucket debit was made, so changing a bucket's basis while a hold
    /// passes through `key` is refused with [`ConfigError::InUse`] and changes
    /// nothing; discharge the holds first.
    pub fn configure(&mut self, key: Key, spec: Option<Spec>) -> Result<(), ConfigError> {
        let Some(spec) = spec else {
            if !self.nodes.contains_key(&key) {
                return Ok(());
            }
            let at = self.high_water;
            let used = self.nodes[&key].counters.iter().any(|meter| {
                Window::CALENDAR
                    .into_iter()
                    .zip(meter)
                    .any(|(window, c)| c.window_id == window.id(at) && c.used > 0)
            });
            if used
                || self.holds.values().any(|h| h.path.contains(&key))
                || self.occupancy.values().any(|(h, _)| h.path.contains(&key))
                || self.nodes.values().any(|n| n.spec.parent == Some(key))
            {
                return Err(ConfigError::InUse);
            }
            self.nodes.remove(&key);
            return Ok(());
        };
        let valid = |l: &Limit| {
            l.reserve <= l.amount
                && match l.window {
                    Window::Held | Window::Total => l.pace.is_none(),
                    Window::Bucket { every, .. } => every > 0 && l.pace.is_none(),
                    Window::Hour | Window::Day | Window::Week => true,
                }
        };
        let mut kinds: Vec<_> = spec
            .limits
            .iter()
            .map(|l| (l.meter, l.window.kind()))
            .collect();
        kinds.sort_unstable();
        kinds.dedup();
        if kinds.len() != spec.limits.len() || !spec.limits.iter().all(valid) {
            return Err(ConfigError::Limits);
        }
        let parent_ok = match (self.nodes.get(&key), spec.parent) {
            (Some(old), _) => old.spec.parent == spec.parent,
            (None, Some(parent)) => self.path(parent).is_ok_and(|path| !path.contains(&key)),
            (None, None) => true,
        };
        if !parent_ok {
            return Err(ConfigError::Parent);
        }
        let basis = |limits: &[Limit], meter| {
            limits.iter().find_map(|l| match l.window {
                Window::Bucket { basis, .. } if l.meter == meter => Some(basis),
                _ => None,
            })
        };
        if let Some(old) = self.nodes.get(&key)
            && spec.limits.iter().any(|l| {
                basis(&old.spec.limits, l.meter)
                    .zip(basis(&spec.limits, l.meter))
                    .is_some_and(|(was, now)| was != now)
            })
            && self.holds.values().any(|h| h.path.contains(&key))
        {
            return Err(ConfigError::InUse);
        }
        let at = self.high_water;
        let node = self.nodes.entry(key).or_insert_with(|| {
            let mut node = Node {
                spec: Spec::default(),
                counters: [[Counter::default(); 4]; Meter::ALL.len()],
                buckets: Vec::new(),
                block: None,
                block_since: 0,
                needs_sign_in: false,
            };
            node.advance(at);
            node
        });
        let bucket = |l: &&Limit| matches!(l.window, Window::Bucket { .. });
        node.buckets.retain(|b| {
            spec.limits
                .iter()
                .filter(bucket)
                .any(|l| l.meter == b.meter)
        });
        for l in spec.limits.iter().filter(bucket) {
            if node.buckets.iter().all(|b| b.meter != l.meter) {
                node.buckets.push(Tokens {
                    meter: l.meter,
                    tokens: l.amount,
                    debt: 0,
                    at,
                });
            }
        }
        node.spec = spec;
        Ok(())
    }
    pub fn advance(&mut self, time: Millis) {
        self.high_water = self.high_water.max(time);
        for node in self.nodes.values_mut() {
            node.advance(self.high_water);
        }
        let now = self.high_water;
        self.occupancy.retain(|_, (_, until)| *until > now);
    }
    /// Test every candidate against the live queue and record just the winner.
    /// The returned index identifies the account to journal with this hold.
    pub fn admit(&mut self, queue: &Queue, ask: &Ask, now: Millis) -> Result<usize, Refusal> {
        let immediate = Ask {
            wait: false,
            ..ask.clone()
        };
        match decide(self, queue, &immediate, now) {
            Decision::Admit(index) => {
                let candidate = ask.candidates().nth(index).expect("selected candidate");
                self.restore(ask.id, candidate, now)?;
                Ok(index)
            }
            Decision::Refuse(r) => Err(r),
            Decision::Wait { .. } => unreachable!("immediate admission"),
        }
    }
    /// Replay an accepted assignment without reselecting or checking new limits.
    pub fn restore(
        &mut self,
        id: HoldId,
        candidate: &Candidate,
        now: Millis,
    ) -> Result<(), Refusal> {
        if self.holds.contains_key(&id) {
            return Err(Refusal {
                at: candidate.leaf,
                why: Why::Duplicate,
                retry_at: None,
            });
        }
        let held = candidate.expand(self)?.reservation;
        self.advance(now);
        for (key, debit) in held.debits() {
            let node = self.nodes.get_mut(&key).expect("expanded scope");
            for limit in &node.spec.limits {
                if let Window::Bucket { every, basis } = limit.window
                    && basis != BucketBasis::Actual
                {
                    let mut t = node.tokens(limit.meter, limit.amount, every, self.high_water);
                    t.tokens = t.tokens.saturating_sub(debit.reserved.get(limit.meter));
                    if let Some(b) = node.buckets.iter_mut().find(|b| b.meter == t.meter) {
                        *b = t;
                    }
                }
            }
        }
        self.holds.insert(id, held);
        Ok(())
    }
    /// The caller derives each scope's usage from the same verified outcome.
    pub fn charge_scopes(
        &mut self,
        id: HoldId,
        now: Millis,
        usage: impl Fn(Key) -> Usage,
    ) -> Discharged {
        let Some(held) = self.holds.remove(&id) else {
            return Discharged::Gone;
        };
        self.advance(now);
        let mut overrun = false;
        for (key, debit) in held.debits() {
            let Some(node) = self.nodes.get_mut(&key) else {
                continue;
            };
            let actual = debit.actual(usage(key));
            overrun |= actual.exceeds(debit.reserved);
            for meter in Meter::ALL {
                for counter in &mut node.counters[meter.index()] {
                    counter.used = counter.used.saturating_add(actual.get(meter));
                }
            }
            for limit in &node.spec.limits {
                if let Window::Bucket {
                    every,
                    basis: BucketBasis::Actual,
                } = limit.window
                {
                    let mut t = node.tokens(limit.meter, limit.amount, every, self.high_water);
                    let spend = actual.get(limit.meter);
                    t.debt = t.debt.saturating_add(spend.saturating_sub(t.tokens));
                    t.tokens = t.tokens.saturating_sub(spend);
                    if let Some(b) = node.buckets.iter_mut().find(|b| b.meter == t.meter) {
                        *b = t;
                    }
                }
            }
        }
        Discharged::Charged { overrun }
    }
    pub fn charge(&mut self, id: HoldId, usage: Usage, now: Millis) -> Discharged {
        self.charge_scopes(id, now, |_| usage)
    }
    /// Only on conclusive evidence that nothing ran.
    pub fn release(&mut self, id: HoldId) -> Discharged {
        let Some(held) = self.holds.remove(&id) else {
            return Discharged::Gone;
        };
        for (key, debit) in held.debits() {
            let Some(node) = self.nodes.get_mut(&key) else {
                continue;
            };
            for limit in &node.spec.limits {
                if matches!(
                    limit.window,
                    Window::Bucket {
                        basis: BucketBasis::Exposure,
                        ..
                    }
                ) && let Some(b) = node.buckets.iter_mut().find(|b| b.meter == limit.meter)
                {
                    b.tokens = b
                        .tokens
                        .saturating_add(debit.reserved.get(limit.meter))
                        .min(limit.amount);
                }
            }
        }
        Discharged::Released
    }
    /// Keeps already-charged scopes occupied until the enforceable deadline.
    pub fn occupy(
        &mut self,
        id: HoldId,
        candidate: &Candidate,
        until: Millis,
    ) -> Result<(), Refusal> {
        let held = candidate.expand(self)?.reservation;
        if until > self.high_water {
            self.occupancy.insert(id, (held, until));
        }
        Ok(())
    }
    /// Merge overlapping reports into one outage. A gap starts a new wait budget.
    pub fn block(
        &mut self,
        key: Key,
        since: Millis,
        until: Millis,
        status: u16,
    ) -> Result<(), Key> {
        let node = self.nodes.get_mut(&key).ok_or(key)?;
        if since >= until {
            return Ok(());
        }
        match node.block {
            Some(_) if until < node.block_since => {}
            Some((end, _)) if since <= end => {
                node.block_since = node.block_since.min(since);
                if until > end {
                    node.block = Some((until, status));
                }
            }
            _ => {
                node.block_since = since;
                node.block = Some((until, status));
            }
        }
        Ok(())
    }

    /// Apply a verified recovery in health-event order, independently of requests.
    pub fn clear_block(&mut self, key: Key) -> Result<(), Key> {
        let node = self.nodes.get_mut(&key).ok_or(key)?;
        node.block = None;
        node.block_since = 0;
        Ok(())
    }
    /// The caller parses seconds or a date relative to its response clock.
    pub fn retry_deadline(
        now: Millis,
        retry_at: Option<Millis>,
        default_delay: Millis,
        max_delay: Millis,
    ) -> Millis {
        retry_at
            .filter(|at| *at >= now)
            .unwrap_or_else(|| now.saturating_add(default_delay))
            .min(now.saturating_add(max_delay))
    }
    /// Only a verified sign-in clears a persistent authentication block.
    pub fn set_needs_sign_in(&mut self, key: Key, required: bool) -> Result<(), Key> {
        self.nodes.get_mut(&key).ok_or(key)?.needs_sign_in = required;
        Ok(())
    }
    pub fn view(&self, queue: &Queue, now: Millis) -> View {
        let now = now.max(self.high_water);
        let nodes = self
            .nodes
            .iter()
            .map(|(key, node)| NodeView {
                key: *key,
                spec: node.spec.clone(),
                limits: node
                    .spec
                    .limits
                    .iter()
                    .map(|limit| LimitView {
                        limit: *limit,
                        used: node.counter_at(limit.meter, limit.window, now).used,
                        reserved: self.reserved(*key, limit.meter),
                        occupied: self.occupied(*key, limit.meter, now),
                        tokens: match limit.window {
                            Window::Bucket { every, .. } => {
                                Some(node.tokens(limit.meter, limit.amount, every, now).tokens)
                            }
                            _ => None,
                        },
                    })
                    .collect(),
                needs_sign_in: node.needs_sign_in,
                block: node.block.filter(|(until, _)| *until > now),
                holds: self
                    .holds
                    .iter()
                    .filter(|(_, held)| {
                        held.path.contains(key)
                            && !held.path.iter().any(|child| {
                                self.nodes
                                    .get(child)
                                    .is_some_and(|n| n.spec.parent == Some(*key))
                            })
                    })
                    .map(|(id, _)| *id)
                    .collect(),
            })
            .collect();
        let waiters = queue
            .waiters()
            .iter()
            .map(|ask| (ask.clone(), decide(self, queue, ask, now)))
            .collect();
        View {
            now,
            nodes,
            waiters,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    pub now: Millis,
    pub nodes: Vec<NodeView>,
    pub waiters: Vec<(Ask, Decision)>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeView {
    pub key: Key,
    pub spec: Spec,
    pub limits: Vec<LimitView>,
    pub block: Option<(Millis, u16)>,
    pub needs_sign_in: bool,
    /// Holds that have a terminal debit at this node.
    pub holds: Vec<HoldId>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitView {
    pub limit: Limit,
    pub used: u64,
    pub reserved: u64,
    pub occupied: u64,
    pub tokens: Option<u64>,
}

#[derive(Clone, Copy)]
struct Failure {
    at: Key,
    why: Why,
    recheck: Option<Millis>,
}

impl Ask {
    pub fn immediate(id: HoldId, leaf: Key, charge: Charge) -> Self {
        Self {
            id,
            preferred: Candidate::path(leaf, charge),
            alternatives: Vec::new(),
            wait: false,
            deadline: None,
        }
    }
    fn candidates(&self) -> impl Iterator<Item = &Candidate> {
        std::iter::once(&self.preferred).chain(&self.alternatives)
    }
    fn preferred_scopes(&self, book: &Book, now: Millis) -> Option<reservation::Expanded> {
        self.candidates()
            .filter_map(|candidate| candidate.expand(book).ok())
            .find(|candidate| may_wait(&failures(book, candidate, now, |_, _, _| 0), self.deadline))
    }
}

/// A waiting request claims its first fitting assignment, or its preferred
/// assignment while it waits. Owner priority applies per scope.
pub fn decide(book: &Book, queue: &Queue, ask: &Ask, now: Millis) -> Decision {
    let now = now.max(book.high_water);
    let refuse = |why| {
        Decision::Refuse(Refusal {
            at: ask.preferred.leaf,
            why,
            retry_at: None,
        })
    };
    if ask.deadline.is_some_and(|deadline| deadline < now) {
        return refuse(Why::Deadline);
    }
    if book.holds.contains_key(&ask.id) {
        return refuse(Why::Duplicate);
    }
    let occupied = match queue.plan(book, ask, now) {
        Ok(chosen) => return Decision::Admit(chosen),
        Err(occupied) => occupied,
    };
    let mut first = None;
    let mut wait: Option<Refusal> = None;
    let mut preferred_failures = Vec::new();
    for (index, candidate) in ask.candidates().enumerate() {
        let expanded = match candidate.expand(book) {
            Ok(x) => x,
            Err(r) if r.why == Why::UnknownKey => {
                first.get_or_insert(r);
                continue;
            }
            Err(r) => return Decision::Refuse(r),
        };
        let failures = failures(book, &expanded, now, |k, m, owner| {
            occupied.get(k, m, owner)
        });
        let Some(&f) = failures.first() else {
            return Decision::Admit(index);
        };
        let sign_in = failures.iter().find(|f| f.why == Why::NeedsSignIn);
        let impossible = sign_in.or_else(|| {
            failures
                .iter()
                .find(|f| matches!(f.why, Why::Impossible(..)))
        });
        let retry_at = failures.iter().filter_map(|f| f.recheck).max();
        let failure = if ask.wait { impossible } else { sign_in }.unwrap_or(&f);
        first.get_or_insert(Refusal {
            at: failure.at,
            why: failure.why,
            retry_at: if impossible.is_some() { None } else { retry_at },
        });
        let order = |time: Option<Millis>| (time.is_none(), time);
        if impossible.is_none() && !retry_at.zip(ask.deadline).is_some_and(|(t, d)| t > d) {
            if ask.wait && preferred_failures.is_empty() {
                preferred_failures = failures;
            }
            if wait.is_some_and(|old| order(retry_at) >= order(old.retry_at)) {
                continue;
            }
            wait = Some(Refusal {
                at: f.at,
                why: f.why,
                retry_at,
            });
        }
    }
    if let Some(retryable) = wait {
        if !ask.wait {
            return Decision::Refuse(retryable);
        }
        let not_before = retryable.retry_at;
        if let Some(at) = queue.full_scope(book, ask, now, &preferred_failures) {
            return Decision::Refuse(Refusal {
                at,
                why: Why::QueueFull,
                retry_at: not_before,
            });
        }
        return Decision::Wait { not_before };
    }
    Decision::Refuse(first.expect("preferred candidate"))
}

fn may_wait(failures: &[Failure], deadline: Option<Millis>) -> bool {
    failures.iter().all(|f| {
        !matches!(f.why, Why::Impossible(..) | Why::NeedsSignIn)
            && !f.recheck.zip(deadline).is_some_and(|(at, end)| at > end)
    })
}

fn failures(
    book: &Book,
    candidate: &reservation::Expanded,
    now: Millis,
    claimed: impl Fn(Key, Meter, bool) -> u64,
) -> Vec<Failure> {
    let mut result = Vec::new();
    for (key, debit) in candidate.reservation.debits() {
        let node = &book.nodes[&key];
        let owner = candidate.owners[&key];
        if node.needs_sign_in {
            result.push(Failure {
                at: key,
                why: Why::NeedsSignIn,
                recheck: None,
            });
        }
        if let Some((until, status)) = node.block.filter(|(until, _)| *until > now) {
            result.push(Failure {
                at: key,
                why: Why::Blocked(status),
                recheck: Some(until),
            });
        }
        for limit in &node.spec.limits {
            let queued = claimed(key, limit.meter, owner);
            if let Some((impossible, recheck)) = shortfall(
                book,
                key,
                node,
                limit,
                owner,
                debit.reserved.get(limit.meter),
                queued,
                now,
            ) {
                result.push(Failure {
                    at: key,
                    why: if impossible {
                        Why::Impossible(limit.meter, limit.window, limit.amount)
                    } else {
                        Why::Limit(limit.meter, limit.window, limit.amount)
                    },
                    recheck,
                });
            }
        }
    }
    result
}

/// `None` when the limit fits; otherwise whether it never can and the
/// earliest known time it might.
#[allow(clippy::too_many_arguments)]
fn shortfall(
    book: &Book,
    key: Key,
    node: &Node,
    limit: &Limit,
    owner: bool,
    charge: u64,
    queued: u64,
    now: Millis,
) -> Option<(bool, Option<Millis>)> {
    let t = limit.threshold(owner);
    let need = |base: u64| base.checked_add(queued).and_then(|n| n.checked_add(charge));
    match limit.window {
        Window::Held => {
            let live = book.reserved(key, limit.meter);
            let occupied = book.occupied(key, limit.meter, now);
            if need(live.saturating_add(occupied)).is_some_and(|n| n <= t) {
                return None;
            }
            // Only expiring occupancy is a known time; a live hold ends whenever it ends.
            let recheck = (live == 0 && queued == 0)
                .then(|| {
                    book.occupancy
                        .values()
                        .filter(|(h, until)| *until > now && h.path.contains(&key))
                        .map(|(_, until)| *until)
                        .max()
                })
                .flatten();
            Some((charge > t, recheck))
        }
        Window::Bucket { every, basis } => {
            let tokens = node.tokens(limit.meter, limit.amount, every, now);
            let held = if basis == BucketBasis::Actual {
                book.reserved(key, limit.meter)
            } else {
                0
            };
            let want = need((limit.amount - t).saturating_add(held));
            if want.is_some_and(|n| tokens.tokens >= n) {
                return None;
            }
            let recheck = want.filter(|n| *n <= limit.amount).map(|n| {
                tokens.at.saturating_add(
                    (n - tokens.tokens)
                        .saturating_add(tokens.debt)
                        .saturating_mul(every),
                )
            });
            Some((charge > t, recheck))
        }
        window => {
            let used = node.counter_at(limit.meter, window, now).used;
            let reserved = book.reserved(key, limit.meter);
            let bounds = window.bounds(now);
            let allow = match (limit.pace, bounds) {
                (Some(pace), Some((start, end))) => {
                    let ramp = u128::from(t) * u128::from(now - start) / u128::from(end - start);
                    t.min(u64::try_from(ramp).unwrap_or(u64::MAX).saturating_add(pace))
                }
                _ => t,
            };
            let total = need(used.saturating_add(reserved));
            if total.is_some_and(|n| n <= allow) {
                return None;
            }
            let exhausted = used.saturating_add(charge) > t;
            let recheck = if exhausted {
                bounds.map(|(_, end)| end)
            } else {
                match (limit.pace, bounds, total) {
                    (Some(pace), Some((start, end)), Some(n)) if n <= t && n > pace => {
                        let span = u128::from(n - pace) * u128::from(end - start);
                        let elapsed = span.div_ceil(u128::from(t));
                        Some(start.saturating_add(u64::try_from(elapsed).unwrap_or(u64::MAX)))
                    }
                    _ => None,
                }
            };
            Some((
                charge > t || (window == Window::Total && exhausted),
                recheck,
            ))
        }
    }
}

/// The earliest time after `now` at which anything on the ask's path changes
/// without a mutation: occupancy or block expiry, a bucket token, a pace
/// time, a window rollover.
pub fn next_event(book: &Book, ask: &Ask, now: Millis) -> Option<Millis> {
    let now = now.max(book.high_water);
    let path: std::collections::BTreeSet<_> = ask
        .candidates()
        .filter_map(|c| c.expand(book).ok())
        .flat_map(|c| c.reservation.path)
        .collect();
    let mut times = Vec::new();
    for key in &path {
        let node = &book.nodes[key];
        times.extend(node.block.map(|(until, _)| until));
        times.extend(
            book.occupancy
                .values()
                .filter(|(h, _)| h.path.contains(key))
                .map(|(_, until)| *until),
        );
        for limit in &node.spec.limits {
            match limit.window {
                Window::Bucket { every, .. } => {
                    let tokens = node.tokens(limit.meter, limit.amount, every, now);
                    if tokens.tokens < limit.amount {
                        times.push(tokens.at.saturating_add(every));
                    }
                }
                window => times.extend(window.bounds(now).map(|(_, end)| end)),
            }
        }
    }
    let ask = Ask {
        wait: true,
        deadline: None,
        ..ask.clone()
    };
    if let Decision::Wait {
        not_before: Some(time),
    } = decide(book, &Queue::default(), &ask, now)
    {
        times.push(time);
    }
    times.into_iter().filter(|time| *time > now).min()
}

/// Maps as ordered entry lists: DAG-CBOR and JSON maps need string keys.
mod entries {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
    use std::collections::BTreeMap;
    pub fn serialize<K: Serialize + Ord, V: Serialize, S: Serializer>(
        value: &BTreeMap<K, V>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        value.iter().collect::<Vec<_>>().serialize(s)
    }
    pub fn deserialize<
        'de,
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    >(
        d: D,
    ) -> Result<BTreeMap<K, V>, D::Error> {
        let entries = Vec::<(K, V)>::deserialize(d)?;
        if entries.windows(2).any(|p| p[0].0 >= p[1].0) {
            return Err(D::Error::custom("unordered or duplicate map entries"));
        }
        Ok(entries.into_iter().collect())
    }
}
