//! Account selection uses the caller's catalog, capacity decisions and clock.
use super::{Ask, Book, Candidate, HoldId, Key, Millis, Queue, Refusal, Why};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroUsize;

pub type Identity = [u8; 32];

pub const DEFAULT_MAX_WAIT: super::Millis = 60_000;

/// The owner generation advances on revocation or replacement, not on token refresh.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct Target {
    pub account: Identity,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct Affinity {
    pub principal: Identity,
    pub upstream: Identity,
    pub eligibility: Identity,
    pub value: Identity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Pin {
    pub affinity: Affinity,
    pub target: Target,
}

/// The health owner journals the onset of the current outage and publishes
/// Ready on recovery, independently of requests. A retry extension keeps its onset.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Availability {
    Ready,
    Cooling {
        since: Millis,
        retry_at: Option<Millis>,
    },
    NeedsSignIn,
}

impl Availability {
    fn at(self, now: Millis) -> Self {
        match self {
            Self::Cooling {
                retry_at: Some(end),
                ..
            } if now >= end => Self::Ready,
            health => health,
        }
    }

    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::NeedsSignIn, _) | (_, Self::NeedsSignIn) => Self::NeedsSignIn,
            (Self::Ready, health) | (health, Self::Ready) => health,
            (
                Self::Cooling {
                    since: a,
                    retry_at: x,
                },
                Self::Cooling {
                    since: b,
                    retry_at: y,
                },
            ) => Self::Cooling {
                since: a.min(b),
                retry_at: x.zip(y).map(|(x, y)| x.max(y)),
            },
        }
    }
}

pub struct SoftCandidate {
    pub target: Target,
    pub assignment: Candidate,
    /// Account health reported outside the book. Blocks on its scopes also apply.
    pub health: Availability,
}

pub struct SoftAsk {
    pub id: HoldId,
    pub affinity: Affinity,
    pub pin: Option<Pin>,
    pub max_wait: Millis,
    pub deadline: Option<Millis>,
    pub candidates: Vec<SoftCandidate>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    /// The hold is installed. Journal its assignment and this pin together.
    Bind(Pin),
    Wait {
        pin: Pin,
        retry_at: Option<Millis>,
    },
    Unavailable {
        retry_at: Option<Millis>,
    },
}

impl Affinity {
    fn score(&self, target: Target) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"hellas.admission.rendezvous.v1")
            .chain_update(self.principal)
            .chain_update(self.upstream)
            .chain_update(self.eligibility)
            .chain_update(self.value)
            .chain_update(target.account)
            .finalize()
            .into()
    }
}

impl SoftCandidate {
    fn availability(&self, book: &Book, now: Millis) -> Result<Availability, Refusal> {
        let scopes = self.assignment.expand(book)?;
        let mut health = self.health.at(now);
        for key in scopes.reservation.scopes() {
            let node = &book.nodes[key];
            if node.needs_sign_in {
                return Ok(Availability::NeedsSignIn);
            }
            if let Some((end, _)) = node.block.filter(|(end, _)| *end > now) {
                health = health.merge(Availability::Cooling {
                    since: node.block_since,
                    retry_at: Some(end),
                });
            }
        }
        Ok(health)
    }
}

impl Book {
    /// During the pin's cooldown budget, wait without a hold. Otherwise try
    /// healthy assignments in pin and rendezvous order against the live queue.
    /// The owner commits the returned binding together with the hold.
    pub fn admit_soft(
        &mut self,
        queue: &Queue,
        request: &SoftAsk,
        now: Millis,
    ) -> Result<Selection, Refusal> {
        let now = now.max(self.high_water());
        let refusal = |why, retry_at| Refusal {
            at: Key::Upstream(request.affinity.upstream),
            why,
            retry_at,
        };
        if request.deadline.is_some_and(|d| d < now) {
            return Err(refusal(Why::Deadline, None));
        }
        if self.hold(request.id).is_some() {
            return Err(refusal(Why::Duplicate, None));
        }
        let before_deadline = |selection, retry_at: Option<Millis>| {
            if retry_at.zip(request.deadline).is_some_and(|(t, d)| t > d) {
                Err(refusal(Why::Deadline, retry_at))
            } else {
                Ok(selection)
            }
        };

        let pin = request.pin.filter(|p| p.affinity == request.affinity);
        let mut ready = Vec::new();
        let mut earliest = None;
        let mut cooling_pin = None;
        for candidate in &request.candidates {
            match candidate.availability(self, now) {
                Ok(Availability::Ready) => ready.push(candidate),
                Ok(Availability::NeedsSignIn) => {}
                Err(r) if r.why == Why::UnknownKey => {}
                Err(r) => return Err(r),
                Ok(Availability::Cooling { since, retry_at }) => {
                    earliest = earliest.into_iter().chain(retry_at).min();
                    if let Some(pin) = pin.filter(|p| p.target == candidate.target) {
                        let end = since.saturating_add(request.max_wait);
                        if now < end {
                            let retry_at = Some(retry_at.map_or(end, |t| t.min(end)));
                            return before_deadline(Selection::Wait { pin, retry_at }, retry_at);
                        }
                        cooling_pin = Some(pin);
                    }
                }
            }
        }
        ready.sort_by_cached_key(|candidate| {
            (
                pin.is_none_or(|p| p.target != candidate.target),
                std::cmp::Reverse(request.affinity.score(candidate.target)),
                candidate.target,
            )
        });
        let waiting = |retry_at| {
            before_deadline(
                match cooling_pin {
                    Some(pin) => Selection::Wait { pin, retry_at },
                    None => Selection::Unavailable { retry_at },
                },
                retry_at,
            )
        };
        let Some((first, rest)) = ready.split_first() else {
            return waiting(earliest);
        };
        let ask = Ask {
            id: request.id,
            preferred: first.assignment.clone(),
            alternatives: rest.iter().map(|c| c.assignment.clone()).collect(),
            deadline: request.deadline,
            wait: false,
        };
        match self.admit(queue, &ask, now) {
            Ok(index) => Ok(Selection::Bind(Pin {
                affinity: request.affinity,
                target: ready[index].target,
            })),
            Err(r) if matches!(r.why, Why::Limit(..) | Why::Impossible(..)) => {
                waiting(earliest.into_iter().chain(r.retry_at).min())
            }
            Err(r) => Err(r),
        }
    }
}

/// A profile may declare only authoritative vendor fields with at least 128
/// unpredictable bits. Entropy describes the generator, not the wire length
/// or the digest. After eviction, independent reissue is treated like a hash
/// collision. Low-entropy and caller-generated fields cannot establish ownership.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Declaration")]
pub struct HardArtifactField {
    class: u32,
    vendor_entropy_bits: u16,
}

#[derive(Deserialize)]
struct Declaration {
    class: u32,
    vendor_entropy_bits: u16,
}

impl TryFrom<Declaration> for HardArtifactField {
    type Error = &'static str;
    fn try_from(d: Declaration) -> Result<Self, Self::Error> {
        Self::new(d.class, d.vendor_entropy_bits)
    }
}

impl HardArtifactField {
    pub fn new(class: u32, vendor_entropy_bits: u16) -> Result<Self, &'static str> {
        if vendor_entropy_bits < 128 {
            return Err("hard artifacts require at least 128 unpredictable vendor-generated bits");
        }
        Ok(Self {
            class,
            vendor_entropy_bits,
        })
    }

    /// For a turn token the digest must also cover the turn identity.
    pub fn reference(self, issuer: Identity, digest: Identity) -> Artifact {
        Artifact {
            issuer,
            field: self,
            digest,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Artifact {
    issuer: Identity,
    field: HardArtifactField,
    digest: Identity,
}

impl Artifact {
    fn identity(&self) -> (Identity, u32, Identity) {
        (self.issuer, self.field.class, self.digest)
    }
}

impl PartialEq for Artifact {
    fn eq(&self, other: &Self) -> bool {
        self.identity() == other.identity()
    }
}
impl Eq for Artifact {}

/// Per authenticated caller, oldest first. A live conflicting registration
/// stays ambiguous until eviction. Journal the order with the ownership data.
/// The owner bounds the number of authenticated principals it provisions.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HardBindings {
    #[serde(
        serialize_with = "super::entries::serialize",
        deserialize_with = "decode_callers"
    )]
    callers: CallerBindings,
}

type CallerBindings = BTreeMap<Identity, VecDeque<(Artifact, Option<Target>)>>;

fn decode_callers<'de, D: Deserializer<'de>>(d: D) -> Result<CallerBindings, D::Error> {
    let callers: CallerBindings = super::entries::deserialize(d)?;
    for entries in callers.values() {
        let mut seen = BTreeSet::new();
        if entries
            .iter()
            .any(|(artifact, _)| !seen.insert(artifact.identity()))
        {
            return Err(D::Error::custom(
                "duplicate artifact in caller binding table",
            ));
        }
    }
    Ok(callers)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateLost;

impl HardBindings {
    /// Register the authoritative response field before exposing it to this caller.
    pub fn register(
        &mut self,
        principal: Identity,
        artifact: Artifact,
        target: Target,
        capacity: NonZeroUsize,
    ) {
        let entries = self.callers.entry(principal).or_default();
        let previous = entries
            .iter()
            .position(|(entry, _)| *entry == artifact)
            .and_then(|i| entries.remove(i));
        let owner = match previous {
            None => Some(target),
            Some((_, owner)) => owner.filter(|old| *old == target),
        };
        while entries.len() >= capacity.get() {
            entries.pop_front();
        }
        entries.push_back((artifact, owner));
    }

    /// Resolve all fields before touching LRU order. Eligibility must include
    /// cooling accounts so their references can wait on the original owner.
    pub fn resolve(
        &mut self,
        principal: Identity,
        issuer: Identity,
        artifacts: &[Artifact],
        eligible: &[Target],
    ) -> Result<Target, StateLost> {
        let entries = self.callers.get_mut(&principal).ok_or(StateLost)?;
        let mut owner = None;
        for artifact in artifacts {
            if artifact.issuer != issuer {
                return Err(StateLost);
            }
            let target = entries
                .iter()
                .find(|(entry, _)| entry == artifact)
                .and_then(|(_, target)| *target)
                .ok_or(StateLost)?;
            if owner.is_some_and(|old| old != target) {
                return Err(StateLost);
            }
            owner = Some(target);
        }
        let target = owner.filter(|t| eligible.contains(t)).ok_or(StateLost)?;
        for artifact in artifacts {
            entries.retain(|(entry, _)| entry != artifact);
            entries.push_back((*artifact, Some(target)));
        }
        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn target(n: u8) -> Target {
        Target {
            account: [n; 32],
            generation: 1,
        }
    }

    fn soft_request() -> (Book, SoftAsk) {
        let mut book = Book::default();
        let candidates = [0, 1]
            .into_iter()
            .map(|n| {
                let target = target(n);
                let leaf = Key::Account(target.account);
                book.configure(leaf, Some(crate::Spec::default())).unwrap();
                SoftCandidate {
                    target,
                    assignment: Candidate::path(leaf, crate::Charge([1, 0, 0, 0, 0, 0, 0])),
                    health: Availability::Ready,
                }
            })
            .collect();
        let request = SoftAsk {
            id: HoldId([5; 32]),
            affinity: Affinity {
                principal: [1; 32],
                upstream: [2; 32],
                eligibility: [3; 32],
                value: [4; 32],
            },
            pin: None,
            max_wait: 60,
            deadline: None,
            candidates,
        };
        (book, request)
    }

    proptest! {
        #[test]
        fn eviction_and_live_conflict_have_the_same_refusal(class in any::<u32>(), bits in 128u16..=256) {
            let field = HardArtifactField::new(class, bits).unwrap();
            let issuer = [8; 32];
            let caller = [3; 32];
            let a = target(0);
            let b = target(1);
            let eligible = [a, b];
            let limit = NonZeroUsize::new(2).unwrap();
            let [x, y, z, absent] = [0, 1, 2, 3].map(|i| field.reference(issuer, [i; 32]));
            let mut table = HardBindings::default();
            table.register(caller, x, a, limit);
            table.register(caller, y, b, limit);
            prop_assert_eq!(table.resolve(caller, issuer, &[x], &eligible), Ok(a));
            let mut table: HardBindings =
                serde_json::from_str(&serde_json::to_string(&table).unwrap()).unwrap();
            table.register(caller, z, a, limit); // y was least recently used
            prop_assert_eq!(table.resolve(caller, issuer, &[x, z], &eligible), Ok(a));
            table.register(caller, x, b, limit);
            table.register(caller, x, a, limit);
            for (principal, artifact) in [(caller, x), (caller, y), (caller, absent), ([4; 32], z)] {
                prop_assert_eq!(
                    table.resolve(principal, issuer, &[artifact], &eligible),
                    Err(StateLost)
                );
            }
            table.register([4; 32], z, b, limit);
            prop_assert_eq!(table.resolve(caller, issuer, &[z], &[b]), Err(StateLost));
            prop_assert_eq!(table.resolve(caller, issuer, &[z], &eligible), Ok(a));
            prop_assert_eq!(table.resolve([4; 32], issuer, &[z], &eligible), Ok(b));
        }

        #[test]
        fn short_retry_extensions_stop_at_the_first_unavailability(gap in 1u64..30, wait in 30u64..150) {
            let (mut book, mut ask) = soft_request();
            let queue = Queue::default();
            let Selection::Bind(pin) = book.admit_soft(&queue, &ask, 0).unwrap() else {
                unreachable!()
            };
            book.release(ask.id);
            ask.candidates.reverse();
            prop_assert_eq!(book.admit_soft(&queue, &ask, 0), Ok(Selection::Bind(pin)));
            book.release(ask.id);
            ask.pin = Some(pin);
            ask.max_wait = wait;
            let leaf = Key::Account(pin.target.account);
            for now in (10..10 + wait).step_by(gap as usize) {
                book.block(leaf, now, now + gap + 1, 429).unwrap();
                let retry_at = Some((10 + wait).min(now + gap + 1));
                prop_assert_eq!(book.admit_soft(&queue, &ask, now), Ok(Selection::Wait { pin, retry_at }));
                prop_assert!(book.hold(ask.id).is_none());
                book = serde_json::from_str(&serde_json::to_string(&book).unwrap()).unwrap();
            }
            book.block(leaf, 10 + wait, 11 + wait, 429).unwrap();
            let Selection::Bind(new) = book.admit_soft(&queue, &ask, 10 + wait).unwrap() else {
                unreachable!()
            };
            prop_assert_ne!(new.target, pin.target);
            prop_assert_eq!(book.hold(ask.id).unwrap().scopes(), &[Key::Account(new.target.account)]);
        }
    }

    #[test]
    fn recovery_without_a_request_starts_a_fresh_wait_budget() {
        let (mut book, mut ask) = soft_request();
        let queue = Queue::default();
        let pin = Pin {
            affinity: ask.affinity,
            target: target(0),
        };
        ask.pin = Some(pin);
        let leaf = ask.candidates[0].assignment.leaf;
        book.block(leaf, 0, 20, 429).unwrap();
        assert_eq!(
            book.admit_soft(&queue, &ask, 1),
            Ok(Selection::Wait {
                pin,
                retry_at: Some(20)
            })
        );
        book.block(leaf, 600, 605, 429).unwrap();
        book.block(leaf, 2, 20, 503).unwrap();
        assert_eq!(
            book.admit_soft(&queue, &ask, 601),
            Ok(Selection::Wait {
                pin,
                retry_at: Some(605)
            })
        );
        book.clear_block(leaf).unwrap();
        book.block(leaf, 604, 615, 503).unwrap();
        ask.max_wait = 5;
        assert_eq!(
            book.admit_soft(&queue, &ask, 606),
            Ok(Selection::Wait {
                pin,
                retry_at: Some(609)
            })
        );
        assert!(book.hold(ask.id).is_none());
    }

    #[test]
    fn expired_pin_budget_rechecks_the_earliest_eligible_account() {
        let (mut book, mut ask) = soft_request();
        let queue = Queue::default();
        let pin = Pin {
            affinity: ask.affinity,
            target: target(0),
        };
        ask.pin = Some(pin);
        ask.candidates[0].health = Availability::Cooling {
            since: 0,
            retry_at: None,
        };
        ask.candidates[1].health = Availability::Cooling {
            since: 60,
            retry_at: Some(70),
        };
        assert_eq!(
            book.admit_soft(&queue, &ask, 61),
            Ok(Selection::Wait {
                pin,
                retry_at: Some(70)
            })
        );
        assert_eq!(
            book.admit_soft(&queue, &ask, 70),
            Ok(Selection::Bind(Pin {
                target: target(1),
                ..pin
            }))
        );
    }

    #[test]
    fn soft_admission_respects_fifo_and_affinity_scope() {
        use crate::{Limit, Meter, Spec, Window};
        let (mut book, mut ask) = soft_request();
        let pin = Pin {
            affinity: ask.affinity,
            target: target(0),
        };
        ask.pin = Some(pin);
        let leaf = ask.candidates[0].assignment.leaf;
        book.configure(
            leaf,
            Some(Spec {
                limits: vec![Limit::new(Meter::Requests, Window::Held, 1)],
                ..Spec::default()
            }),
        )
        .unwrap();
        let mut queue = Queue::default();
        queue.enter(Ask::immediate(
            HoldId([9; 32]),
            leaf,
            ask.candidates[0].assignment.charge,
        ));
        let alternative = Pin {
            target: target(1),
            ..pin
        };
        assert_eq!(
            book.admit_soft(&queue, &ask, 0),
            Ok(Selection::Bind(alternative))
        );
        book.release(ask.id);

        ask.candidates[0].health = Availability::Cooling {
            since: 0,
            retry_at: Some(10),
        };
        ask.affinity.eligibility = [7; 32];
        assert_eq!(
            book.admit_soft(&queue, &ask, 1),
            Ok(Selection::Bind(Pin {
                affinity: ask.affinity,
                ..alternative
            }))
        );
    }

    #[test]
    fn profile_rejects_fields_with_insufficient_entropy() {
        assert!(HardArtifactField::new(1, 127).is_err());
        assert!(
            serde_json::from_str::<HardArtifactField>(r#"{"class":1,"vendor_entropy_bits":64}"#)
                .is_err()
        );
        let field = HardArtifactField::new(1, 128).unwrap();
        let artifact = field.reference([2; 32], [3; 32]);
        let mut encoded = serde_json::to_value(artifact).unwrap();
        assert_eq!(
            serde_json::from_value::<Artifact>(encoded.clone()).unwrap(),
            artifact
        );
        encoded["field"]["vendor_entropy_bits"] = 127.into();
        assert!(serde_json::from_value::<Artifact>(encoded).is_err());
        assert_eq!(
            serde_json::from_str::<HardArtifactField>(&serde_json::to_string(&field).unwrap())
                .unwrap(),
            field
        );
    }
    #[test]
    fn hard_table_rejects_duplicate_artifacts_with_different_entropy_declarations() {
        let mut table = HardBindings::default();
        let artifact = HardArtifactField::new(1, 128)
            .unwrap()
            .reference([2; 32], [3; 32]);
        table.register([4; 32], artifact, target(1), NonZeroUsize::MIN);
        let mut encoded = serde_json::to_value(table).unwrap();
        let entries = encoded["callers"][0][1].as_array_mut().unwrap();
        let mut duplicate = entries[0].clone();
        duplicate[0]["field"]["vendor_entropy_bits"] = 256.into();
        entries.push(duplicate);
        assert!(serde_json::from_value::<HardBindings>(encoded).is_err());
    }
}
