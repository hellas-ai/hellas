//! Account selection uses the caller's catalog, capacity decisions and clock.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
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
    pub unavailable_since: Option<super::Millis>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Availability {
    Ready,
    Cooling { retry_at: Option<super::Millis> },
    NeedsSignIn,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    /// Journal the pin together with the winning reservation.
    Bind(Pin),
    /// Journal the first unavailable time even though there is no reservation.
    Wait {
        pin: Pin,
        retry_at: Option<super::Millis>,
    },
    Unavailable {
        retry_at: Option<super::Millis>,
    },
}

impl Affinity {
    /// Descending rendezvous score, with a stable tie breaker. A live pin comes first.
    pub fn rank(&self, accounts: &mut [(Target, Availability)], pin: Option<Pin>) {
        accounts.sort_by_cached_key(|(target, _)| {
            let score: [u8; 32] = Sha256::new()
                .chain_update(b"hellas.admission.rendezvous.v1")
                .chain_update(self.principal)
                .chain_update(self.upstream)
                .chain_update(self.eligibility)
                .chain_update(self.value)
                .chain_update(target.account)
                .finalize()
                .into();
            (
                pin.is_none_or(|p| p.affinity != *self || p.target != *target),
                std::cmp::Reverse(score),
                *target,
            )
        });
    }
}

/// Rank the live catalog, then select against the pin read in this transaction.
/// Commit a Bind with the reservation. On concurrent first use the durable
/// owner must compare the previous pin or serialize selection and acceptance.
/// The owner expires idle pins and retains those needed by accepted work.
pub fn select_soft(
    affinity: Affinity,
    ranked: &mut [(Target, Availability)],
    pin: Option<Pin>,
    now: super::Millis,
    max_wait: super::Millis,
) -> Selection {
    affinity.rank(ranked, pin);
    if let Some(mut pin) = pin.filter(|p| p.affinity == affinity)
        && let Some((_, availability)) = ranked.iter().find(|(t, _)| *t == pin.target)
    {
        match *availability {
            Availability::Ready => {
                return Selection::Bind(Pin {
                    unavailable_since: None,
                    ..pin
                });
            }
            Availability::Cooling { retry_at } => {
                let start = *pin.unavailable_since.get_or_insert(now);
                let end = start.saturating_add(max_wait);
                if now < end {
                    return Selection::Wait {
                        pin,
                        retry_at: Some(retry_at.map_or(end, |t| t.min(end))),
                    };
                }
                if !ranked.iter().any(|(_, a)| *a == Availability::Ready) {
                    return Selection::Wait { pin, retry_at };
                }
            }
            Availability::NeedsSignIn => {}
        }
    }
    if let Some((target, _)) = ranked.iter().find(|(_, a)| *a == Availability::Ready) {
        Selection::Bind(Pin {
            affinity,
            target: *target,
            unavailable_since: None,
        })
    } else {
        let retry_at = ranked
            .iter()
            .filter_map(|(_, a)| match a {
                Availability::Cooling { retry_at } => *retry_at,
                _ => None,
            })
            .min();
        Selection::Unavailable { retry_at }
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
            class: self.class,
            digest,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    issuer: Identity,
    class: u32,
    digest: Identity,
}

/// Per authenticated caller, oldest first. A live conflicting registration
/// stays ambiguous until eviction. Journal the order with the ownership data.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HardBindings {
    #[serde(with = "super::entries")]
    callers: BTreeMap<Identity, VecDeque<(Artifact, Option<Target>)>>,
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
            let affinity = Affinity {
                principal: [1; 32],
                upstream: [2; 32],
                eligibility: [3; 32],
                value: [4; 32],
            };
            let a = target(0);
            let b = target(1);
            let mut candidates = [(a, Availability::Ready), (b, Availability::Ready)];
            affinity.rank(&mut candidates, None);
            let first = candidates[0].0;
            candidates.reverse();
            affinity.rank(&mut candidates, None);
            prop_assert_eq!(candidates[0].0, first);
            let Selection::Bind(mut pin) = select_soft(affinity, &mut candidates, None, 0, wait) else {
                unreachable!()
            };
            for now in (10..10 + wait).step_by(gap as usize) {
                candidates[0].1 = Availability::Cooling {
                    retry_at: Some(now + gap),
                };
                let Selection::Wait { pin: updated, .. } =
                    select_soft(affinity, &mut candidates, Some(pin), now, wait)
                else {
                    unreachable!()
                };
                pin = serde_json::from_str(&serde_json::to_string(&updated).unwrap()).unwrap();
                prop_assert_eq!(pin.unavailable_since, Some(10));
            }
            let Selection::Bind(new) = select_soft(affinity, &mut candidates, Some(pin), 10 + wait, wait)
            else {
                unreachable!()
            };
            prop_assert_eq!(new.target, candidates[1].0);
            let other = Affinity {
                eligibility: [7; 32],
                ..affinity
            };
            let Selection::Bind(new) = select_soft(other, &mut candidates, Some(pin), 10, wait) else {
                unreachable!()
            };
            prop_assert_eq!(new.affinity, other);
        }
    }

    #[test]
    fn profile_rejects_fields_with_insufficient_entropy() {
        assert!(HardArtifactField::new(1, 127).is_err());
        assert!(
            serde_json::from_str::<HardArtifactField>(r#"{"class":1,"vendor_entropy_bits":64}"#)
                .is_err()
        );
        let field = HardArtifactField::new(1, 128).unwrap();
        assert_eq!(
            serde_json::from_str::<HardArtifactField>(&serde_json::to_string(&field).unwrap())
                .unwrap(),
            field
        );
    }
}
