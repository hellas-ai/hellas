//! Shared source rate limits and connection occupancy. Permits live until close.
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex, Weak},
    time::{Duration, SystemTime},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

fn subnet(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(ip) => Ipv4Addr::from(u32::from(ip) & 0xffffff00).into(),
        IpAddr::V6(ip) => Ipv6Addr::from(u128::from(ip) & (u128::MAX << 64)).into(),
    }
}

/// The source address that per-IP and per-subnet limits apply to. Loopback
/// peers are local processes on the same host, so only global caps bound them.
fn remote_source(ip: Option<IpAddr>) -> Option<IpAddr> {
    ip.map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_loopback())
}

/// Concurrent permits keyed by an authenticated identity or canonical source.
pub struct KeyedSlots<K> {
    entries: Mutex<BTreeMap<K, Weak<Semaphore>>>,
    limit: usize,
}
impl<K: Ord> KeyedSlots<K> {
    pub fn new(limit: usize) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            limit,
        }
    }

    pub fn try_acquire(&self, key: K) -> Option<OwnedSemaphorePermit> {
        let mut entries = self
            .entries
            .lock()
            .expect("connection admission lock poisoned");
        entries.retain(|_, slots| slots.strong_count() > 0);
        let slots = entries
            .get(&key)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                let slots = Arc::new(Semaphore::new(self.limit));
                entries.insert(key, Arc::downgrade(&slots));
                slots
            });
        slots.try_acquire_owned().ok()
    }
}

pub struct ConnectionSlots {
    global: Arc<Semaphore>,
    ips: KeyedSlots<IpAddr>,
    subnets: KeyedSlots<IpAddr>,
}
/// Dropping a connection returns all of its occupancy budgets together.
pub struct ConnectionPermit {
    _global: OwnedSemaphorePermit,
    _source: Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)>,
}
impl ConnectionSlots {
    pub fn new(global: usize, per_ip: usize, per_subnet: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(global)),
            ips: KeyedSlots::new(per_ip),
            subnets: KeyedSlots::new(per_subnet),
        }
    }

    /// Acquire without waiting, so a full pool never blocks the accept loop.
    pub fn try_acquire(&self, ip: Option<IpAddr>) -> Option<ConnectionPermit> {
        let global = self.global.clone().try_acquire_owned().ok()?;
        let source = if let Some(ip) = remote_source(ip) {
            Some((
                self.ips.try_acquire(ip)?,
                self.subnets.try_acquire(subnet(ip))?,
            ))
        } else {
            None
        };
        Some(ConnectionPermit {
            _global: global,
            _source: source,
        })
    }
}

/// Wall time since `*since`, for limits that refill, cool down or forget.
/// A clock stepped back moves `since` to `now`, so the step costs at most one
/// interval, never its own length.
pub fn elapsed_since(since: &mut SystemTime, now: SystemTime) -> Duration {
    now.duration_since(*since).unwrap_or_else(|_| {
        *since = now;
        Duration::ZERO
    })
}

/// A token bucket on the wall clock: one token per `every`, up to `burst`.
/// A partial interval carries over to the next refill.
#[derive(Clone, Copy, Debug)]
pub struct Bucket {
    pub tokens: u32,
    refilled: SystemTime,
}
impl Bucket {
    pub fn full(burst: u32, now: SystemTime) -> Self {
        Self {
            tokens: burst,
            refilled: now,
        }
    }

    pub fn refill(&mut self, now: SystemTime, burst: u32, every: Duration) {
        let count = elapsed_since(&mut self.refilled, now).as_nanos() / every.as_nanos();
        if count >= u128::from(burst) {
            self.tokens = burst;
            self.refilled = now;
        } else {
            let count = count as u32; // Strictly below `burst`.
            self.tokens = (self.tokens + count).min(burst);
            self.refilled += every * count;
        }
    }
}

/// How long a handshake source is remembered after its last attempt.
const HANDSHAKE_SOURCE_IDLE: Duration = Duration::from_secs(60);

/// Per-IP and per-/24 (IPv6 /64) handshake token buckets.
#[derive(Default)]
pub struct Handshakes(BTreeMap<(IpAddr, bool), (SystemTime, Bucket)>);
impl Handshakes {
    pub fn admit(&mut self, address: Option<IpAddr>, now: SystemTime) -> bool {
        let Some(ip) = remote_source(address) else {
            // Relays expose an authenticated endpoint identity, not its IP.
            return true;
        };
        self.0
            .retain(|_, (seen, _)| elapsed_since(seen, now) < HANDSHAKE_SOURCE_IDLE);
        let subnet = subnet(ip);
        for (key, burst, every) in [
            ((ip, false), 8, Duration::from_millis(500)),
            ((subnet, true), 32, Duration::from_millis(125)),
        ] {
            if self.0.len() >= 1024 && !self.0.contains_key(&key) {
                return false;
            }
            let (seen, bucket) = self
                .0
                .entry(key)
                .or_insert_with(|| (now, Bucket::full(burst, now)));
            *seen = now;
            bucket.refill(now, burst, every);
            if bucket.tokens == 0 {
                return false;
            }
            bucket.tokens -= 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn connection_slots_bound_ip_subnet_and_global_occupancy_until_drop() {
        let slots = ConnectionSlots::new(5, 2, 3);
        let ip = |last| Some(IpAddr::from([192, 0, 2, last]));
        let one = slots.try_acquire(ip(1)).unwrap();
        let two = slots.try_acquire(ip(1)).unwrap();
        assert!(slots.try_acquire(ip(1)).is_none());
        // IPv4-mapped IPv6 addresses consume the same source's budget.
        assert!(
            slots
                .try_acquire(Some(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().into()))
                .is_none()
        );
        let three = slots.try_acquire(ip(2)).unwrap();
        assert!(slots.try_acquire(ip(3)).is_none());
        let four = slots.try_acquire(Some([198, 51, 100, 1].into())).unwrap();
        let five = slots.try_acquire(Some([198, 51, 100, 2].into())).unwrap();
        assert!(slots.try_acquire(Some([203, 0, 113, 1].into())).is_none());
        drop(one);
        let replacement = slots.try_acquire(ip(1)).unwrap();
        drop((two, three, four, five, replacement));
        for host in 1..100 {
            drop(slots.try_acquire(ip(host)).unwrap());
            assert_eq!(slots.ips.entries.lock().unwrap().len(), 1);
        }
    }

    #[test]
    fn loopback_peers_skip_source_limits_but_not_the_global_cap() {
        let slots = ConnectionSlots::new(6, 1, 1);
        let loopback = Some(std::net::IpAddr::from([127, 0, 0, 1]));
        let held: Vec<_> = (0..6)
            .map(|_| {
                slots
                    .try_acquire(loopback)
                    .expect("loopback is not source limited")
            })
            .collect();
        assert!(
            slots.try_acquire(loopback).is_none(),
            "global cap still applies"
        );
        drop(held);
        let mut gate = Handshakes::default();
        for _ in 0..100 {
            assert!(gate.admit(loopback, SystemTime::UNIX_EPOCH));
        }
        assert!(gate.0.is_empty());
    }

    fn at(millis: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_millis(millis)
    }

    #[test]
    fn handshakes_bound_each_ip_subnet_and_idle_lifetime() {
        let mut gate = Handshakes::default();
        let ip = |last| Some(IpAddr::from([192, 0, 2, last]));
        for _ in 0..8 {
            assert!(gate.admit(ip(1), at(0)));
        }
        assert!(!gate.admit(ip(1), at(0)));
        for host in 2..5 {
            for _ in 0..8 {
                assert!(gate.admit(ip(host), at(0)));
            }
        }
        assert!(!gate.admit(ip(5), at(0)));
        assert!(gate.admit(ip(1), at(1_000)));
        assert!(gate.admit(ip(1), at(61_000)));
        assert_eq!(gate.0.len(), 2);
    }

    /// Every limit timed from an earlier wall-clock reading goes through
    /// `elapsed_since`. After the clock is set back an hour, each waits at
    /// most one of its intervals from the new reading, not the hour.
    #[test]
    fn limits_recover_within_one_interval_of_a_clock_stepped_back() {
        const HOUR: u64 = 3_600_000;
        fn ip(last: u8) -> Option<IpAddr> {
            Some(IpAddr::from([192, 0, 2, last]))
        }
        type Case = (&'static str, fn() -> bool);
        let cases: [Case; 4] = [
            ("elapsed restarts at the new reading", || {
                let mut since = at(HOUR);
                elapsed_since(&mut since, at(0)) == Duration::ZERO
                    && since == at(0)
                    && elapsed_since(&mut since, at(500)) == Duration::from_millis(500)
            }),
            (
                "a drained bucket refills one interval after the step",
                || {
                    let mut bucket = Bucket::full(1, at(HOUR));
                    bucket.tokens = 0;
                    bucket.refill(at(0), 1, Duration::from_secs(1));
                    let drained = bucket.tokens == 0;
                    bucket.refill(at(1_000), 1, Duration::from_secs(1));
                    drained && bucket.tokens == 1
                },
            ),
            ("a refused handshake source refills", || {
                let mut gate = Handshakes::default();
                while gate.admit(ip(1), at(HOUR)) {}
                !gate.admit(ip(1), at(0)) && gate.admit(ip(1), at(1_000))
            }),
            ("a full source table forgets idle sources", || {
                let mut gate = Handshakes::default();
                for a in 0..=255 {
                    for b in 0..2 {
                        gate.admit(Some(IpAddr::from([10, b, a, 1])), at(HOUR));
                    }
                }
                gate.0.len() >= 1024 && !gate.admit(ip(1), at(0)) && gate.admit(ip(1), at(60_000))
            }),
        ];
        for (case, recovers) in cases {
            assert!(recovers(), "{case}");
        }
    }
}
