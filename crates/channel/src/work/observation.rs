//! Freshness of certified channel observations.

use super::EndpointError;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const OBSERVATION_POLL_MS: u64 = 7_500;
/// Longest interval between certified reads.
pub const OBSERVATION_POLL: Duration = Duration::from_millis(OBSERVATION_POLL_MS);
/// Poll interval while an Open or close transaction is in flight.
pub const OBSERVATION_SETUP_POLL: Duration = Duration::from_millis(500);
/// Maximum age of a certified read.
pub const OBSERVATION_MAX_AGE: Duration = Duration::from_secs(15);
/// Validators reject a block stamped further ahead of their clocks than this.
const CERTIFIED_MAX_LEAD: Duration = Duration::from_millis(hellas_kernel::MAX_BLOCK_TIME_LEAD_MS);

/// Local elapsed time since the finalized height advanced, on the wall
/// clock so that it counts host sleep.
#[derive(Clone, Copy, Debug)]
struct Confirmed {
    arrived: SystemTime,
    certified_age: Option<Duration>,
}

impl Confirmed {
    fn new(certified_at_ms: u64, now: SystemTime) -> Self {
        let certified_age = now.duration_since(UNIX_EPOCH).ok().and_then(|since_epoch| {
            let stamp = Duration::from_millis(certified_at_ms);
            // A finalized stamp may lead an honest clock by the validator bound.
            // Reject larger leads and count the original age across host sleep.
            (stamp <= since_epoch.saturating_add(CERTIFIED_MAX_LEAD))
                .then(|| since_epoch.saturating_sub(stamp))
        });
        Self {
            arrived: now,
            certified_age,
        }
    }

    /// `None` when the stamp led too far, or `now` is before the arrival.
    fn age(self, now: SystemTime) -> Option<Duration> {
        self.certified_age?
            .checked_add(now.duration_since(self.arrived).ok()?)
    }
}

/// Whether a certified timestamp is recent enough to establish live coverage.
pub fn certified_recent(certified_at_ms: u64, now: SystemTime) -> bool {
    Confirmed::new(certified_at_ms, now)
        .age(now)
        .is_some_and(|age| age < OBSERVATION_MAX_AGE)
}

/// Tracks a chain source independently of any channel's admission or close state.
#[derive(Debug, Default)]
pub struct SourceHealth {
    tip: Option<(u64, Confirmed)>,
    reconnect_floor: u64,
}

impl SourceHealth {
    /// Evaluate after servicing the certified read. A repeated height keeps
    /// its original arrival time. A stalled tip must be surpassed on reconnect.
    pub fn record(&mut self, height: u64, certified_at_ms: u64, now: SystemTime) -> bool {
        if self.tip.is_none_or(|(tip, _)| height > tip) {
            self.tip = Some((height, Confirmed::new(certified_at_ms, now)));
        }
        if let Some((tip, seen)) = self.tip {
            if height >= tip && seen.age(now).is_some_and(|age| age < OBSERVATION_MAX_AGE) {
                return height >= self.reconnect_floor;
            }
            self.reconnect_floor = self.reconnect_floor.max(tip.saturating_add(1));
        }
        false
    }

    /// Lowest height a replacement source must have reached: past any
    /// stalled tip, and at the journal's cursor. A consumed edge has moved
    /// the cursor to the read that first proved it absent.
    pub fn reconnect_floor(&self, cursor: u64) -> u64 {
        self.reconnect_floor.max(cursor)
    }
}

/// A successful read only renews freshness when the finalized height advances.
/// Reading an old tip repeatedly cannot keep a disconnected channel admitting.
#[derive(Debug, Default)]
pub(super) struct Observation {
    height: Option<u64>,
    seen: Option<(u64, Confirmed)>,
    freshness: Freshness,
}

#[derive(Debug, Default)]
enum Freshness {
    #[default]
    Stale,
    Fresh(Confirmed),
    Unavailable,
}

impl Observation {
    pub(super) fn after(height: Option<u64>) -> Self {
        Self {
            height,
            seen: None,
            freshness: Freshness::Stale,
        }
    }

    /// Start the age bound when this endpoint first receives a verified ready height.
    pub(super) fn initially_ready(
        height: u64,
        certified_at_ms: u64,
        cursor: u64,
        now: SystemTime,
    ) -> Self {
        if height != cursor {
            return Self::after(Some(cursor));
        }
        let observed = Confirmed::new(certified_at_ms, now);
        Self {
            height: None,
            seen: Some((height, observed)),
            freshness: Freshness::Fresh(observed),
        }
    }

    /// Managed endpoints wait for the driver's first publication. Its initial
    /// read keeps the original receipt time even if the height is repeated.
    pub(super) fn require_driver(&mut self) {
        if self.height.is_none() {
            self.freshness = Freshness::Stale;
        }
    }

    pub(super) fn saw_height(&mut self, height: u64, certified_at_ms: u64, now: SystemTime) {
        if self.seen.is_none_or(|(previous, _)| height != previous) {
            self.seen = Some((height, Confirmed::new(certified_at_ms, now)));
        }
    }

    /// A repeated finalized height retains the original local observation time.
    pub(super) fn confirm(
        &mut self,
        height: u64,
        certified_at_ms: u64,
        now: SystemTime,
    ) -> Result<(), EndpointError> {
        if self.height.is_none_or(|previous| height > previous) {
            self.height = Some(height);
            self.saw_height(height, certified_at_ms, now);
            if let Some((seen_height, confirmed)) = self.seen
                && seen_height == height
            {
                self.freshness = Freshness::Fresh(confirmed);
            }
        }
        self.check(now)
    }

    pub(super) fn recent_at(&self, height: u64, now: SystemTime) -> bool {
        self.seen.is_some_and(|(seen, stamp)| {
            seen == height && stamp.age(now).is_some_and(|age| age < OBSERVATION_MAX_AGE)
        })
    }

    pub(super) fn remaining(&self, now: SystemTime) -> Duration {
        match self.freshness {
            Freshness::Fresh(confirmed) => confirmed.age(now).map_or(Duration::ZERO, |age| {
                OBSERVATION_MAX_AGE.saturating_sub(age)
            }),
            _ => Duration::ZERO,
        }
    }

    pub(super) fn check(&self, now: SystemTime) -> Result<(), EndpointError> {
        match self.freshness {
            Freshness::Unavailable => Err(EndpointError::NotAdmitting),
            Freshness::Fresh(_) if !self.remaining(now).is_zero() => Ok(()),
            _ => Err(EndpointError::ObservationStale),
        }
    }

    /// A finalized denial, which no passage of time changes.
    pub(super) fn unavailable(&self) -> bool {
        matches!(self.freshness, Freshness::Unavailable)
    }

    pub(super) fn suspend(&mut self, cursor: u64) {
        self.height = Some(self.height.map_or(cursor, |height| height.max(cursor)));
        if !matches!(self.freshness, Freshness::Unavailable) {
            self.freshness = Freshness::Stale;
        }
    }

    pub(super) fn reject(&mut self, height: u64) {
        if self.height.is_some_and(|previous| height < previous) {
            return;
        }
        self.height = Some(height);
        self.freshness = Freshness::Unavailable;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEEN: u64 = 1_000_000;

    fn at(millis: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(millis)
    }

    #[test]
    fn a_finalized_denial_survives_suspend_and_older_readiness() {
        let now = at(SEEN);
        let mut observation = Observation::default();
        observation.confirm(10, SEEN, now).unwrap();
        observation.reject(20);
        observation.suspend(20);
        for height in [15, 20] {
            assert_eq!(
                observation.confirm(height, SEEN, now),
                Err(EndpointError::NotAdmitting)
            );
        }
        observation.confirm(21, SEEN, now).unwrap();
        assert!(observation.check(now).is_ok());
    }

    #[test]
    fn advancing_the_finalized_height_restores_a_suspended_source() {
        let now = at(SEEN);
        let mut observation = Observation::initially_ready(1, SEEN, 1, now);
        observation.saw_height(10, SEEN, now); // The driver rejected this read before advancing its cursor.
        observation.suspend(1);
        assert_eq!(
            observation.confirm(1, SEEN, now),
            Err(EndpointError::ObservationStale)
        );
        observation.confirm(2, SEEN, now).unwrap();
        assert!(observation.check(now).is_ok());
    }

    #[test]
    fn time_spent_servicing_a_close_duty_counts_toward_the_age_bound() {
        let mut observation = Observation::after(Some(4));
        observation.saw_height(5, SEEN, at(SEEN));
        let later = at(SEEN) + OBSERVATION_MAX_AGE;
        assert_eq!(
            observation.confirm(5, SEEN, later),
            Err(EndpointError::ObservationStale)
        );
    }

    #[test]
    fn the_initial_ready_height_ages_like_a_confirmed_one() {
        let mut observation = Observation::initially_ready(5, SEEN, 5, at(SEEN));
        assert!(observation.check(at(SEEN)).is_ok());
        let later = at(SEEN) + OBSERVATION_MAX_AGE;
        assert_eq!(
            observation.check(later),
            Err(EndpointError::ObservationStale)
        );
        assert_eq!(
            observation.confirm(5, SEEN, later),
            Err(EndpointError::ObservationStale)
        );
        observation.confirm(6, SEEN + 15_000, later).unwrap();
    }

    #[test]
    fn repeated_tip_ages_out_until_the_height_advances() {
        let mut observation = Observation::default();
        observation.confirm(5, SEEN, at(SEEN)).unwrap();
        let later = at(SEEN) + OBSERVATION_MAX_AGE;
        assert_eq!(
            observation.confirm(5, SEEN, later),
            Err(EndpointError::ObservationStale)
        );
        assert_eq!(observation.remaining(later), Duration::ZERO);
        observation.confirm(6, SEEN + 15_000, later).unwrap();
    }

    #[test]
    fn a_stalled_tip_must_be_surpassed_by_its_replacement() {
        let mut health = SourceHealth::default();
        assert!(health.record(5, SEEN, at(SEEN)));
        let later = at(SEEN) + OBSERVATION_MAX_AGE;
        assert!(!health.record(5, SEEN, later), "a repeated tip ages out");
        assert_eq!(health.reconnect_floor(0), 6);
        assert_eq!(health.reconnect_floor(9), 9);
        assert!(
            !health.record(5, SEEN + 15_000, later),
            "a replacement still at the stalled tip does not qualify"
        );
        assert!(health.record(6, SEEN + 15_000, later));
    }

    #[test]
    fn age_counts_the_certified_stamp_and_bounds_its_lead() {
        let now = at(SEEN);
        let old = SEEN - 5_000;
        assert_eq!(
            Confirmed::new(old, now).age(now),
            Some(Duration::from_secs(5))
        );
        let lead = SEEN + hellas_kernel::MAX_BLOCK_TIME_LEAD_MS;
        assert_eq!(Confirmed::new(lead, now).age(now), Some(Duration::ZERO));
        assert_eq!(Confirmed::new(lead + 1, now).age(now), None);
        // A wall clock set back never makes an old read look new.
        assert_eq!(Confirmed::new(old, now).age(at(SEEN - 1)), None);
    }
}
