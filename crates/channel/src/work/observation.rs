//! Freshness of certified channel observations.

use super::EndpointError;

use std::time::Duration;
use tokio::time::Instant;

pub(crate) const OBSERVATION_POLL_MS: u64 = 7_500;
/// Longest interval between certified reads.
pub const OBSERVATION_POLL: Duration = Duration::from_millis(OBSERVATION_POLL_MS);
/// Poll interval while an Open or close transaction is in flight.
pub const OBSERVATION_SETUP_POLL: Duration = Duration::from_millis(500);
/// Maximum age of a certified read.
pub const OBSERVATION_MAX_AGE: Duration = Duration::from_secs(15);
/// Validators reject a block stamped further ahead of their clocks than this.
const CERTIFIED_MAX_LEAD: Duration = Duration::from_millis(hellas_kernel::MAX_BLOCK_TIME_LEAD_MS);

/// Local elapsed time since the finalized height advanced. Wall time counts
/// host sleep; monotonic time still advances across wall-clock adjustments.
#[derive(Clone, Copy, Debug)]
struct Confirmed {
    wall: std::time::SystemTime,
    monotonic: Instant,
    certified_age: Option<Duration>,
}

impl Confirmed {
    fn new(certified_at_ms: u64) -> Self {
        let wall = std::time::SystemTime::now();
        let certified_age = wall
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|now| {
                let stamp = Duration::from_millis(certified_at_ms);
                // A finalized stamp may lead an honest clock by the validator bound.
                // Reject larger leads and count the original age across host sleep.
                (stamp <= now.saturating_add(CERTIFIED_MAX_LEAD))
                    .then(|| now.saturating_sub(stamp))
            });
        Self {
            wall,
            certified_age,
            monotonic: Instant::now(),
        }
    }

    fn age(self) -> Option<Duration> {
        self.certified_age?
            .checked_add(self.wall.elapsed().ok()?.max(self.monotonic.elapsed()))
    }
}

/// Whether a certified timestamp is recent enough to establish live coverage.
pub(crate) fn certified_recent(certified_at_ms: u64) -> bool {
    Confirmed::new(certified_at_ms)
        .age()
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
    pub fn record(&mut self, height: u64, certified_at_ms: u64) -> bool {
        if self.tip.is_none_or(|(tip, _)| height > tip) {
            self.tip = Some((height, Confirmed::new(certified_at_ms)));
        }
        if let Some((tip, seen)) = self.tip {
            if height >= tip && seen.age().is_some_and(|age| age < OBSERVATION_MAX_AGE) {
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
    pub(super) fn initially_ready(height: u64, certified_at_ms: u64, cursor: u64) -> Self {
        if height != cursor {
            return Self::after(Some(cursor));
        }
        let observed = Confirmed::new(certified_at_ms);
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

    pub(super) fn saw_height(&mut self, height: u64, certified_at_ms: u64) {
        if self.seen.is_none_or(|(previous, _)| height != previous) {
            self.seen = Some((height, Confirmed::new(certified_at_ms)));
        }
    }

    /// A repeated finalized height retains the original local observation time.
    pub(super) fn confirm(
        &mut self,
        height: u64,
        certified_at_ms: u64,
    ) -> Result<(), EndpointError> {
        if self.height.is_none_or(|previous| height > previous) {
            self.height = Some(height);
            self.saw_height(height, certified_at_ms);
            if let Some((seen_height, confirmed)) = self.seen
                && seen_height == height
            {
                self.freshness = Freshness::Fresh(confirmed);
            }
        }
        self.check()
    }

    pub(super) fn recent_at(&self, height: u64) -> bool {
        self.seen.is_some_and(|(seen, stamp)| {
            seen == height && stamp.age().is_some_and(|age| age < OBSERVATION_MAX_AGE)
        })
    }

    pub(super) fn remaining(&self) -> Duration {
        match self.freshness {
            Freshness::Fresh(confirmed) => confirmed.age().map_or(Duration::ZERO, |age| {
                OBSERVATION_MAX_AGE.saturating_sub(age)
            }),
            _ => Duration::ZERO,
        }
    }

    pub(super) fn check(&self) -> Result<(), EndpointError> {
        match self.freshness {
            Freshness::Unavailable => Err(EndpointError::NotAdmitting),
            Freshness::Fresh(_) if !self.remaining().is_zero() => Ok(()),
            _ => Err(EndpointError::ObservationStale),
        }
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
    use crate::test_support::channel::now_ms;

    #[test]
    fn a_finalized_denial_survives_suspend_and_older_readiness() {
        let mut observation = Observation::default();
        observation.confirm(10, now_ms()).unwrap();
        observation.reject(20);
        observation.suspend(20);
        for height in [15, 20] {
            assert_eq!(
                observation.confirm(height, now_ms()),
                Err(EndpointError::NotAdmitting)
            );
        }
        observation.confirm(21, now_ms()).unwrap();
        assert!(observation.check().is_ok());
    }

    #[test]
    fn advancing_the_finalized_height_restores_a_suspended_source() {
        let mut observation = Observation::initially_ready(1, now_ms(), 1);
        observation.saw_height(10, now_ms()); // The driver rejected this read before advancing its cursor.
        observation.suspend(1);
        assert_eq!(
            observation.confirm(1, now_ms()),
            Err(EndpointError::ObservationStale)
        );
        observation.confirm(2, now_ms()).unwrap();
        assert!(observation.check().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn time_spent_servicing_a_close_duty_counts_toward_the_age_bound() {
        let mut observation = Observation::after(Some(4));
        observation.saw_height(5, now_ms());
        tokio::time::advance(OBSERVATION_MAX_AGE).await;
        assert_eq!(
            observation.confirm(5, now_ms()),
            Err(EndpointError::ObservationStale)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_tip_ages_out_until_the_height_advances() {
        let mut observation = Observation::default();
        observation.confirm(5, now_ms()).unwrap();
        tokio::time::advance(OBSERVATION_MAX_AGE).await;
        assert_eq!(
            observation.confirm(5, now_ms()),
            Err(EndpointError::ObservationStale)
        );
        assert_eq!(observation.remaining(), Duration::ZERO);
        observation.confirm(6, now_ms()).unwrap();
    }
}
