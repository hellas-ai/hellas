//! Freshness of certified channel observations.

use super::EndpointError;
use hellas_auth::authority::UnixMillis;
use hellas_kernel::{MAX_BLOCK_TIME_LEAD_MS, WorkPaymentTiming};
use std::time::Duration;
use tokio::time::Instant;

/// Polling and freshness intervals derived from a channel's committed window.
#[derive(Clone, Copy, Debug)]
pub struct ObservationTiming {
    /// Longest interval between certified reads.
    pub poll: Duration,
    /// Poll interval while an Open or close transaction is in flight.
    pub setup_poll: Duration,
    /// Maximum age of a certified read.
    pub max_age: Duration,
}

impl ObservationTiming {
    /// Derives watcher intervals from the close response window in milliseconds.
    #[must_use]
    pub const fn new(window_ms: u64) -> Self {
        Self {
            poll: Duration::from_millis(window_ms / 16),
            setup_poll: Duration::from_millis(window_ms / 256),
            max_age: Duration::from_millis(window_ms / 8),
        }
    }

    /// Bounds reads made before an offer has supplied its committed timing.
    pub const BEFORE_OFFER: Self = Self::new(WorkPaymentTiming::MIN_WINDOW_MS);
}

// Detection must leave at least half the window for inclusion. Checking the
// minimum covers larger windows as the timestamp lead stays fixed.
const _: () = {
    let window = WorkPaymentTiming::MIN_WINDOW_MS;
    assert!(window / 16 + window / 8 + MAX_BLOCK_TIME_LEAD_MS <= window / 2);
};

/// Checks a certified read against the channel's observation age bound.
///
/// A block stamped ahead of local time is age zero: consensus bounds that
/// lead, and the window budgets it.
///
/// # Errors
///
/// [`EndpointError::ObservationStale`] when the read is too old or the
/// local clock is unreadable.
pub fn check_certified_age(
    certified_at_ms: u64,
    max_age: Duration,
) -> Result<Duration, EndpointError> {
    let now = UnixMillis::now().map_err(|_| EndpointError::ObservationStale)?;
    let age = Duration::from_millis(now.0.saturating_sub(certified_at_ms));
    if age < max_age {
        Ok(age)
    } else {
        Err(EndpointError::ObservationStale)
    }
}

/// When a read was confirmed, by both clocks. Counting host sleep through
/// the wall clock and refusing rollback through the monotonic one keeps a
/// confirmed read from looking younger than it is.
#[derive(Clone, Copy, Debug)]
struct Confirmed {
    certified_at_ms: u64,
    monotonic: Instant,
    wall: UnixMillis,
}

impl Confirmed {
    fn certified_at_ms_now(self) -> Option<u64> {
        self.certified_at_ms_at(UnixMillis::now().ok()?, Instant::now())
    }

    fn certified_at_ms_at(self, wall: UnixMillis, monotonic: Instant) -> Option<u64> {
        let wall = wall.0.checked_sub(self.wall.0)?;
        let uncounted = monotonic
            .duration_since(self.monotonic)
            .saturating_sub(Duration::from_millis(wall));
        let uncounted = u64::try_from(uncounted.as_millis()).ok()?;
        // The age check already counts wall time. Only monotonic progress
        // beyond that wall time needs an adjustment to the certified stamp.
        Some(self.certified_at_ms.saturating_sub(uncounted))
    }
}

/// A successful read only renews freshness when certified time advances.
/// Reading an old tip repeatedly cannot keep a disconnected channel admitting.
#[derive(Debug)]
pub(super) struct Observation {
    max_age: Duration,
    height: Option<u64>,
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
    pub(super) const fn new(timing: ObservationTiming) -> Self {
        Self {
            max_age: timing.max_age,
            height: None,
            freshness: Freshness::Stale,
        }
    }

    /// Confirms a read of the channel at `height`, stamped `certified_at_ms`.
    pub(super) fn confirm(
        &mut self,
        height: u64,
        certified_at_ms: u64,
    ) -> Result<(), EndpointError> {
        check_certified_age(certified_at_ms, self.max_age)?;
        let wall = UnixMillis::now().map_err(|_| EndpointError::ObservationStale)?;
        if self.height.is_none_or(|previous| height > previous) {
            self.height = Some(height);
            self.freshness = Freshness::Fresh(Confirmed {
                certified_at_ms,
                monotonic: Instant::now(),
                wall,
            });
        }
        self.check()
    }

    pub(super) fn remaining(&self) -> Option<Duration> {
        match self.freshness {
            Freshness::Fresh(confirmed) => Some(
                confirmed
                    .certified_at_ms_now()
                    .and_then(|at| check_certified_age(at, self.max_age).ok())
                    .map_or(Duration::ZERO, |age| self.max_age.saturating_sub(age)),
            ),
            _ => Some(Duration::ZERO),
        }
    }

    pub(super) fn check(&self) -> Result<(), EndpointError> {
        match self.freshness {
            Freshness::Fresh(confirmed) => confirmed
                .certified_at_ms_now()
                .ok_or(EndpointError::ObservationStale)
                .and_then(|at| check_certified_age(at, self.max_age))
                .map(|_| ()),
            Freshness::Unavailable => Err(EndpointError::NotAdmitting),
            Freshness::Stale => Err(EndpointError::ObservationStale),
        }
    }

    pub(super) fn suspend(&mut self) {
        if !matches!(self.freshness, Freshness::Unavailable) {
            self.freshness = Freshness::Stale;
        }
    }

    pub(super) fn reject(&mut self, height: u64) {
        self.height = Some(self.height.map_or(height, |previous| previous.max(height)));
        self.freshness = Freshness::Unavailable;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: u64 = 600_000;
    const TIMING: ObservationTiming = ObservationTiming::new(WINDOW);

    fn now_ms() -> u64 {
        UnixMillis::now().unwrap().0
    }

    fn ms(duration: Duration) -> u64 {
        u64::try_from(duration.as_millis()).unwrap()
    }

    #[test]
    fn a_finalized_denial_survives_suspend_and_older_readiness() {
        let mut observation = Observation::new(TIMING);
        observation.confirm(10, now_ms()).unwrap();
        observation.reject(20);
        observation.suspend();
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
    fn a_read_older_than_the_bound_is_refused_and_a_fresh_one_restores() {
        let mut observation = Observation::new(TIMING);
        let stale = now_ms() - ms(TIMING.max_age) - 1;
        assert_eq!(
            observation.confirm(1, stale),
            Err(EndpointError::ObservationStale)
        );
        assert_eq!(observation.check(), Err(EndpointError::ObservationStale));
        observation.confirm(2, now_ms()).unwrap();
        assert!(observation.check().is_ok());
    }

    #[test]
    fn confirmed_time_counts_elapsed_time_once() {
        let start = Instant::now();
        let confirmed = Confirmed {
            certified_at_ms: 1_000,
            wall: UnixMillis(2_000),
            monotonic: start,
        };
        // Ten seconds passed on both clocks: the block is eleven seconds old.
        assert_eq!(
            confirmed.certified_at_ms_at(UnixMillis(12_000), start + Duration::from_secs(10)),
            Some(1_000)
        );
        // Monotonic progress beyond wall time still counts against freshness.
        assert_eq!(
            confirmed.certified_at_ms_at(UnixMillis(12_000), start + Duration::from_millis(10_500)),
            Some(500)
        );
        assert_eq!(confirmed.certified_at_ms_at(UnixMillis(1_999), start), None);
    }

    #[test]
    fn a_confirmed_read_ages_out_on_the_same_bound() {
        let mut observation = Observation::new(TIMING);
        observation.confirm(1, now_ms()).unwrap();
        let Freshness::Fresh(confirmed) = &mut observation.freshness else {
            panic!("the read was confirmed");
        };
        confirmed.certified_at_ms = now_ms() - ms(TIMING.max_age) - 1;
        assert_eq!(observation.check(), Err(EndpointError::ObservationStale));
        assert_eq!(observation.remaining(), Some(Duration::ZERO));
    }

    #[test]
    fn a_block_stamped_ahead_of_local_time_is_fresh() {
        assert_eq!(
            check_certified_age(now_ms() + MAX_BLOCK_TIME_LEAD_MS, TIMING.max_age),
            Ok(Duration::ZERO)
        );
    }

    #[test]
    fn the_watcher_durations_derive_from_the_window() {
        assert_eq!(ms(TIMING.poll) * 16, WINDOW);
        assert_eq!(ms(TIMING.max_age) * 8, WINDOW);
        assert!(TIMING.max_age < Duration::from_millis(WINDOW));
    }
}
