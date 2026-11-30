//! Freshness of certified channel observations.

use super::EndpointError;
use hellas_auth::authority::UnixMillis;

use std::time::Duration;
use tokio::time::Instant;

/// Longest interval between certified reads.
pub const OBSERVATION_POLL: Duration = Duration::from_millis(7_500);
/// Poll interval while an Open or close transaction is in flight.
pub const OBSERVATION_SETUP_POLL: Duration = Duration::from_millis(500);
/// Maximum age of a certified read.
pub const OBSERVATION_MAX_AGE: Duration = Duration::from_secs(15);

/// Checks a certified read against the channel's observation age bound.
///
/// A source timestamp ahead of the local clock cannot establish freshness.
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
    let age = Duration::from_millis(
        now.0
            .checked_sub(certified_at_ms)
            .ok_or(EndpointError::ObservationStale)?,
    );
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

/// A successful read only renews freshness when the finalized height advances.
/// Reading an old tip repeatedly cannot keep a disconnected channel admitting.
#[derive(Debug, Default)]
pub(super) struct Observation {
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
    /// Confirms a read of the channel at `height`, stamped `certified_at_ms`.
    pub(super) fn confirm(
        &mut self,
        height: u64,
        certified_at_ms: u64,
    ) -> Result<(), EndpointError> {
        let wall = UnixMillis::now().map_err(|_| EndpointError::ObservationStale)?;
        if certified_at_ms > wall.0 {
            return Err(EndpointError::ObservationStale);
        }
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
                    .and_then(|at| check_certified_age(at, OBSERVATION_MAX_AGE).ok())
                    .map_or(Duration::ZERO, |age| {
                        OBSERVATION_MAX_AGE.saturating_sub(age)
                    }),
            ),
            _ => Some(Duration::ZERO),
        }
    }

    pub(super) fn check(&self) -> Result<(), EndpointError> {
        match self.freshness {
            Freshness::Fresh(confirmed) => confirmed
                .certified_at_ms_now()
                .ok_or(EndpointError::ObservationStale)
                .and_then(|at| check_certified_age(at, OBSERVATION_MAX_AGE))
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

    fn now_ms() -> u64 {
        UnixMillis::now().unwrap().0
    }

    fn ms(duration: Duration) -> u64 {
        u64::try_from(duration.as_millis()).unwrap()
    }

    #[test]
    fn a_finalized_denial_survives_suspend_and_older_readiness() {
        let mut observation = Observation::default();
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
    fn advancing_the_finalized_height_restores_a_suspended_source() {
        let mut observation = Observation::default();
        observation.confirm(1, now_ms()).unwrap();
        observation.suspend();
        assert_eq!(
            observation.confirm(1, now_ms()),
            Err(EndpointError::ObservationStale)
        );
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
        let mut observation = Observation::default();
        observation.confirm(1, now_ms()).unwrap();
        let Freshness::Fresh(confirmed) = &mut observation.freshness else {
            panic!("the read was confirmed");
        };
        confirmed.certified_at_ms = now_ms() - ms(OBSERVATION_MAX_AGE) - 1;
        assert_eq!(observation.check(), Err(EndpointError::ObservationStale));
        assert_eq!(observation.remaining(), Some(Duration::ZERO));
    }

    #[test]
    fn a_source_stamped_ahead_of_local_time_cannot_renew_admission() {
        assert_eq!(
            check_certified_age(now_ms() + 1_000, OBSERVATION_MAX_AGE),
            Err(EndpointError::ObservationStale)
        );
    }
}
