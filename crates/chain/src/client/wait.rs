//! Per-source transport waits and timer primitives shared by native and wasm clients.
use std::{future::Future, time::Duration};

pub(super) use n0_future::time::Instant;

/// Per-source cutoffs (callers still keep their own overall deadline).
#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub dial: Duration,
    pub answer: Duration,
    pub read: Duration,
    pub submit: Duration,
    pub quiet: Duration,
    pub lag: Duration,
    pub replacement: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            dial: Duration::from_secs(10),
            answer: Duration::from_secs(5),
            read: Duration::from_secs(30),
            submit: Duration::from_secs(30),
            quiet: Duration::from_secs(30),
            lag: Duration::from_secs(15),
            replacement: Duration::from_secs(20),
        }
    }
}

const RETRY: Duration = Duration::from_millis(500);
const RETRY_MAX: Duration = Duration::from_secs(5);

pub(super) fn backoff(failures: u32) -> Duration {
    RETRY
        .saturating_mul(1 << failures.saturating_sub(1).min(8))
        .min(RETRY_MAX)
}

#[cfg_attr(
    not(target_family = "wasm"),
    expect(
        clippy::disallowed_methods,
        reason = "native and browser light clients share this transport timer and carry no runtime clock"
    )
)]
pub(super) fn retry_after(delay: Duration) -> impl Future<Output = ()> {
    n0_future::time::sleep(delay)
}

#[expect(
    clippy::disallowed_methods,
    reason = "native and browser light clients share this transport timer and carry no runtime clock"
)]
pub(super) fn now() -> Instant {
    Instant::now()
}

/// Runs `work`, returning `None` and dropping it once `limit` elapses.
pub(super) async fn within<T>(limit: Duration, work: impl Future<Output = T>) -> Option<T> {
    let expired = retry_after(limit);
    futures_util::pin_mut!(work, expired);
    match futures_util::future::select(work, expired).await {
        futures_util::future::Either::Left((output, _)) => Some(output),
        futures_util::future::Either::Right(_) => None,
    }
}
