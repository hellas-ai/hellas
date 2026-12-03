//! Shared admission, deadline, and error policy for both EdgeIndex transports.
use super::{
    EdgeIndex, EdgeIndexError,
    types::{IndexError, SCHEMA_VERSION},
};
use commonware_runtime::Clock as _;
use tokio_util::sync::CancellationToken;

/// One query's whole budget, from admission to its answer. The caller turns
/// it into the query's deadline once, when the request arrives.
pub(crate) const QUERY_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

impl EdgeIndex {
    /// Runs `query` on the blocking pool until `deadline`. At the deadline the
    /// caller gets its answer at once and the query is told to stop through
    /// its token; the permit stays held until it has.
    pub(super) async fn execute<T: Send + 'static>(
        &self,
        context: &commonware_runtime::tokio::Context,
        deadline: std::time::SystemTime,
        query: impl FnOnce(Self, &CancellationToken) -> Result<T, EdgeIndexError> + Send + 'static,
    ) -> Result<T, EdgeIndexError> {
        let permit = self.permits.clone().try_acquire_owned().map_err(|_| {
            EdgeIndexError::unavailable("index query capacity exhausted; retry later")
        })?;
        let index = self.clone();
        let expired = CancellationToken::new();
        let task = tokio::task::spawn_blocking({
            let expired = expired.clone();
            move || {
                let _permit = permit;
                query(index, &expired)
            }
        });
        tokio::select! {
            joined = task => joined.map_err(|_| EdgeIndexError::unavailable("index query failed"))?,
            () = context.sleep_until(deadline) => {
                expired.cancel();
                Err(EdgeIndexError::unavailable("index query deadline exceeded; retry later"))
            }
        }
    }
}

impl EdgeIndexError {
    pub(super) fn into_details(self) -> (u16, IndexError) {
        (
            self.status,
            IndexError {
                schema_version: SCHEMA_VERSION,
                code: self.code.into(),
                message: self.message,
                envelope: self.snapshot.map(|value| *value),
            },
        )
    }
}
