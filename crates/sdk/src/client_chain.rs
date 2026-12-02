use crate::work_config::WorkConfig;
use futures::StreamExt as _;
use hellas_chain::{LightClient as _, QueryError, client::RemoteLightClient};
use std::{sync::Arc, time::Duration};

fn invalid(error: impl std::fmt::Display) -> QueryError {
    QueryError::Remote(error.to_string())
}

fn stale_reason(config: &WorkConfig) -> String {
    match config.chain.known_chain() {
        Some(chain) => format!(
            "this binary is out of date for {}; please update",
            chain.name()
        ),
        None => "endpoint consensus identity differs from the configured chain".into(),
    }
}

pub async fn connect(
    config: &WorkConfig,
    timeout: Duration,
) -> Result<RemoteLightClient, QueryError> {
    connect_at(config, timeout, 0).await
}

/// Connects to a verified source that can serve state at or above `min_height`.
///
/// Authentication alone does not make a source usable. A peer that answers
/// fastest may be behind the caller's retained journal, and the caller's own
/// height guard then rejects its state — so a reconnect policy that keeps
/// choosing it never recovers while healthy peers sit configured beside it.
/// Requiring the height here makes the selection agree with that guard instead
/// of racing against it.
pub async fn connect_at(
    config: &WorkConfig,
    timeout: Duration,
    min_height: u64,
) -> Result<RemoteLightClient, QueryError> {
    let (client, ()) = connect_until(config, Deadline::after(timeout), move |client| async move {
        let block = client
            .get_latest_block()
            .await?
            .ok_or_else(|| QueryError::StateUnavailable("chain is catching up".into()))?;
        if block.height < min_height {
            return Err(QueryError::StateUnavailable(format!(
                "chain is at height {} but the journal requires {min_height}",
                block.height
            )));
        }
        Ok((client, ()))
    })
    .await?;
    Ok(client)
}

/// A bound shared by consecutive stages. Each stage gets what the earlier ones
/// left, and every stage reports the same budget when it expires.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Deadline {
    at: tokio::time::Instant,
    budget: Duration,
}

impl Deadline {
    pub(crate) fn after(budget: Duration) -> Self {
        Self {
            at: tokio::time::Instant::now() + budget,
            budget,
        }
    }

    pub(crate) fn at(self) -> tokio::time::Instant {
        self.at
    }

    pub(crate) fn budget(self) -> Duration {
        self.budget
    }
}

#[derive(Clone, Copy)]
pub(crate) enum TipUse {
    Proofs,
    Measured,
}

impl TipUse {
    pub(crate) fn for_response_window(wait: Duration) -> Self {
        if wait.is_zero() {
            Self::Proofs
        } else {
            Self::Measured
        }
    }
}

/// Select a source whose certified tip supplies the evidence this operation uses.
pub(crate) async fn connect_recent(
    config: &WorkConfig,
    deadline: Deadline,
    floor: u64,
    purpose: TipUse,
) -> Result<(RemoteLightClient, CertifiedTip), QueryError> {
    connect_until(config, deadline, move |client| async move {
        let tip = certified_tip(&client)
            .await
            .ok_or_else(|| QueryError::StateUnavailable("no recent certified tip".into()))?;
        if tip.height < floor {
            return Err(QueryError::StateUnavailable(format!(
                "chain is at height {} but funding requires {floor}",
                tip.height
            )));
        }
        if matches!(purpose, TipUse::Measured) && tip.rate.is_none() {
            return Err(QueryError::StateUnavailable(
                "no certified block interval for the requested response window".into(),
            ));
        }
        Ok((client, tip))
    })
    .await
}

async fn connect_until<T, F: Future<Output = Result<(RemoteLightClient, T), QueryError>>>(
    config: &WorkConfig,
    deadline: Deadline,
    check: impl Fn(RemoteLightClient) -> F + Sync,
) -> Result<(RemoteLightClient, T), QueryError> {
    let (deadline, timeout) = (deadline.at, deadline.budget);
    let verifier = Arc::new(
        hellas_chain::proof_verify::ProofVerifier::for_profile(&config.chain).map_err(invalid)?,
    );
    let mut reason = "no finalized remote snapshot is available".to_owned();
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err(QueryError::ReadUnavailableTimeout { timeout, reason });
        }
        let attempts = futures::stream::iter(config.chain.validators().iter().cloned())
            .map(|url| {
                let verifier = Arc::clone(&verifier);
                let check = &check;
                async move {
                    tokio::time::timeout(timeout.min(Duration::from_secs(5)), async {
                        let client = RemoteLightClient::connect(url, verifier).await?;
                        // Unauthenticated, used only to explain a mismatch: proofs
                        // remain the sole source of accepted state.
                        if client.get_consensus_info().await?.network_id
                            != config.chain.network_id()
                        {
                            return Err(invalid(stale_reason(config)));
                        }
                        check(client).await
                    })
                    .await
                }
            })
            .buffer_unordered(6);
        futures::pin_mut!(attempts);
        let mut transient = false;
        let mut invalid_source = None;
        loop {
            let attempt = match tokio::time::timeout_at(deadline, attempts.next()).await {
                Ok(Some(attempt)) => attempt,
                Ok(None) => break,
                Err(_) => {
                    transient = true;
                    break;
                }
            };
            match attempt {
                Ok(Ok(client)) => return Ok(client),
                Ok(Err(QueryError::Remote(error))) => {
                    reason = error.clone();
                    invalid_source = Some(error);
                }
                Ok(Err(error)) => {
                    reason = error.to_string();
                    transient = true;
                }
                Err(_) => {
                    reason = "remote connection did not answer".into();
                    transient = true;
                }
            }
        }
        if !transient && let Some(error) = invalid_source {
            return Err(invalid(error));
        }
        tokio::time::sleep_until(
            deadline
                .min(tokio::time::Instant::now() + hellas_channel::work::OBSERVATION_SETUP_POLL),
        )
        .await;
    }
}

/// A configured validator that still retains the finalized block at
/// `height`, asking each in turn. `None` only when every one answered that
/// it does not: one that fails to answer proves nothing.
pub(crate) async fn history_source(
    config: &WorkConfig,
    height: u64,
) -> Result<Option<RemoteLightClient>, QueryError> {
    let verifier = Arc::new(
        hellas_chain::proof_verify::ProofVerifier::for_profile(&config.chain).map_err(invalid)?,
    );
    let mut failed = None;
    for url in config.chain.validators().iter().cloned() {
        let answer = tokio::time::timeout(Duration::from_secs(5), async {
            let client = RemoteLightClient::connect(url, Arc::clone(&verifier)).await?;
            let block = client
                .get_finalized_block(hellas_chain::FinalizedBlockQuery::Height(height))
                .await?;
            Ok::<_, QueryError>(block.map(|_| client))
        })
        .await
        .unwrap_or_else(|_| {
            Err(QueryError::StateUnavailable(
                "a validator did not answer for channel history".into(),
            ))
        });
        match answer {
            Ok(Some(client)) => return Ok(Some(client)),
            Ok(None) => {}
            Err(error) => failed = Some(error),
        }
    }
    failed.map_or(Ok(None), Err)
}

/// The latest applied certified tip and the interval measured below it.
/// The source can serve object proofs at this height.
pub(crate) struct CertifiedTip {
    pub(crate) height: u64,
    pub(crate) certified_at_ms: u64,
    pub(crate) rate: Option<BlockRate>,
}

impl CertifiedTip {
    fn recent(self) -> Option<Self> {
        hellas_channel::work::certified_recent(self.certified_at_ms).then_some(self)
    }
}

pub(crate) async fn certified_tip<C: hellas_chain::LightClient>(chain: &C) -> Option<CertifiedTip> {
    let (height, stamp) = certified_stamp(chain, hellas_chain::FinalizedBlockQuery::Latest).await?;
    CertifiedTip {
        height,
        certified_at_ms: stamp,
        rate: rate_below(chain, height, stamp).await,
    }
    .recent()
}

/// The faster of two adjoining certified intervals sizes the offer. A single
/// forward jump at the tip cannot make the other interval appear slower.
pub(crate) async fn observed_block_ms_at<C: hellas_chain::LightClient>(
    chain: &C,
    query: hellas_chain::FinalizedBlockQuery,
) -> Option<u64> {
    let (tip, end) = certified_stamp(chain, query).await?;
    Some(rate_below(chain, tip, end).await?.planning_ms)
}

pub(crate) struct BlockRate {
    /// The actual mean, displayed beside an offer's block counts.
    pub(crate) mean_ms: u64,
    /// The faster adjoining interval, capped at the watcher poll.
    pub(crate) planning_ms: u64,
}

impl BlockRate {
    fn measured(start: u64, middle: u64, end: u64, half_span: u64) -> Option<Self> {
        use hellas_channel::model::paid_policy::OfferTiming;
        let first = middle.checked_sub(start)?.checked_div(half_span)?;
        let second = end.checked_sub(middle)?.checked_div(half_span)?;
        let planning_ms = OfferTiming::planning_interval_ms(first)?
            .min(OfferTiming::planning_interval_ms(second)?);
        Some(Self {
            mean_ms: end
                .checked_sub(start)?
                .checked_div(half_span.checked_mul(2)?)?,
            planning_ms,
        })
    }
}

async fn rate_below<C: hellas_chain::LightClient>(
    chain: &C,
    tip: u64,
    end: u64,
) -> Option<BlockRate> {
    use hellas_chain::FinalizedBlockQuery;
    let half_span = (tip.saturating_sub(1) / 2).min(8);
    if half_span == 0 {
        return None;
    }
    let (_, start) =
        certified_stamp(chain, FinalizedBlockQuery::Height(tip - 2 * half_span)).await?;
    let (_, middle) = certified_stamp(chain, FinalizedBlockQuery::Height(tip - half_span)).await?;
    BlockRate::measured(start, middle, end, half_span)
}

// Each read decodes a full certified block. Keep only its height and timestamp
// in the caller while it samples the next block.
fn certified_stamp<C: hellas_chain::LightClient>(
    chain: &C,
    query: hellas_chain::FinalizedBlockQuery,
) -> futures::future::BoxFuture<'_, Option<(u64, u64)>> {
    Box::pin(async move {
        let block = match query {
            hellas_chain::FinalizedBlockQuery::Latest => {
                chain.get_applied_finalized_block(query).await
            }
            _ => chain.get_finalized_block(query).await,
        }
        .ok()??;
        let view = hellas_chain::FinalizedBlockView::decode(&block).ok()?;
        if let hellas_chain::FinalizedBlockQuery::Height(height) = query
            && view.height() != height
        {
            return None;
        }
        Some((view.height(), view.timestamp()))
    })
}

#[cfg(test)]
mod tests {
    use super::BlockRate;

    #[test]
    fn an_old_certificate_cannot_authorize_funding_at_the_quoted_height() {
        let tip = super::CertifiedTip {
            height: 100,
            certified_at_ms: 1,
            rate: None,
        };
        assert!(tip.recent().is_none());
    }

    #[test]
    fn a_leading_tip_does_not_shorten_the_automatic_response_window() {
        let ordinary = BlockRate::measured(1_000, 9_000, 17_000, 8).unwrap();
        let jump = hellas_kernel::MAX_BLOCK_TIME_LEAD_MS;
        let ahead = BlockRate::measured(1_000, 9_000, 17_000 + jump, 8).unwrap();
        assert_eq!(ordinary.planning_ms, 1_000);
        assert_eq!(ahead.planning_ms, ordinary.planning_ms);
        assert!(ahead.mean_ms > ordinary.mean_ms);
        assert!(BlockRate::measured(1_000, 1_000, 9_000, 8).is_none());
        assert!(BlockRate::measured(1_000, 9_000, 999_000, 8).is_none());
    }
}
