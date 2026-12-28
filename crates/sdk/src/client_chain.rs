use crate::work_config::WorkConfig;
use commonware_runtime::Clock as _;
use futures::StreamExt as _;
use hellas_chain::{LightClient as _, QueryError, client::RemoteLightClient};
use hellas_channel::model::acceptance::ChainNotReady;
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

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

/// Connects to a verified source that can serve state at or above `min_height`.
///
/// Authentication alone does not make a source usable. A peer that answers
/// fastest may be behind the caller's retained journal, and the caller's own
/// height guard then rejects its state — so a reconnect policy that keeps
/// choosing it never recovers while healthy peers sit configured beside it.
/// Requiring the height here makes the selection agree with that guard instead
/// of racing against it.
///
/// Sources are asked again until `deadline`, the caller's own, which returns
/// `ReadUnavailableTimeout` with the last reason a source gave.
pub async fn connect_at(
    config: &WorkConfig,
    context: &commonware_runtime::tokio::Context,
    deadline: SystemTime,
    min_height: u64,
) -> Result<RemoteLightClient, QueryError> {
    // Boxed: selection is reached from deep inside session and watcher futures.
    let (client, ()) = Box::pin(select_source(
        config,
        context,
        deadline,
        |client| async move {
            let height = applied_height(&client).await?;
            if height < min_height {
                return Err(QueryError::StateUnavailable(format!(
                    "applied state is at height {height} but the journal requires {min_height}"
                )));
            }
            Ok((client, ()))
        },
    ))
    .await?;
    Ok(client)
}

/// Selects a source whose applied certified tip is recent and at or above
/// `floor`, for decisions that funding rests on.
pub(crate) async fn connect_recent(
    config: &WorkConfig,
    context: &commonware_runtime::tokio::Context,
    deadline: SystemTime,
    floor: u64,
) -> Result<(RemoteLightClient, CertifiedTip), QueryError> {
    Box::pin(select_source(
        config,
        context,
        deadline,
        |client| async move {
            // Check freshness and floor from the latest applied tip alone so
            // optional historical rate gaps cannot block source selection.
            let (height, stamp) =
                certified_stamp(&client, hellas_chain::FinalizedBlockQuery::Latest)
                    .await?
                    .filter(|&(_, stamp)| {
                        hellas_channel::work::certified_recent(stamp, context.current())
                    })
                    .ok_or_else(|| {
                        QueryError::StateUnavailable("no recent certified tip".into())
                    })?;
            if height < floor {
                return Err(QueryError::StateUnavailable(format!(
                    "chain is at height {height} but funding requires {floor}"
                )));
            }
            Ok((
                client,
                CertifiedTip {
                    height,
                    certified_at_ms: stamp,
                    rate: Err(ChainNotReady::MissingBlocks),
                },
            ))
        },
    ))
    .await
}

pub(crate) async fn applied_height(client: &RemoteLightClient) -> Result<u64, QueryError> {
    client
        .get_applied_finalized_block(hellas_chain::FinalizedBlockQuery::Latest)
        .await?
        .map(|block| block.snapshot.height)
        .ok_or_else(|| QueryError::StateUnavailable("chain has no applied checkpoint".into()))
}

async fn select_source<T, F: Future<Output = Result<(RemoteLightClient, T), QueryError>>>(
    config: &WorkConfig,
    context: &commonware_runtime::tokio::Context,
    deadline: SystemTime,
    check: impl Fn(RemoteLightClient) -> F + Sync,
) -> Result<(RemoteLightClient, T), QueryError> {
    let verifier = Arc::new(
        hellas_chain::proof_verify::ProofVerifier::for_profile(&config.chain).map_err(invalid)?,
    );
    let timeout = deadline
        .duration_since(context.current())
        .unwrap_or(Duration::ZERO);
    let expired = context.sleep_until(deadline);
    futures::pin_mut!(expired);
    let mut reason = "no finalized remote snapshot is available".to_owned();
    loop {
        let attempts = futures::stream::iter(config.chain.validators().iter().cloned())
            .map(|url| {
                let verifier = Arc::clone(&verifier);
                let check = &check;
                let attempt = async move {
                    let client = RemoteLightClient::connect(url, verifier).await?;
                    // Unauthenticated, used only to explain a mismatch: proofs
                    // remain the sole source of accepted state.
                    if client.get_consensus_info().await?.network_id != config.chain.network_id() {
                        return Err(invalid(stale_reason(config)));
                    }
                    check(client).await
                };
                async move {
                    tokio::select! {
                        attempt = attempt => attempt,
                        () = context.sleep(ATTEMPT_BOUND) => Err(QueryError::StateUnavailable(
                            "remote connection did not answer".into(),
                        )),
                    }
                }
            })
            .buffer_unordered(6);
        futures::pin_mut!(attempts);
        let mut transient = false;
        let mut invalid_source = None;
        loop {
            let attempt = tokio::select! {
                attempt = attempts.next() => attempt,
                () = &mut expired => return Err(QueryError::ReadUnavailableTimeout { timeout, reason }),
            };
            match attempt {
                None => break,
                // A later reply can report a higher tip simply because it took
                // longer. Use the first authenticated source; channel reads
                // enforce their own advancing-height and freshness bounds.
                Some(Ok((client, value))) => {
                    return Ok((client.with_validators(config.chain.validators()), value));
                }
                Some(Err(QueryError::Remote(error))) => {
                    reason = error.clone();
                    invalid_source = Some(error);
                }
                Some(Err(error)) => {
                    reason = error.to_string();
                    transient = true;
                }
            }
        }
        if !transient && let Some(error) = invalid_source {
            return Err(invalid(error));
        }
        tokio::select! {
            () = context.sleep(hellas_channel::work::OBSERVATION_SETUP_POLL) => {}
            () = &mut expired => return Err(QueryError::ReadUnavailableTimeout { timeout, reason }),
        }
    }
}

/// How long one validator may take to authenticate and report its tip
/// before selection counts it as not answering. A failover cutoff between
/// validators inside the caller's deadline, not a deadline of its own: a
/// silent validator must not hold selection while others can answer.
const ATTEMPT_BOUND: Duration = Duration::from_secs(5);

/// A configured validator that still retains the finalized block at
/// `height`, asking each in turn. `None` only when every one answered that
/// it does not: one that fails to answer proves nothing.
pub(crate) async fn history_source(
    config: &WorkConfig,
    context: &commonware_runtime::tokio::Context,
    height: u64,
) -> Result<Option<RemoteLightClient>, QueryError> {
    let verifier = Arc::new(
        hellas_chain::proof_verify::ProofVerifier::for_profile(&config.chain).map_err(invalid)?,
    );
    let mut failed = None;
    for url in config.chain.validators().iter().cloned() {
        let ask = async {
            let client = RemoteLightClient::connect(url, Arc::clone(&verifier)).await?;
            let block = client
                .get_finalized_block(hellas_chain::FinalizedBlockQuery::Height(height))
                .await?;
            Ok::<_, QueryError>(block.map(|_| client))
        };
        let answer = tokio::select! {
            answer = ask => answer,
            () = context.sleep(ATTEMPT_BOUND) => Err(QueryError::StateUnavailable(
                "a validator did not answer for channel history".into(),
            )),
        };
        match answer {
            Ok(Some(client)) => return Ok(Some(client)),
            Ok(None) => {}
            Err(error) => failed = Some(error),
        }
    }
    failed.map_or(Ok(None), Err)
}

pub(crate) fn waiting_for_state(error: &QueryError) -> bool {
    matches!(
        error,
        QueryError::StateUnavailable(_) | QueryError::NotYetApplied | QueryError::ChannelClosed
    )
}

/// Waits for the source to apply finalized state. A verified read, including
/// one that proves an object absent, is final for the caller.
pub(crate) async fn read_applied<T, F>(
    blocks: &mut hellas_chain::client::FinalizedBlocks,
    mut read: impl FnMut() -> F,
) -> Result<T, QueryError>
where
    F: Future<Output = Result<Option<T>, QueryError>>,
{
    loop {
        // The open and gateway futures also hold the rest of the payment setup.
        match Box::pin(blocks.read(&mut read)).await {
            Ok(Some(value)) => return Ok(value),
            Err(error) if !waiting_for_state(&error) => return Err(error),
            _ => blocks.next().await?,
        }
    }
}

/// The applied certified height of a tip that is recent and at or above
/// `floor`, waiting for the source to finalize one. Boxed, since funding
/// futures are already large enough to exhaust a thread's stack.
pub(crate) fn recent_height<'a>(
    chain: &'a RemoteLightClient,
    context: &'a commonware_runtime::tokio::Context,
    floor: u64,
) -> futures::future::BoxFuture<'a, Result<u64, QueryError>> {
    let read = move || async move {
        let tip = certified_stamp(chain, hellas_chain::FinalizedBlockQuery::Latest).await?;
        Ok(tip
            .filter(|&(height, stamp)| {
                height >= floor && hellas_channel::work::certified_recent(stamp, context.current())
            })
            .map(|(height, _)| height))
    };
    Box::pin(async move {
        match read().await {
            Ok(Some(height)) => return Ok(height),
            Err(error) if !waiting_for_state(&error) => return Err(error),
            _ => {}
        }
        // Only a source that is behind needs one of the connection's subscriptions.
        read_applied(&mut chain.finalized_blocks().await?, read).await
    })
}

/// The latest applied certified tip, and the block interval below it when
/// the tip itself is recent enough to judge offered terms by. The source can
/// serve object proofs at this height.
pub(crate) struct CertifiedTip {
    pub(crate) height: u64,
    pub(crate) certified_at_ms: u64,
    pub(crate) rate: Result<BlockRate, ChainNotReady>,
}

impl CertifiedTip {
    /// An old certificate cannot authorize funding at the height it names.
    pub(crate) fn recent(&self, now: SystemTime) -> bool {
        hellas_channel::work::certified_recent(self.certified_at_ms, now)
    }
}

pub(crate) async fn certified_tip<C: hellas_chain::LightClient>(
    chain: &C,
    context: &commonware_runtime::tokio::Context,
) -> Result<Option<CertifiedTip>, QueryError> {
    let Some((height, stamp)) =
        certified_stamp(chain, hellas_chain::FinalizedBlockQuery::Latest).await?
    else {
        return Ok(None);
    };
    let rate = if hellas_channel::work::certified_recent(stamp, context.current()) {
        rate_below(chain, height, stamp).await?
    } else {
        Err(ChainNotReady::StaleTip)
    };
    Ok(Some(CertifiedTip {
        height,
        certified_at_ms: stamp,
        rate,
    }))
}

/// The faster of two adjoining certified intervals sizes the offer. A single
/// forward jump at the tip cannot make the other interval appear slower.
pub(crate) async fn observed_block_ms_at<C: hellas_chain::LightClient>(
    chain: &C,
    query: hellas_chain::FinalizedBlockQuery,
) -> Result<Result<u64, ChainNotReady>, QueryError> {
    let Some((tip, end)) = optional_stamp(chain, query).await? else {
        return Ok(Err(ChainNotReady::MissingBlocks));
    };
    Ok(rate_below(chain, tip, end)
        .await?
        .map(|rate| rate.planning_ms))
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

async fn optional_stamp<C: hellas_chain::LightClient>(
    chain: &C,
    query: hellas_chain::FinalizedBlockQuery,
) -> Result<Option<(u64, u64)>, QueryError> {
    match certified_stamp(chain, query).await {
        Ok(stamp) => Ok(stamp),
        Err(error) if waiting_for_state(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

async fn rate_below<C: hellas_chain::LightClient>(
    chain: &C,
    tip: u64,
    end: u64,
) -> Result<Result<BlockRate, ChainNotReady>, QueryError> {
    use hellas_chain::FinalizedBlockQuery;
    let half_span = (tip.saturating_sub(1) / 2).min(8);
    if half_span == 0 {
        return Ok(Err(ChainNotReady::TooYoung { height: tip }));
    }
    let Some((_, start)) =
        optional_stamp(chain, FinalizedBlockQuery::Height(tip - 2 * half_span)).await?
    else {
        return Ok(Err(ChainNotReady::MissingBlocks));
    };
    let Some((_, middle)) =
        optional_stamp(chain, FinalizedBlockQuery::Height(tip - half_span)).await?
    else {
        return Ok(Err(ChainNotReady::MissingBlocks));
    };
    Ok(BlockRate::measured(start, middle, end, half_span).ok_or(ChainNotReady::Intervals))
}

// Each read decodes a full certified block. Keep only its height and timestamp
// in the caller while it samples the next block.
fn certified_stamp<C: hellas_chain::LightClient>(
    chain: &C,
    query: hellas_chain::FinalizedBlockQuery,
) -> futures::future::BoxFuture<'_, Result<Option<(u64, u64)>, QueryError>> {
    Box::pin(async move {
        let block = match query {
            hellas_chain::FinalizedBlockQuery::Latest => {
                chain.get_applied_finalized_block(query).await
            }
            _ => chain.get_finalized_block(query).await,
        };
        let block = match block {
            Ok(Some(block)) => block,
            Ok(None) | Err(QueryError::FinalityProofUnavailable { .. }) => return Ok(None),
            Err(error) => return Err(error),
        };
        let view = hellas_chain::FinalizedBlockView::decode(&block).map_err(invalid)?;
        if let hellas_chain::FinalizedBlockQuery::Height(height) = query
            && view.height() != height
        {
            return Err(invalid("certified block differs from requested height"));
        }
        Ok(Some((view.height(), view.timestamp())))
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
            rate: Err(hellas_channel::model::acceptance::ChainNotReady::StaleTip),
        };
        assert!(!tip.recent(hellas_channel::test_support::current()));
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
    #[tokio::test]
    async fn latest_tip_errors_propagate_while_pruned_rate_history_degrades() {
        use hellas_chain::{
            ConsensusInfo, FinalizedBlock as Fb, FinalizedBlockQuery as Q, LatestBlock,
            LightClient, ObjectSnapshot as Os, QueryError as E, SubmitTxOutcome, Verified,
            domain::{Digest, ObjectKey as Ok_, SettlementKey, Transaction},
        };
        use hellas_rpc::pb::chain::{
            GetObjectProofsRequest as Req, GetObjectProofsResponse as Pr, GetObjectsResponse as Or,
        };
        #[derive(Clone)]
        struct Stub;
        macro_rules! unimpl {
            ($($m:ident($($t:ty),*) -> $o:ty;)*) => {$(
                async fn $m(&self, $(_: $t),*) -> Result<$o, E> { unreachable!() }
            )*};
        }
        impl LightClient for Stub {
            unimpl! {
                get_object_proofs(Req) -> Pr; get_plain_objects(Req) -> Or;
                get_objects(Vec<Ok_>) -> Option<Verified<Os>>;
                get_holdings(SettlementKey, Option<Ok_>) -> Option<Verified<Os>>;
                get_finalization(Digest) -> Option<Vec<u8>>; get_latest_block() -> Option<LatestBlock>;
                submit_tx(Transaction) -> SubmitTxOutcome; get_validators() -> Vec<String>;
                get_consensus_info() -> ConsensusInfo;
            }
            async fn get_finalized_block(&self, _: Q) -> Result<Option<Fb>, E> {
                Err(E::StateUnavailable("pruned".into()))
            }
            async fn get_applied_finalized_block(&self, _: Q) -> Result<Option<Fb>, E> {
                Err(E::StateUnavailable("down".into()))
            }
        }
        let ctx = hellas_channel::test_support::context();
        let tip = super::certified_tip(&Stub, &ctx).await;
        assert!(matches!(tip, Err(E::StateUnavailable(_))));
        let rate = super::rate_below(&Stub, 100, 100_000).await;
        assert!(matches!(rate, Ok(Err(super::ChainNotReady::MissingBlocks))));
    }
}
