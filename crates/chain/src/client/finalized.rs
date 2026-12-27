use super::*;
use futures_util::{StreamExt as _, stream::BoxStream};
use std::{collections::BTreeSet, time::Duration};
use wait::{backoff, now, retry_after};

/// Subscriptions that may fail in a row, or one for each route if that is more.
const MAX_FAILURES: usize = 4;

type Subscription = BoxStream<'static, Result<GetFinalizedBlockResponse, QueryError>>;

enum SubscribeError {
    /// The route could not be reached, did not answer in time, closed its
    /// carrier before answering, or refused because its carrier is closing.
    Unreachable(QueryError),
    /// The route answered `SubscribeFinalized` with an explicit refusal or an
    /// invalid or missing acknowledgement.
    Refused(QueryError),
}

async fn subscribe_classified(source: &Connection) -> Result<Subscription, SubscribeError> {
    let limit = source.limits.answer;
    for attempt in 0..2 {
        let (carrier, _, client) = source
            .client_and_carrier()
            .await
            .map_err(SubscribeError::Unreachable)?;
        let Some(reply) = within(limit, acknowledged(ReadClient::new(client), &carrier)).await
        else {
            source.blame();
            return Err(SubscribeError::Unreachable(QueryError::StateUnavailable(
                format!("the source did not answer within {limit:?}"),
            )));
        };
        match reply {
            Ok(stream) => return Ok(stream),
            Err(SubscribeError::Unreachable(QueryError::Refused(_))) if attempt == 0 => continue,
            Err(error) => return Err(error),
        }
    }
    unreachable!()
}

fn classify_subscribe_status(
    status: hellas_wire::WireStatus,
    carrier: &MuxTransport,
) -> SubscribeError {
    let code = status.code();
    let error = QueryError::from(status);
    if code == hellas_wire::WireCode::Refused
        || (carrier.is_closed()
            && matches!(
                code,
                hellas_wire::WireCode::Unavailable
                    | hellas_wire::WireCode::Internal
                    | hellas_wire::WireCode::Cancelled
            ))
    {
        SubscribeError::Unreachable(error)
    } else {
        SubscribeError::Refused(error)
    }
}

/// The next frame of `stream`, or an error once its source stops answering.
/// A chain with no new block is silent for good reason, so silence alone fails
/// nothing: the source is asked for its tip now and then, and any answer, even
/// a refusal, shows it is still there.
async fn next_frame(
    source: &Connection,
    stream: &mut Subscription,
) -> Result<Option<Result<GetFinalizedBlockResponse, QueryError>>, QueryError> {
    let limits = source.limits;
    loop {
        if let Some(frame) = within(limits.quiet, stream.next()).await {
            return Ok(frame);
        }
        let check = within(
            limits.answer,
            source.read(|client| async move {
                client
                    .get_latest_block(GetLatestBlockRequest {})
                    .await
                    .map_err(QueryError::from)
            }),
        );
        futures_util::pin_mut!(check);
        match futures_util::future::select(stream.next(), check).await {
            futures_util::future::Either::Left((frame, _)) => return Ok(frame),
            futures_util::future::Either::Right((Some(_), _)) => {}
            futures_util::future::Either::Right((None, _)) => {
                source.blame();
                return Err(QueryError::StateUnavailable(
                    "the finalized source stopped answering".into(),
                ));
            }
        }
    }
}

/// A refusal arrives in place of the acknowledgement, so the call that
/// `subscribe_classified` may repeat ends with it.
async fn acknowledged(
    client: ReadClient,
    carrier: &MuxTransport,
) -> Result<Subscription, SubscribeError> {
    let mut stream = client
        .subscribe_finalized(GetLatestBlockRequest {})
        .await
        .map_err(|status| classify_subscribe_status(status, carrier))?;
    match stream.next().await {
        Some(Ok(GetFinalizedBlockResponse { block: None })) => {}
        Some(Ok(_)) => {
            return Err(SubscribeError::Refused(QueryError::Remote(
                "expected a finalized subscription acknowledgement".into(),
            )));
        }
        Some(Err(status)) => return Err(classify_subscribe_status(status, carrier)),
        None => {
            stream
                .finish()
                .map_err(|status| classify_subscribe_status(status, carrier))?;
            return Err(SubscribeError::Refused(QueryError::ChannelClosed));
        }
    }
    Ok(async_stream::try_stream! {
        while let Some(reply) = stream.next().await {
            yield reply?;
        }
        stream.finish()?;
    }
    .boxed())
}

struct ReadExclusions {
    sources: Arc<Sources>,
    addresses: BTreeSet<String>,
}

impl ReadExclusions {
    fn new(sources: Arc<Sources>) -> Self {
        Self {
            sources,
            addresses: BTreeSet::new(),
        }
    }

    fn insert(&mut self, address: String) -> bool {
        if !self.addresses.insert(address.clone()) {
            return false;
        }
        *self.sources.active().excluded.entry(address).or_insert(0) += 1;
        true
    }

    fn contains(&self, address: &str) -> bool {
        self.addresses.contains(address)
    }

    fn is_empty(&self) -> bool {
        self.addresses.is_empty()
    }
}

impl Drop for ReadExclusions {
    fn drop(&mut self) {
        if self.addresses.is_empty() {
            return;
        }
        let mut active = self.sources.active();
        for address in &self.addresses {
            if let Some(count) = active.excluded.get_mut(address) {
                *count -= 1;
                if *count == 0 {
                    active.excluded.remove(address);
                }
            }
        }
        drop(active);
        self.sources.excluded_changed.notify(usize::MAX);
    }
}

/// What one subscription has pushed. A read can verify a newer tip before a
/// push already on its way is taken, so a push is compared only with the ones
/// before it, never with the client's verified height.
#[derive(Default)]
struct Pushed {
    height: Option<u64>,
    /// A frame without a new block has already woken the caller.
    repeated: bool,
}

/// Each wake tells the caller to read the certified state again.
pub struct FinalizedBlocks {
    client: RemoteLightClient,
    wakes: BoxStream<'static, Result<(), QueryError>>,
}

impl FinalizedBlocks {
    /// Read on the subscribed source, moving to an untried validator on a
    /// carrier death, concurrent handoff, or source fault (corrupt proof,
    /// regression, silence, or lasting lag). Only reads may be replayed.
    pub async fn read<T, E, F>(&mut self, mut read: impl FnMut() -> F) -> Result<T, E>
    where
        F: Future<Output = Result<T, E>>,
        E: From<QueryError>,
    {
        let mut failed = ReadExclusions::new(self.client.sources.clone());
        let mut handoffs = 0_usize;
        let mut deadline = None;
        loop {
            let source = self.client.sources.connection();
            let carrier_errors = source.carrier_errors();
            let result = read().await;
            if self.client.validators.is_empty() {
                return result;
            }
            let has_other = self.client.validators.iter().any(|a| a != &source.address);
            if result.is_ok() {
                if source.faulty() && has_other {
                    self.client.sources.seek(&source);
                }
                return result;
            }
            let faulty = source.faulty();
            let carrier_failed = !faulty && source.carrier_failed_since(carrier_errors);
            if !faulty && !carrier_failed && self.client.sources.verified(&source).is_ok() {
                return result;
            }
            let exclude = if faulty || carrier_failed {
                let again = !failed.insert(source.address.clone());
                let untried = self.client.validators.iter().any(|a| !failed.contains(a));
                if again || (!untried && (faulty || has_other)) {
                    return result;
                }
                self.client.sources.seek(&source);
                untried
            } else {
                if handoffs >= self.client.validators.len() {
                    return result;
                }
                handoffs += 1;
                !failed.is_empty() && self.client.validators.iter().any(|a| !failed.contains(a))
            };
            let limit = *deadline.get_or_insert_with(|| now() + source.limits.replacement);
            match self
                .leave_within(&source, exclude.then_some(&failed), limit)
                .await
            {
                Some(Ok(())) => continue,
                Some(Err(error)) => return Err(error.into()),
                None => return result,
            }
        }
    }

    async fn leave_within(
        &mut self,
        source: &Arc<Connection>,
        excluded: Option<&ReadExclusions>,
        deadline: wait::Instant,
    ) -> Option<Result<(), QueryError>> {
        loop {
            let current = self.client.sources.connection();
            let on_excluded = excluded.is_some_and(|set| set.contains(&current.address));
            if !Arc::ptr_eq(source, &current) && !on_excluded {
                return Some(Ok(()));
            }
            if !Arc::ptr_eq(source, &current) && on_excluded {
                // A concurrent watcher installed an excluded route before our
                // exclusion took effect; keep racing untried routes under the
                // same overall deadline.
                self.client.sources.seek(&current);
            }
            let remaining = deadline.saturating_duration_since(now());
            if remaining.is_zero() {
                return None;
            }
            match within(remaining, self.next()).await {
                Some(Ok(())) => {}
                Some(Err(error)) => return Some(Err(error)),
                None => return None,
            }
        }
    }

    /// Wait for the next block, or the first read after a change of source.
    ///
    /// While no route answers, this waits for one and the caller keeps its own
    /// deadline. It fails once routes that do answer have ended several
    /// subscriptions in a row without a block.
    pub async fn next(&mut self) -> Result<(), QueryError> {
        self.wakes
            .next()
            .await
            .unwrap_or(Err(QueryError::ChannelClosed))
    }
}

impl RemoteLightClient {
    /// Follow finalized blocks across these configured validator routes.
    pub fn with_validators(mut self, validators: &[String]) -> Self {
        self.validators = validators.into();
        self
    }

    /// Highest finalized or applied height this client has verified across its sources.
    pub fn verified_height(&self) -> u64 {
        self.sources.active().floor()
    }

    /// Whether the current block source has failed and a replacement is needed.
    pub fn needs_finalized_source(&self) -> bool {
        self.sources.active().seeking()
    }

    /// The first wake establishes the subscription. Keeping the in-flight work in
    /// the stream lets a watcher race each wake against its existing health poll.
    pub fn watch_finalized(&self) -> FinalizedBlocks {
        let client = self.clone();
        let wakes = async_stream::try_stream! {
            let mut installed: Option<(Arc<Connection>, Subscription)> = None;
            let mut tried = BTreeSet::new();
            let mut last_floor = 0;
            // Highest tip pushed across short subscriptions; retry backoff
            // resets only when a subscription makes new chain progress or
            // stays live past `limits.quiet`.
            let mut highest_pushed: Option<u64> = None;
            // Subscriptions in a row that ended early without new progress.
            let mut failures = 0_u32;
            'follow: loop {
                let source = client.sources.connection();
                let mut refusal: Option<QueryError> = None;
                let mut distrust = false;
                if !client.needs_finalized_source() {
                    let subscription = match installed.take() {
                        Some((connection, stream)) if Arc::ptr_eq(&connection, &source) => Ok(stream),
                        _ => match client.sources.while_current(&source, false, subscribe_classified(&source)).await {
                            Some(result) => result,
                            None => continue,
                        },
                    };
                    let mut pushed = Pushed::default();
                    let opened = now();
                    // Why the subscription ended. An error here is a refusal or
                    // a fault, which the same source would only repeat.
                    let end = match subscription {
                        Ok(mut stream) => {
                            yield ();
                            loop {
                                match client.sources.while_current(&source, false, next_frame(&source, &mut stream)).await {
                                    None => continue 'follow,
                                    Some(Err(error)) => break Err(error),
                                    // A block that fails verification fails its source.
                                    Some(Ok(Some(Ok(reply)))) => match client.record_finalization(&source, &mut pushed, reply) {
                                        Ok(true) => { yield (); }
                                        Ok(false) => {}
                                        Err(error) => break Err(error),
                                    },
                                    Some(Ok(Some(Err(error)))) => break Ok(error),
                                    Some(Ok(None)) => break Ok(QueryError::ChannelClosed),
                                }
                            }
                        }
                        Err(SubscribeError::Refused(error)) => {
                            distrust = matches!(error, QueryError::Remote(_));
                            refusal = Some(error.clone());
                            Err(error)
                        }
                        Err(SubscribeError::Unreachable(error)) => Err(error),
                    };
                    // Servers also end idle and long-lived connections.
                    let advanced = pushed.height > highest_pushed;
                    highest_pushed = highest_pushed.max(pushed.height);
                    let served = advanced
                        || now().duration_since(opened) >= source.limits.quiet;
                    failures = if served { 1 } else { failures + 1 };
                    let alone = client.validators.is_empty();
                    let error = match end {
                        Err(error) if alone => Err(error)?,
                        Ok(error) | Err(error) => error,
                    };
                    tracing::debug!(%error, failures, "a finalized subscription ended");
                    if failures as usize > client.validators.len().max(MAX_FAILURES) {
                        Err(error)?;
                    }
                    if alone {
                        if failures > 1 {
                            client.sources
                                .while_current(&source, false, retry_after(backoff(failures - 1)))
                                .await;
                        }
                        continue;
                    }
                }
                let floor = client.verified_height();
                if floor > last_floor {
                    tried.clear();
                    last_floor = floor;
                }
                if client.validators.len() > 1 || failures > 1 {
                    tried.insert(source.address.clone());
                }
                let Some(search) = client.sources.seek_subscription(&source, distrust) else {
                    continue;
                };
                let replaced = client.sources.while_current(
                    &source,
                    true,
                    client.replace_source(&source, &tried, backoff(failures), failures, refusal),
                ).await;
                // Release the subscription search guard before yielding a
                // terminal error so retaining the failed watcher cannot block
                // sibling unary reads.
                drop(search);
                match replaced {
                    Some(Ok(replacement)) => {
                        tried.insert(replacement.0.address.clone());
                        installed = Some(replacement);
                    }
                    Some(Err(error)) => Err(error)?,
                    None => {}
                }
            }
        };
        FinalizedBlocks {
            client: self.clone(),
            wakes: wakes.boxed(),
        }
    }

    /// Whether this frame is worth a wake. A server reads its tip when a block
    /// is finalized and can still see the one before, so a frame with no new
    /// block wakes the caller once: the read may find what the frame missed.
    /// Repeating it says nothing more.
    fn record_finalization(
        &self,
        source: &Arc<Connection>,
        pushed: &mut Pushed,
        reply: GetFinalizedBlockResponse,
    ) -> Result<bool, QueryError> {
        let query = FinalizedBlockQuery::Latest;
        let block = certified_block(reply, query, &self.proof_verifier).inspect_err(|_| {
            source.blame();
        })?;
        let height = block.map(|block| block.snapshot.height);
        if height < pushed.height {
            source.blame();
            return Err(QueryError::StateUnavailable(format!(
                "the subscription went back from height {} to {}",
                pushed.height.unwrap_or(0),
                height.unwrap_or(0),
            )));
        }
        let Ok(mut active) = self.sources.verified(source) else {
            return Ok(false);
        };
        if height > pushed.height {
            active.finalized = active.finalized.max(height.unwrap_or(0));
            *pushed = Pushed {
                height,
                repeated: false,
            };
            return Ok(true);
        }
        // With a block already verified, an empty frame can only be late.
        let late = height.is_none() && active.floor() > 0;
        Ok(!late && !std::mem::replace(&mut pushed.repeated, true))
    }

    /// Subscribe before the initial read so a block finalized during it wakes the caller.
    pub async fn finalized_blocks(&self) -> Result<FinalizedBlocks, QueryError> {
        let mut blocks = self.watch_finalized();
        blocks.next().await?;
        Ok(blocks)
    }

    async fn wait_if_excluded(&self, address: &str) {
        loop {
            let changed = self.sources.excluded_changed.listen();
            if !self.sources.active().is_excluded(&self.validators, address) {
                return;
            }
            changed.await;
        }
    }

    /// Retry each route independently so a silent peer cannot hold up a recovered one.
    /// The caller drops the race on a handoff or when the subscription ends.
    ///
    /// Routes already `tried` start after `delay`. A route left for a fault
    /// waits long enough for a slow healthy one to connect first, unless every
    /// route is at fault. Routes excluded by an in-flight read wait until
    /// untried routes finish or the read's replacement window ends.
    ///
    /// When no route answers, this waits for the caller's deadline. When
    /// answering routes explicitly refuse subscriptions across bounded
    /// retries and every route has been tried, a representative error is
    /// returned.
    async fn replace_source(
        &self,
        failed: &Arc<Connection>,
        tried: &BTreeSet<String>,
        delay: Duration,
        mut failures: u32,
        mut last_refusal: Option<QueryError>,
    ) -> Result<(Arc<Connection>, Subscription), QueryError> {
        if self.validators.is_empty() {
            // A clone without routes waits for another watcher to change the source.
            return std::future::pending().await;
        }
        let started = now();
        let mut held = self.sources.active().distrusted.clone();
        if self.validators.iter().all(|address| held.contains(address)) {
            held.clear();
        }
        let cap = self.validators.len().max(MAX_FAILURES);
        let mut attempts = vec![0_u32; self.validators.len()];
        let mut attempted: Vec<bool> = self
            .validators
            .iter()
            .map(|address| last_refusal.is_some() && address == &failed.address)
            .collect();
        let mut candidates = futures_util::stream::FuturesUnordered::new();

        let schedule = |idx: usize, wait: Duration, initial_hold: Option<Duration>| async move {
            let address = self.validators[idx].as_str();
            if !wait.is_zero() {
                retry_after(wait).await;
            }
            self.wait_if_excluded(address).await;
            if let Some(hold) = initial_hold {
                let remaining = hold.saturating_sub(now().duration_since(started));
                if !remaining.is_zero() {
                    retry_after(remaining).await;
                }
                self.wait_if_excluded(address).await;
            }
            (idx, self.try_replace_source(failed, address).await)
        };

        for (idx, address) in self.validators.iter().enumerate() {
            let initial_hold = if held.contains(address) {
                Some(failed.limits.dial)
            } else if tried.contains(address) {
                Some(delay)
            } else {
                None
            };
            candidates.push(schedule(idx, Duration::ZERO, initial_hold));
        }

        while let Some((idx, outcome)) = candidates.next().await {
            match outcome {
                Candidate::Ready(connection, stream) => return Ok((connection, stream)),
                Candidate::Refused(error) => {
                    failures += 1;
                    last_refusal = Some(error);
                }
                Candidate::Unreachable => {}
            }
            attempted[idx] = true;
            attempts[idx] += 1;
            if let Some(error) = &last_refusal
                && failures as usize > cap
                && attempted.iter().all(|&done| done)
            {
                return Err(error.clone());
            }
            candidates.push(schedule(idx, backoff(attempts[idx]), None));
        }
        std::future::pending().await
    }

    async fn try_replace_source(&self, failed: &Arc<Connection>, address: &str) -> Candidate {
        let Ok(candidate) = Self::connect_with_limits(
            address.to_owned(),
            failed.limits,
            self.proof_verifier.clone(),
        )
        .await
        else {
            return Candidate::Unreachable;
        };
        let connection = candidate.sources.connection();
        let stream = match subscribe_classified(&connection).await {
            Ok(stream) => stream,
            Err(SubscribeError::Unreachable(_)) => return Candidate::Unreachable,
            Err(SubscribeError::Refused(error)) => return Candidate::Refused(error),
        };
        let Ok(latest) = candidate.get_latest_block().await else {
            return Candidate::Unreachable;
        };
        let tip = latest.map_or(0, |tip| tip.height);
        let applied = if self.sources.active().applied > 0 {
            let Ok(Some(block)) = candidate
                .get_applied_finalized_block(FinalizedBlockQuery::Latest)
                .await
            else {
                return Candidate::Unreachable;
            };
            block.snapshot.height
        } else {
            0
        };
        let mut active = self.sources.active();
        if !Arc::ptr_eq(&active.connection, failed)
            || tip < active.floor()
            || applied < active.applied
            || active.is_excluded(&self.validators, address)
        {
            return Candidate::Unreachable;
        }
        active.finalized = tip;
        active.applied = applied;
        active.connection = connection.clone();
        active.search = Search::Idle;
        self.sources.changed.notify(usize::MAX);
        Candidate::Ready(connection, stream)
    }
}

enum Candidate {
    Ready(Arc<Connection>, Subscription),
    Unreachable,
    Refused(QueryError),
}
