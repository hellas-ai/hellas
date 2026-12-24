use super::*;
use futures_util::{StreamExt as _, stream::BoxStream};
use std::{collections::BTreeSet, time::Duration};

type Subscription = BoxStream<'static, Result<GetFinalizedBlockResponse, QueryError>>;

#[cfg_attr(
    not(target_family = "wasm"),
    expect(
        clippy::disallowed_methods,
        reason = "native and browser light clients share this transport timer and carry no runtime clock"
    )
)]
fn retry_after(delay: Duration) -> impl Future<Output = ()> {
    n0_future::time::sleep(delay)
}

async fn subscribe(source: &Connection) -> Result<Subscription, QueryError> {
    source.read(acknowledged).await
}

/// A refusal arrives in place of the acknowledgement, so the call that
/// `Connection::read` may repeat ends with it.
async fn acknowledged(client: ReadClient) -> Result<Subscription, QueryError> {
    let mut stream = client.subscribe_finalized(GetLatestBlockRequest {}).await?;
    match stream.next().await {
        Some(Ok(GetFinalizedBlockResponse { block: None })) => {}
        Some(Ok(_)) => {
            return Err(QueryError::Remote(
                "expected a finalized subscription acknowledgement".into(),
            ));
        }
        Some(Err(status)) => return Err(status.into()),
        None => {
            stream.finish()?;
            return Err(QueryError::ChannelClosed);
        }
    }
    Ok(async_stream::try_stream! {
        while let Some(reply) = stream.next().await {
            yield reply?;
        }
        if let Err(status) = stream.finish()
            && status.code == hellas_wire::WireCode::ResourceExhausted {
            Err(QueryError::from(status))?;
        }
    }
    .boxed())
}

/// Each wake tells the caller to read the certified state again.
pub struct FinalizedBlocks {
    client: RemoteLightClient,
    wakes: BoxStream<'static, Result<(), QueryError>>,
}

impl FinalizedBlocks {
    /// Read on the subscribed source. If its carrier dies during the read, or
    /// its server refuses the read because the carrier is ending, let the
    /// subscription move before asking again. Only reads may be replayed.
    ///
    /// A refusal marks the carrier closed before the read can see it, so the
    /// check below never mistakes a dying source for a failed request.
    pub async fn read<T, E, F>(&mut self, mut read: impl FnMut() -> F) -> Result<T, E>
    where
        F: Future<Output = Result<T, E>>,
        E: From<QueryError>,
    {
        loop {
            let source = self.client.sources.connection();
            let carrier = source.current();
            let result = read().await;
            if result.is_ok()
                || self.client.validators.is_empty()
                || (!carrier.is_closed() && self.client.sources.verified(&source).is_ok())
            {
                return result;
            }
            while Arc::ptr_eq(&source, &self.client.sources.connection()) {
                self.next().await?;
            }
        }
    }

    /// Wait for the next block, or the first read after a change of source.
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
        self.sources.active().seeking
    }

    /// The first wake establishes the subscription. Keeping the in-flight work in
    /// the stream lets a watcher race each wake against its existing health poll.
    pub fn watch_finalized(&self) -> FinalizedBlocks {
        let client = self.clone();
        let wakes = async_stream::try_stream! {
            let mut installed: Option<(Arc<Connection>, Subscription)> = None;
            let mut tried = BTreeSet::new();
            let mut last_floor = 0;
            'follow: loop {
                let source = client.sources.connection();
                if !client.needs_finalized_source() {
                    let subscription = match installed.take() {
                        Some((connection, stream)) if Arc::ptr_eq(&connection, &source) => Ok(stream),
                        _ => match client.sources.while_current(&source, false, subscribe(&source)).await {
                            Some(result) => result,
                            None => continue,
                        },
                    };
                    let end = match subscription {
                        Ok(mut stream) => {
                            yield ();
                            loop {
                                match client.sources.while_current(&source, false, stream.next()).await {
                                    None => continue 'follow,
                                    // A block that fails verification fails its source.
                                    Some(Some(Ok(reply))) => match client.record_finalization(&source, reply) {
                                        Ok(true) => { yield (); }
                                        Ok(false) => break Ok(()),
                                        Err(error) => break Err(error),
                                    },
                                    Some(Some(Err(error))) => break Err(error),
                                    Some(None) => break Ok(()),
                                }
                            }
                        }
                        Err(error) => Err(error),
                    };
                    if client.validators.is_empty() {
                        end?;
                        continue;
                    }
                }
                let floor = client.verified_height();
                if floor > last_floor {
                    tried.clear();
                    last_floor = floor;
                }
                if client.validators.len() > 1 {
                    tried.insert(source.address.clone());
                }
                {
                    let mut active = client.sources.active();
                    if !Arc::ptr_eq(&source, &active.connection) {
                        continue;
                    }
                    if !active.seeking {
                        active.seeking = true;
                        client.sources.changed.notify(usize::MAX);
                    }
                }
                if let Some(replacement) = client.sources.while_current(
                    &source, true, client.replace_source(&source, &tried),
                ).await {
                    tried.insert(replacement.0.address.clone());
                    installed = Some(replacement);
                }
            }
        };
        FinalizedBlocks {
            client: self.clone(),
            wakes: wakes.boxed(),
        }
    }

    fn record_finalization(
        &self,
        source: &Arc<Connection>,
        reply: GetFinalizedBlockResponse,
    ) -> Result<bool, QueryError> {
        let Some(block) = reply.block else {
            return Ok(true);
        };
        let block = finalized_block_from_proto(block)?;
        let height = block.snapshot.height;
        self.proof_verifier
            .verify_finalized(
                block,
                crate::proof_verify::ProofQuery::Block(FinalizedBlockQuery::Latest),
            )
            .map_err(|error| QueryError::Remote(error.to_string()))?;
        let Ok(mut active) = self.sources.verified(source) else {
            return Ok(false);
        };
        active.finalized = active.finalized.max(height);
        Ok(true)
    }

    /// Subscribe before the initial read so a block finalized during it wakes the caller.
    pub async fn finalized_blocks(&self) -> Result<FinalizedBlocks, QueryError> {
        let mut blocks = self.watch_finalized();
        blocks.next().await?;
        Ok(blocks)
    }

    /// Retry each route independently so a silent peer cannot hold up a recovered one.
    /// The caller drops the race on a handoff or when the subscription ends.
    async fn replace_source(
        &self,
        failed: &Arc<Connection>,
        tried: &BTreeSet<String>,
    ) -> (Arc<Connection>, Subscription) {
        let mut candidates = self
            .validators
            .iter()
            .map(|address| async move {
                let mut delay = Duration::from_millis(500);
                if tried.contains(address) {
                    retry_after(delay).await;
                }
                loop {
                    if let Some(next) = self.try_replace_source(failed, address).await {
                        return next;
                    }
                    retry_after(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(5));
                }
            })
            .collect::<futures_util::stream::FuturesUnordered<_>>();
        match candidates.next().await {
            Some(next) => next,
            // A clone without routes waits for another watcher to change the source.
            None => std::future::pending().await,
        }
    }

    async fn try_replace_source(
        &self,
        failed: &Arc<Connection>,
        address: &str,
    ) -> Option<(Arc<Connection>, Subscription)> {
        let candidate = Self::connect(address, self.proof_verifier.clone())
            .await
            .ok()?;
        let connection = candidate.sources.connection();
        let stream = subscribe(&connection).await.ok()?;
        let tip = candidate.get_latest_block().await.ok()??.height;
        let applied = if self.sources.active().applied > 0 {
            candidate
                .get_applied_finalized_block(FinalizedBlockQuery::Latest)
                .await
                .ok()??
                .snapshot
                .height
        } else {
            0
        };
        let mut active = self.sources.active();
        if !Arc::ptr_eq(&active.connection, failed)
            || tip < active.floor()
            || applied < active.applied
        {
            return None;
        }
        active.finalized = tip;
        active.applied = applied;
        active.connection = connection.clone();
        active.seeking = false;
        self.sources.changed.notify(usize::MAX);
        Some((connection, stream))
    }
}
