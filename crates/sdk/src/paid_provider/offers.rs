use hellas_private::StoreLocation;
use std::path::PathBuf;

type Result<T, E = ProvisionError> = std::result::Result<T, E>;
use hellas_chain::client::RemoteLightClient;
use hellas_channel::model::bundle::ChannelSetup;
use hellas_channel::model::setup::ProviderChannelPolicy;
use hellas_channel::work_store::SetupStore;
use hellas_channel::work_store::{SetupRecord, SetupState};
use hellas_kernel::{
    BlockHeight, ChannelTerms, CoinDelegation, Decode, Funding, Parties, PartyKeys, Side,
};

use super::*;
use hellas_chain::LightClient as _;
use hellas_channel::model::acceptance::{
    AcceptanceError, ChainNotReady, Offered, TermsRefusal, TermsRefused, check_scope,
};
use hellas_channel::model::offer::{OfferRefusal, SignedPaidOffer, request_digest};
use hellas_kernel::{CoinId, Key, MAX_PARTY_INPUTS};
use hellas_rpc::pb::work::{
    OfferGranted, Quote, RequestOfferRequest, RequestOfferResponse, request_offer_response::Outcome,
};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

/// The provider's proof source. It is kept while its certified tip stays
/// recent and advancing; a replacement must serve the last height used and
/// the highest journal cursor an offer request relied on.
pub(super) struct OfferChain {
    source: tokio::sync::Mutex<OfferSource>,
    /// The highest provider journal cursor used by an offer request.
    min_height: AtomicU64,
    /// Bounds dialling and each anchor read.
    context: commonware_runtime::tokio::Context,
}

struct OfferSource {
    settings: tokio::sync::watch::Receiver<WorkSettings>,
    config: crate::work_config::WorkConfig,
    client: Option<RemoteLightClient>,
    health: hellas_channel::work::SourceHealth,
    height: u64,
}

impl OfferSource {
    async fn client(
        &mut self,
        context: &commonware_runtime::tokio::Context,
        min_height: u64,
    ) -> Result<RemoteLightClient, hellas_chain::QueryError> {
        if self.settings.has_changed().unwrap_or(false) {
            self.config = self.settings.borrow_and_update().chain.clone();
            self.client = None;
        }
        if let Some(client) = &self.client {
            return Ok(client.clone());
        }
        self.config.chain.rotate_validators();
        let deadline = context.current() + hellas_channel::work::OBSERVATION_MAX_AGE;
        let floor = self.health.reconnect_floor(self.height).max(min_height);
        let (client, _) =
            crate::client_chain::connect_recent(&self.config, context, deadline, floor).await?;
        self.client = Some(client.clone());
        Ok(client)
    }
}

impl OfferChain {
    pub(super) fn new(
        settings: tokio::sync::watch::Receiver<WorkSettings>,
        context: commonware_runtime::tokio::Context,
    ) -> Self {
        let config = settings.borrow().chain.clone();
        Self {
            source: tokio::sync::Mutex::new(OfferSource {
                settings,
                config,
                client: None,
                health: Default::default(),
                height: 0,
            }),
            min_height: AtomicU64::new(0),
            context,
        }
    }

    async fn client(&self) -> Result<RemoteLightClient, hellas_chain::QueryError> {
        let min_height = self.min_height.load(Ordering::Relaxed);
        self.source
            .lock()
            .await
            .client(&self.context, min_height)
            .await
    }

    /// The source and its certified tip. A source whose tip is old or has
    /// stopped advancing is dropped; the reason reaches the buyer typed, as a
    /// chain that is not ready. The tip is read outside the source lock, so a
    /// slow source cannot hold up the anchor checks that share it.
    async fn recent(
        &self,
    ) -> Result<(RemoteLightClient, crate::client_chain::CertifiedTip), WireStatus> {
        let client = self.client().await.map_err(unavailable)?;
        let tip = match crate::client_chain::certified_tip(&client, &self.context).await {
            Ok(tip) => tip,
            Err(error) if crate::client_chain::waiting_for_state(&error) => None,
            Err(error) => return Err(unavailable(error)),
        };
        let now = self.context.current();
        let mut source = self.source.lock().await;
        let refusal = match tip {
            None => ChainNotReady::MissingBlocks.into_status(),
            Some(tip) if !tip.recent(now) => ChainNotReady::StaleTip.into_status(),
            Some(tip) if source.health.record(tip.height, tip.certified_at_ms, now) => {
                source.height = tip.height;
                return Ok((client, tip));
            }
            Some(_) => unavailable("offer source has stopped advancing"),
        };
        source.client = None;
        Err(refusal)
    }

    /// A failed, empty or late read says nothing about the anchor: the source
    /// is dropped and the proposal can be retried. Only a certified block of
    /// another payload at that height refutes it.
    pub(super) async fn certifies(
        &self,
        anchor: hellas_kernel::WorkAnchor,
    ) -> hellas_channel::work::AnchorCertification {
        use hellas_channel::work::AnchorCertification;
        let read = async {
            let chain = self.client().await?;
            chain
                .get_finalized_block(hellas_chain::FinalizedBlockQuery::Height(
                    anchor.height.get(),
                ))
                .await
        };
        let failure = tokio::select! {
            result = read => match result {
                Ok(Some(block)) if block.snapshot.payload.as_ref() == anchor.payload.as_bytes() => return AnchorCertification::Certified,
                Ok(Some(_)) => return AnchorCertification::NotCertified,
                Err(
                    hellas_chain::QueryError::ReadUnavailableTimeout { .. }
                    | hellas_chain::QueryError::ConnectTimeout(_),
                ) => AnchorCertification::TimedOut,
                _ => AnchorCertification::Unavailable,
            },
            () = self.context.sleep(hellas_channel::work::OBSERVATION_MAX_AGE) => AnchorCertification::TimedOut,
        };
        self.forget().await;
        failure
    }

    /// Drops a client whose read failed, so the next offer dials afresh.
    async fn forget(&self) {
        self.source.lock().await.client = None;
    }
}

pub(super) struct OfferAllocator {
    pub channels: Arc<Mutex<MountedChannels>>,
    pub config: WorkRunnerConfig,
    pub chain: Arc<OfferChain>,
    pub authority: hellas_authority::node::NodeCoordinator,
    pub provider: hellas_rpc::ProviderEnrollmentBundle,
    pub settings: tokio::sync::watch::Receiver<WorkSettings>,
    pub registry: OfferRegistry,
    pub adopt: tokio::sync::mpsc::Sender<SetupClock>,
    pub mount: MountedSetup,
}

type OfferCall = (
    RequestOfferRequest,
    TransportContext,
    oneshot::Sender<Result<RequestOfferResponse, WireStatus>>,
);

enum Allocation {
    Reply(RequestOfferResponse),
    Write(Box<Offer>, tokio::sync::mpsc::OwnedPermit<SetupClock>),
}

type Worker = (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), MountError>>,
);

pub(super) struct AutomaticOffers {
    calls: tokio::sync::mpsc::Sender<OfferCall>,
    worker: Mutex<Option<Worker>>,
    registry: OfferRegistry,
}

impl std::fmt::Debug for AutomaticOffers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutomaticOffers").finish_non_exhaustive()
    }
}

impl AutomaticOffers {
    pub fn spawn(allocator: OfferAllocator) -> Self {
        let (calls, mut pending) = tokio::sync::mpsc::channel::<OfferCall>(16);
        let (stop, mut stopped) = oneshot::channel();
        let registry = allocator.registry.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    call = pending.recv() => match call {
                        Some((request, context, reply)) => {
                            // Once accepted, finish durable allocation even if the
                            // RPC caller disconnects. Only this worker allocates.
                            let result = match Box::pin(allocator.request(request, context)).await {
                                Ok(Allocation::Reply(response)) => Ok(response),
                                Ok(Allocation::Write(offer, adoption)) => {
                                    match Box::pin(allocator.write(*offer, adoption)).await {
                                        Ok(_) if allocator.adopt.is_closed() => Err(unavailable("paid observer stopped")),
                                        Ok(offer) => granted(&offer),
                                        Err(error) => {
                                            let _ = reply.send(Err(unavailable(&error)));
                                            return Err(error);
                                        }
                                    }
                                }
                                Err(status) => {
                                    if status.code() == hellas_wire::WireCode::Unavailable {
                                        allocator.chain.forget().await;
                                    }
                                    Err(status)
                                }
                            };
                            let _ = reply.send(result);
                        }
                        None => break,
                    },
                }
            }
            Ok(())
        });
        Self {
            calls,
            worker: Mutex::new(Some((stop, task))),
            registry,
        }
    }

    pub async fn request(
        &self,
        request: RequestOfferRequest,
        context: TransportContext,
    ) -> Result<RequestOfferResponse, WireStatus> {
        let (reply, answer) = oneshot::channel();
        self.calls
            .try_send((request, context, reply))
            .map_err(unavailable)?;
        answer.await.map_err(unavailable)?
    }

    pub async fn stopped(&self) {
        self.calls.closed().await;
    }

    pub async fn shutdown(&self) -> Result<(), MountError> {
        let worker = self.worker.lock().map_err(|_| MountError::Poisoned)?.take();
        let result = match worker {
            Some((stop, task)) => {
                let _ = stop.send(());
                task.await.map_err(MountError::OfferWorker)?
            }
            None => Ok(()),
        };
        self.registry.lock().await.clear();
        result
    }
}

fn invalid() -> WireStatus {
    WireStatus::new(
        hellas_wire::WireCode::InvalidArgument,
        "invalid offer request",
    )
}
fn unavailable(error: impl std::fmt::Display) -> WireStatus {
    WireStatus::new(hellas_wire::WireCode::Unavailable, error.to_string())
}
fn refused(refusal: OfferRefusal) -> Result<Allocation, WireStatus> {
    Ok(Allocation::Reply(RequestOfferResponse {
        outcome: Some(Outcome::Refused(refusal.to_wire().map_err(unavailable)?)),
    }))
}
/// The terms refused by `by`'s limits, logged as this provider reads it.
fn refused_terms(by: Side, refusal: TermsRefusal) -> Result<Allocation, WireStatus> {
    let terms = TermsRefused { by, refusal };
    debug!(refusal = %terms.read_by(Side::B), "offer terms refused");
    refused(OfferRefusal::Terms(terms))
}
fn granted(offer: &SignedPaidOffer) -> Result<RequestOfferResponse, WireStatus> {
    Ok(RequestOfferResponse {
        outcome: Some(Outcome::Granted(OfferGranted {
            offer: offer.encode().map_err(unavailable)?,
        })),
    })
}

fn quote(
    policy: &ProviderChannelPolicy,
    terms: &ChannelTerms,
    observed_height: BlockHeight,
    input_count: usize,
) -> Result<Allocation, WireStatus> {
    let required = terms
        .funding_value(
            Side::A,
            observed_height,
            input_count,
            hellas_chain::domain::KERNEL_FEES,
        )
        .map_err(|_| invalid())?;
    let bytes = hellas_rpc::protocol::value::encode_bounded(
        &policy,
        hellas_authority::model::grant::records::MAX_OFFER_BYTES,
    )
    .map_err(unavailable)?;
    Ok(Allocation::Reply(RequestOfferResponse {
        outcome: Some(Outcome::Quote(Quote {
            provider_channel_policy: bytes,
            channel_terms: hellas_channel::model::work::encode_kernel(terms),
            observed_height: observed_height.get(),
            input_count: u32::try_from(input_count).map_err(|_| invalid())?,
            funding_value: required,
        })),
    }))
}

fn offer_is_live(
    state: &SetupState,
    snapshot: &hellas_chain::WorkChannelSnapshot,
    tip_height: u64,
    min_height: u64,
) -> Result<bool, WireStatus> {
    let height = tip_height.min(snapshot.block().height);
    if height < min_height {
        return Err(ChainNotReady::BehindJournal {
            height,
            required: min_height,
        }
        .into_status());
    }
    let bundle = state
        .bundle()
        .ok_or_else(|| unavailable("offer journal has no proposal"))?;
    let released = state.end().is_some();
    let funding = state.funding_coins();
    let live_funding = snapshot
        .live_funding_of(&funding)
        .ok_or_else(|| unavailable("offer snapshot funding differs"))?;
    Ok(snapshot.edge().is_some()
        || (!released
            && snapshot.block().height < bundle.terms().horizon.get()
            && live_funding == &funding))
}

/// A completed setup stops at its origin. Its channel journal keeps advancing
/// and can have recorded the consumed edge just before a crash.
async fn journal_height(
    channels: &Mutex<MountedChannels>,
    setup: &SetupState,
) -> Result<u64, WireStatus> {
    if let Some(descriptor) = setup.close_descriptor() {
        let channel = channels
            .lock()
            .map_err(|_| MountError::Poisoned)?
            .get(&descriptor.channel().id())
            .map(|(_, mount)| mount.service.clone());
        if let Some(channel) = channel {
            return channel
                .with_state(|state| {
                    let cursor = state.cursor().0;
                    state
                        .edge_consumed()
                        .map_or(cursor, |read| cursor.max(read.height))
                })
                .await
                .map_err(unavailable);
        }
    }
    Ok(setup.observed_height().unwrap_or(0))
}

impl OfferAllocator {
    async fn request(
        &self,
        request: RequestOfferRequest,
        context: TransportContext,
    ) -> Result<Allocation, WireStatus> {
        let peer = context.vouched_peer().ok_or_else(invalid)?.0;
        let exporter = context.open_exporter.ok_or_else(invalid)?;
        let principal: [u8; 33] = request
            .client_principal
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        let key: [u8; 33] = request
            .client_key
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        let signature: [u8; 64] = request
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        if request.funding_coins.len() > MAX_PARTY_INPUTS
            || request.funding_coins.iter().any(|c| c.len() != 32)
        {
            return Err(invalid());
        }
        let coins = request
            .funding_coins
            .iter()
            .map(|c| CoinId::from_bytes(c.as_slice().try_into().expect("checked coin")))
            .collect::<Vec<_>>();
        let client_delegation = CoinDelegation::decode_exact(&request.client_delegation)
            .ok()
            .filter(|delegation| delegation.key() == Some(Key::from_bytes(key)))
            .ok_or_else(invalid)?;
        if coins.iter().collect::<BTreeSet<_>>().len() != coins.len() {
            return Err(invalid());
        }
        hellas_auth::signature::verify_digest_signature(
            &hellas_auth::PublicKey::Secp256k1(key),
            &hellas_auth::Signature::Secp256k1(signature),
            request_digest(
                self.config.network(),
                self.provider.content_id(),
                &request,
                &exporter,
            ),
        )
        .map_err(|_| invalid())?;

        // This worker alone allocates. The observer can retire entries while
        // these reads are in flight.
        let registry: Vec<_> = self.registry.lock().await.values().cloned().collect();
        let current = self.authority.paid_policy().await.map_err(unavailable)?;
        let Some(current) = current else {
            return refused(OfferRefusal::NoPolicy);
        };
        let legacy_fetch =
            hellas_rpc::FetchContract::legacy_in_policy(&current.policy.invocation_policy)
                .map_err(unavailable)?;
        if (!current.enabled || legacy_fetch.is_some()) && registry.is_empty() {
            if let Some(adaptor) = legacy_fetch {
                tracing::warn!(
                    adaptor,
                    current = hellas_fetch::HTTP_ADAPTOR,
                    "declining paid offer: persisted paid policy names a legacy Fetch contract; reissue it before accepting fresh purchases"
                );
            }
            return refused(OfferRefusal::NoPolicy);
        }
        current.policy.check().map_err(unavailable)?;
        if current.policy.offers.channel_lifetime_blocks
            > hellas_chain::domain::MAX_EDGE_LIFETIME_BLOCKS
        {
            return Err(unavailable("offer lifetime exceeds chain maximum"));
        }
        let (chain, tip) = self.chain.recent().await?;
        let mut held = Vec::with_capacity(registry.len());
        let mut open = 0;
        let mut peer_has_unopened_offer = false;
        for service in registry {
            let query = service
                .query()
                .await
                .map_err(unavailable)?
                .ok_or_else(|| unavailable("offer journal has no proposal"))?;
            let snapshot = chain
                .work_channel_snapshot(WorkChannelQuery {
                    edge: query.edge,
                    funding: query.funding,
                })
                .await
                .map_err(unavailable)?
                .ok_or_else(|| unavailable("finalized offer snapshot unavailable"))?;
            let state = service.state().await.map_err(unavailable)?;
            let required = journal_height(&self.channels, &state).await?;
            let previous = self.chain.min_height.fetch_max(required, Ordering::Relaxed);
            if offer_is_live(&state, &snapshot, tip.height, required.max(previous))? {
                let bundle = state
                    .bundle()
                    .ok_or_else(|| unavailable("offer journal has no proposal"))?;
                open += 1;
                let (owner_peer, offer) = state
                    .offer()
                    .ok_or_else(|| unavailable("missing retained offer"))?;
                peer_has_unopened_offer |= *owner_peer == peer && snapshot.edge().is_none();
                let payer = bundle.parties().get(Side::A);
                if payer.owner().to_bytes() == principal || payer.signer().to_bytes() == key {
                    if payer.owner().to_bytes() != principal || payer.signer().to_bytes() != key {
                        return Err(invalid());
                    }
                    let opened = snapshot.edge().is_some();
                    // A disabled policy closes every channel, so it opens none.
                    if !current.enabled && !opened {
                        return refused(OfferRefusal::NoPolicy);
                    }
                    if request.quoted_terms
                        == hellas_channel::model::work::encode_kernel(bundle.terms())
                        && bundle.funding().get(hellas_kernel::Side::A).as_slice() == coins
                    {
                        return granted(offer).map(Allocation::Reply);
                    }
                    // A payer resumes an open channel from its own journal. One
                    // that asks for another has lost that journal and gets a
                    // new offer.
                    if !opened {
                        if request.quoted_terms.is_empty() {
                            return quote(
                                &offer.offer().policy,
                                bundle.terms(),
                                BlockHeight::new(tip.height),
                                bundle.funding().get(hellas_kernel::Side::A).len()
                                    + bundle.funding().get(hellas_kernel::Side::B).len(),
                            );
                        }
                        return Err(invalid());
                    }
                }
                held.push(state);
            }
        }
        // Retained offers above remain resumable under their signed terms
        // while the policy is enabled.
        if !current.enabled || legacy_fetch.is_some() {
            if let Some(adaptor) = legacy_fetch {
                tracing::warn!(
                    adaptor,
                    current = hellas_fetch::HTTP_ADAPTOR,
                    "declining new paid offer: persisted paid policy names a legacy Fetch contract; reissue it before accepting fresh purchases"
                );
            }
            return refused(OfferRefusal::NoPolicy);
        }
        let quoted = if request.quoted_terms.is_empty() {
            if !coins.is_empty() {
                return Err(invalid());
            }
            None
        } else {
            Some(ChannelTerms::decode_exact(&request.quoted_terms).map_err(|_| invalid())?)
        };
        // A vouched peer holds at most one unopened offer, so one peer cannot
        // take every open offer slot and the coins reserved behind them.
        if peer_has_unopened_offer || open >= current.policy.offers.max_open_offers {
            return refused(OfferRefusal::OfferLimit);
        }
        let now = BlockHeight::new(tip.height);
        let offers = &current.policy.offers;
        let latest_h = tip
            .height
            .checked_add(offers.channel_lifetime_blocks)
            .map(BlockHeight::new)
            .ok_or_else(invalid)?;
        let horizon = quoted.map_or(latest_h, |q| q.horizon);
        if horizon <= now {
            return Err(invalid());
        }
        // The signed horizon fixes the height whose block rate priced this offer.
        let quote_height = horizon
            .get()
            .checked_sub(offers.channel_lifetime_blocks)
            .ok_or_else(invalid)?;
        // A source behind the buyer's quote catches up; it does not refuse it.
        if quote_height > tip.height {
            return Err(ChainNotReady::BehindQuote {
                height: tip.height,
                required: quote_height,
            }
            .into_status());
        }
        let network = self.config.network();
        let policy = if let Some(exact) = current.provider_policy(network, None) {
            exact
        } else {
            let rate = crate::client_chain::observed_block_ms_at(
                &chain,
                hellas_chain::FinalizedBlockQuery::Height(quote_height),
            )
            .await
            .map_err(unavailable)?
            .map_err(ChainNotReady::into_status)?;
            current
                .provider_policy(network, Some(rate))
                .ok_or_else(|| unavailable("invalid offer timing"))?
        };
        let expiry = horizon
            .get()
            .checked_add(policy.timing.response.max(policy.timing.evidence))
            .map(BlockHeight::new)
            .ok_or_else(invalid)?;
        let client_node = Key::from_bytes(key);
        let owner = self.authority.owner().await.map_err(unavailable)?;
        let provider_owner = Key::from_bytes(*owner.as_bytes());
        let provider_node = self.config.settlement_key.party_key();
        let make_terms = |a, b| {
            policy.payment_terms(
                Parties::new(
                    PartyKeys::new(Key::from_bytes(principal), client_node, a),
                    PartyKeys::new(provider_owner, provider_node, b),
                ),
                horizon,
                [offers.a, offers.b],
                offers.fee_payer,
            )
        };
        let preliminary = make_terms(CoinDelegation::None, CoinDelegation::None);
        preliminary.validate(now).map_err(|_| invalid())?;
        let a_count = if quoted.is_some() {
            coins.len()
        } else {
            usize::from(
                preliminary
                    .funding_value(Side::A, now, 2, hellas_chain::domain::KERNEL_FEES)
                    .map_err(|_| invalid())?
                    != 0,
            )
        };
        let b_required = preliminary
            .funding_value(Side::B, now, a_count + 1, hellas_chain::domain::KERNEL_FEES)
            .map_err(|_| invalid())?;
        let mut provider_coins = Vec::new();
        let mut provider_delegation = CoinDelegation::None;
        if b_required > 0 {
            let reserved: BTreeSet<_> = held
                .iter()
                .flat_map(SetupState::funding_coins)
                .chain(coins.iter().copied())
                .collect();
            let mut after = None;
            for _ in 0..crate::coin_owner::MAX_FUNDING_PAGES {
                let page = chain
                    .get_holdings(provider_node.into(), after)
                    .await
                    .map_err(unavailable)?
                    .ok_or_else(|| unavailable("provider holdings unavailable"))?;
                let selected =
                    page.delegated_coins(provider_node.into())
                        .into_iter()
                        .find(|(id, coin)| {
                            let d = coin.delegation;
                            coin.owner == provider_owner.into()
                                && coin.value == b_required
                                && !reserved.contains(id)
                                && (offers.b.deposit == 0
                                    || d.scope()
                                        .is_some_and(|scope| scope.admits(&offers.b, now, expiry)))
                                && quoted.is_none_or(|q| {
                                    !offers.redelegate_payout
                                        || q.parties.get(Side::B).payout_delegation() == d
                                })
                        });
                if let Some((id, coin)) = selected {
                    provider_coins.push(id);
                    if offers.redelegate_payout {
                        provider_delegation = coin.delegation;
                    }
                    break;
                }
                after = page.next_holdings();
                if after.is_none() {
                    break;
                }
            }
            if provider_coins.is_empty() {
                return refused(OfferRefusal::NoFundingAvailable {
                    required: b_required,
                });
            }
        }
        let input_count = a_count + provider_coins.len();
        let required = preliminary
            .funding_value(Side::A, now, input_count, hellas_chain::domain::KERNEL_FEES)
            .map_err(|_| invalid())?;
        // The client's owner, not this policy, scopes the client's funding.
        let a = if required == 0 {
            CoinDelegation::None
        } else {
            client_delegation
        };
        if offers.a.deposit > 0
            && let Err(refusal) = check_scope(a.scope().as_ref(), &offers.a, now, expiry)
        {
            return refused_terms(Side::A, refusal);
        }
        let terms = make_terms(a, provider_delegation);
        let acceptance = current.policy.acceptance(&policy.timing, b_required);
        match acceptance.check(Offered {
            terms: &terms,
            own: Side::B,
            now,
            block_ms: tip.rate.map(|rate| rate.planning_ms),
            own_funding: b_required,
            price: policy.fixed_price,
        }) {
            Ok(_) => {}
            Err(AcceptanceError::ChainNotReady(reason)) => return Err(reason.into_status()),
            Err(AcceptanceError::Refused(refusal)) => return refused_terms(Side::B, refusal),
        }
        if let Some(quoted) = quoted {
            if quoted != terms {
                return Err(invalid());
            }
        } else {
            return quote(&policy, &terms, now, input_count);
        }
        if !coins.is_empty() {
            let funding = chain
                .get_objects(
                    coins
                        .iter()
                        .copied()
                        .map(hellas_chain::domain::ObjectKey::Coin)
                        .collect(),
                )
                .await
                .map_err(unavailable)?
                .ok_or_else(|| unavailable("client funding unavailable"))?;
            let mut total = 0u64;
            for id in &coins {
                let Some(coin) = funding.coin(*id).map_err(WireStatus::from)? else {
                    return refused(OfferRefusal::NeedsFunding { required });
                };
                if coin.owner != Key::from_bytes(principal).into() || coin.delegation != a {
                    return refused(OfferRefusal::NeedsFunding { required });
                }
                total = total.checked_add(coin.value).ok_or_else(invalid)?;
            }
            if total != required {
                return refused(OfferRefusal::NeedsFunding { required });
            }
        } else if required != 0 {
            return refused(OfferRefusal::NeedsFunding { required });
        }
        let allocation = Funding::new(
            crate::work_config::coin_list(&coins).ok_or_else(invalid)?,
            crate::work_config::coin_list(&provider_coins).ok_or_else(invalid)?,
        );
        let proposal =
            ChannelSetup::offer(self.config.network(), allocation, terms).map_err(unavailable)?;
        let adoption = self
            .adopt
            .clone()
            .try_reserve_owned()
            .map_err(unavailable)?;
        self.authority
            .check_provider(&self.provider)
            .await
            .map_err(unavailable)?;
        let offer = Offer::plan(
            ProvisionOptions {
                proposal,
                journal_root: self.config.journal_root(),
                policy,
                peer,
                settlement_key: self.config.settlement_key.clone(),
                provider: self.provider.clone(),
                addresses: self.settings.borrow().addresses.clone(),
            },
            &held,
        )
        .map_err(unavailable)?;
        Ok(Allocation::Write(Box::new(offer), adoption))
    }

    // Once the journal write begins, recovery must account for this reservation
    // before any other request can be served.
    async fn write(
        &self,
        offer: Offer,
        adoption: tokio::sync::mpsc::OwnedPermit<SetupClock>,
    ) -> Result<SignedPaidOffer, MountError> {
        let (store, signed) = offer
            .journal()
            .await
            .map_err(|error| MountError::OfferAllocation(Box::new(error)))?;
        let (clock, service, _) = WorkRunner::adopt_setup(&self.config, store, &self.mount)
            .map_err(|error| MountError::OfferAllocation(Box::new(error)))?;
        self.registry.lock().await.insert(clock.setup_id, service);
        adoption.send(clock);
        Ok(signed)
    }
}

#[derive(Clone)]
struct ProvisionOptions {
    proposal: ChannelSetup,
    journal_root: StoreLocation,
    policy: ProviderChannelPolicy,
    peer: [u8; 32],
    settlement_key: Secp256k1Signer,
    provider: hellas_rpc::ProviderEnrollmentBundle,
    addresses: Vec<String>,
}

/// A planned offer held until its setup journal records it.
struct Offer {
    journal_root: StoreLocation,
    peer: [u8; 32],
    signed: SignedPaidOffer,
}

impl Offer {
    fn plan(options: ProvisionOptions, held: &[SetupState]) -> Result<Self> {
        let proposal = options.proposal;
        for state in held {
            if state.setup_id() == proposal.setup_id() {
                return Err(ProvisionError::SetupCollision(proposal.setup_id()));
            }
            let reserved = state.funding_coins();
            if let Some(coin) = proposal
                .funding()
                .get(hellas_kernel::Side::A)
                .iter()
                .chain(proposal.funding().get(hellas_kernel::Side::B).iter())
                .find(|coin| reserved.contains(coin))
            {
                return Err(ProvisionError::ReservedCoin {
                    coin: *coin,
                    setup_id: state.setup_id(),
                });
            }
        }
        let offer = SignedPaidOffer::sign(
            hellas_channel::model::offer::PaidOffer {
                provider: options.provider,
                proposal,
                policy: options.policy,
                addresses: options.addresses,
            },
            &options.settlement_key,
        )?;
        Ok(Self {
            journal_root: options.journal_root,
            peer: options.peer,
            signed: offer,
        })
    }

    async fn journal(self) -> Result<(SetupStore, SignedPaidOffer)> {
        let Self {
            journal_root,
            peer,
            signed: offer,
        } = self;
        let setup_id = offer.offer().proposal.setup_id();
        let network = offer.offer().proposal.network();
        {
            let mut store = open_provider_journal(&journal_root, network, setup_id).await?;
            let written = store
                .commit(
                    SetupRecord::Offer {
                        peer,
                        offer: Box::new(offer),
                    },
                    &Secp256k1Verifier::new(),
                )
                .await
                .map(|_| ());
            store.close().await;
            written?;
        }

        // Reopen with the same replay and signature checks used at startup.
        let reopened = open_provider_journal(&journal_root, network, setup_id).await?;
        let state = reopened.state();
        if state.revision() != Some(1) {
            return Err(ProvisionError::JournalReplay {
                root: journal_root.into_path_buf(),
                revision: state.revision(),
            });
        }
        let offer = state
            .offer()
            .map(|(_, offer)| offer.clone())
            .ok_or(ProvisionError::MissingProposal(setup_id))?;
        Ok((reopened, offer))
    }
}

async fn open_provider_journal(
    root: &StoreLocation,
    network: NetworkId,
    setup_id: SetupId,
) -> Result<SetupStore> {
    SetupStore::open(root, network, setup_id, Side::B, &Secp256k1Verifier::new())
        .await
        .map_err(|source| ProvisionError::Journal {
            root: root.to_path_buf(),
            source,
        })
}

#[derive(Debug, thiserror::Error)]
enum ProvisionError {
    #[error(transparent)]
    Store(#[from] hellas_channel::work_store::WorkStoreError),
    #[error(transparent)]
    Offer(#[from] hellas_channel::model::offer::PaidOfferError),
    #[error("provider setup {} has no retained revision", hex::encode(.0.to_bytes()))]
    MissingProposal(SetupId),
    #[error("candidate setup {} collides with an existing provider offer", hex::encode(.0.to_bytes()))]
    SetupCollision(SetupId),
    #[error("payment coin {} is reserved by setup {}", hex::encode(coin.to_bytes()), hex::encode(setup_id.to_bytes()))]
    ReservedCoin { coin: CoinId, setup_id: SetupId },
    #[error("journal under {} replays as revision {revision:?}, not the offered proposal", root.display())]
    JournalReplay { root: PathBuf, revision: Option<u8> },
    #[error("work journal under {}: {source}", root.display())]
    Journal {
        root: PathBuf,
        source: hellas_channel::work_store::WorkStoreError,
    },
}

#[cfg(test)]
mod tests;
