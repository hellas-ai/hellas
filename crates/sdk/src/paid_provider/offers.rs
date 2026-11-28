use hellas_private::StoreLocation;
use std::path::PathBuf;

type Result<T, E = ProvisionError> = std::result::Result<T, E>;
use hellas_chain::client::RemoteLightClient;
use hellas_channel::model::bundle::WorkChannelSetupBundleV3;
use hellas_channel::model::setup::ProviderChannelPolicy;
use hellas_channel::work_store::{Role, SetupStore};
use hellas_channel::work_store::{SetupRecord, SetupState};
use hellas_kernel::{BlockHeight, Funding, Parties, PartyKeys};

use super::*;
use hellas_chain::LightClient as _;
use hellas_channel::model::offer::{SignedPaidOffer, request_digest};
use hellas_kernel::{CoinId, Key, MAX_PARTY_INPUTS};
use hellas_rpc::pb::work::{
    OfferGranted, OfferRefusalCode, OfferRefused, PaymentEdgeValues, Quote, RequestOfferRequest,
    RequestOfferResponse, request_offer_response::Outcome,
};
use std::collections::BTreeSet;

/// The chain an offer allocator reads: dialled when first needed and kept
/// while it answers.
pub(super) struct OfferChain {
    client: tokio::sync::Mutex<(
        tokio::sync::watch::Receiver<WorkSettings>,
        Option<RemoteLightClient>,
    )>,
}

impl OfferChain {
    pub(super) fn new(settings: tokio::sync::watch::Receiver<WorkSettings>) -> Self {
        Self {
            client: tokio::sync::Mutex::new((settings, None)),
        }
    }

    async fn client(&self) -> Result<RemoteLightClient, hellas_chain::QueryError> {
        let mut held = self.client.lock().await;
        if held.0.has_changed().unwrap_or(false) {
            held.1 = None;
        }
        let config = held.0.borrow_and_update().chain.clone();
        if let Some(client) = held.1.as_ref() {
            return Ok(client.clone());
        }
        let client = crate::client_chain::connect_at(
            &config,
            hellas_channel::work::ObservationTiming::BEFORE_OFFER.max_age,
            0,
        )
        .await?;
        held.1 = Some(client.clone());
        Ok(client)
    }

    pub(super) async fn certifies(&self, anchor: hellas_kernel::WorkAnchor) -> bool {
        let Ok(chain) = self.client().await else {
            return false;
        };
        chain
            .get_finalized_block(hellas_chain::FinalizedBlockQuery::Height(
                anchor.height.get(),
            ))
            .await
            .is_ok_and(|block| {
                block.is_some_and(|block| {
                    block.snapshot.payload.as_ref() == anchor.payload.as_bytes()
                })
            })
    }

    /// Drops a client whose read failed, so the next offer dials afresh.
    async fn forget(&self) {
        self.client.lock().await.1.take();
    }
}

pub(super) struct OfferAllocator {
    pub needs_restart: std::sync::atomic::AtomicBool,
    pub config: WorkRunnerConfig,
    pub chain: Arc<OfferChain>,
    pub authority: hellas_authority::node::NodeCoordinator,
    pub provider: hellas_rpc::ProviderEnrollmentBundle,
    pub settings: tokio::sync::watch::Receiver<WorkSettings>,
    pub registry: Arc<tokio::sync::Mutex<BTreeMap<SetupId, SetupService>>>,
    pub adopt: tokio::sync::mpsc::Sender<SetupClock>,
    pub mount: MountedSetup,
}

type OfferCall = (
    RequestOfferRequest,
    TransportContext,
    oneshot::Sender<Result<RequestOfferResponse, WireStatus>>,
);

pub(super) struct AutomaticOffers {
    calls: tokio::sync::mpsc::Sender<OfferCall>,
    worker: Mutex<Option<(oneshot::Sender<()>, tokio::task::JoinHandle<()>)>>,
    registry: Arc<tokio::sync::Mutex<BTreeMap<SetupId, SetupService>>>,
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
                            let result = Box::pin(allocator.request(request, context, &allocator.mount)).await;
                            if result.is_err() {
                                allocator.chain.forget().await;
                            }
                            let _ = reply.send(result);
                        }
                        None => break,
                    },
                }
            }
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

    pub async fn shutdown(&self) -> Result<(), MountError> {
        let worker = self.worker.lock().map_err(|_| MountError::Poisoned)?.take();
        if let Some((stop, task)) = worker {
            let _ = stop.send(());
            task.await.map_err(MountError::OfferWorker)?;
        }
        self.registry.lock().await.clear();
        Ok(())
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
fn refused(code: OfferRefusalCode, required: u64) -> RequestOfferResponse {
    RequestOfferResponse {
        outcome: Some(Outcome::Refused(OfferRefused {
            code: code as i32,
            required,
        })),
    }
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
    omission_bond: u64,
) -> Result<RequestOfferResponse, WireStatus> {
    let values = policy.expected_payment_values;
    let required = values
        .value()
        .checked_add(values.reserve())
        .ok_or_else(invalid)?;
    let fees = values.close_fees();
    let bytes = hellas_rpc::protocol::value::encode_bounded(
        &policy,
        hellas_authority::model::grant::records::MAX_OFFER_BYTES,
    )
    .map_err(unavailable)?;
    Ok(RequestOfferResponse {
        outcome: Some(Outcome::Quote(Quote {
            provider_channel_policy: bytes,
            required: Some(PaymentEdgeValues {
                value: values.value(),
                reserve: values.reserve(),
                base_fee: fees.base(),
                slot_fee: fees.slot(),
                proof_fee: fees.proof(),
                lifetime_fee: fees.lifetime(),
            }),
            omission_bond,
            funding_value: required,
        })),
    })
}

fn offer_is_live(
    state: &SetupState,
    snapshot: &hellas_chain::WorkChannelSnapshot,
) -> Result<bool, WireStatus> {
    let bundle = state
        .bundle()
        .ok_or_else(|| unavailable("offer journal has no proposal"))?;
    let released = matches!(
        state.end(),
        Some(
            hellas_channel::work_store::SetupEnd::Complete
                | hellas_channel::work_store::SetupEnd::Aborted(
                    hellas_channel::work_store::SetupAbort::BondReclaimed
                )
        )
    );
    let funding = state.funding_coins();
    let live_funding = snapshot
        .live_funding_of(&funding)
        .ok_or_else(|| unavailable("offer snapshot funding differs"))?;
    Ok(snapshot.bond().is_some()
        || snapshot.payment().is_some()
        // An unobserved setup can outlive settlement. Without either edge, its
        // old Opens are possible only while every original input is unspent.
        || (!released
            && snapshot.block().height < bundle.admission_horizon().get()
            && live_funding == &funding))
}

impl OfferAllocator {
    pub async fn request(
        &self,
        request: RequestOfferRequest,
        context: TransportContext,
        mount: &MountedSetup,
    ) -> Result<RequestOfferResponse, WireStatus> {
        if self
            .needs_restart
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(unavailable("offer allocation requires journal recovery"));
        }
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

        // Serialize policy selection, reservation and adoption. A runner tick can
        // advance a journal while this lock prevents a second allocation.
        let mut registry = self.registry.lock().await;
        let current = self.authority.paid_policy().await.map_err(unavailable)?;
        let Some(current) = current else {
            return Ok(refused(OfferRefusalCode::NoPolicy, 0));
        };
        if !current.enabled && registry.is_empty() {
            return Ok(refused(OfferRefusalCode::NoPolicy, 0));
        }
        current.policy.check().map_err(unavailable)?;
        if current.policy.offers.channel_lifetime_blocks
            > hellas_chain::domain::MAX_EDGE_LIFETIME_BLOCKS
        {
            return Err(unavailable("offer lifetime exceeds chain maximum"));
        }
        let policy = current.provider_policy(self.config.network());
        let values = policy.expected_payment_values;
        // The node's consensus fee schedule is fixed. Reject terms that could
        // quote a capacity the finalized Open cannot produce.
        if values.close_fees() != hellas_chain::domain::KERNEL_FEES || values.reserve() != 0 {
            return Err(unavailable("paid policy differs from chain fees"));
        }
        let required = values
            .value()
            .checked_add(values.reserve())
            .ok_or_else(invalid)?;
        if coins.is_empty() && registry.is_empty() {
            return quote(&policy, current.policy.offers.omission_bond);
        }
        let chain = self.chain.client().await.map_err(unavailable)?;
        let tip = chain
            .get_latest_block()
            .await
            .map_err(unavailable)?
            .ok_or_else(|| unavailable("no finalized state"))?;
        let mut held = Vec::with_capacity(registry.len());
        let mut open = 0;
        for service in registry.values() {
            let state = service.state().await.map_err(unavailable)?;
            let bundle = state
                .bundle()
                .ok_or_else(|| unavailable("offer journal has no proposal"))?;
            let snapshot = chain
                .work_channel_snapshot(WorkChannelQuery {
                    bond_edge: bundle.bond_edge(),
                    payment_edge: bundle.payment_edge(),
                    funding: state.funding_coins(),
                })
                .await
                .map_err(unavailable)?
                .ok_or_else(|| unavailable("finalized offer snapshot unavailable"))?;
            let live = offer_is_live(&state, &snapshot)?;
            if live {
                open += 1;
                let taker = bundle.client();
                if taker.owner().to_bytes() == principal || taker.signer().to_bytes() == key {
                    if taker.owner().to_bytes() != principal || taker.signer().to_bytes() != key {
                        return Err(invalid());
                    }
                    // A settled payment may still have slashable stake.
                    if state
                        .origin()
                        .is_some_and(|origin| snapshot.block().height >= origin.height)
                        && snapshot.payment().is_none()
                    {
                        return Ok(refused(OfferRefusalCode::NoStakeAvailable, 0));
                    }
                    // Payment has already consumed its funding on resume. Returning
                    // the original offer neither allocates stake nor changes its peer.
                    let (_, offer) = state
                        .offer()
                        .ok_or_else(|| unavailable("missing retained offer"))?;
                    if coins.is_empty() {
                        return quote(&offer.offer().policy, offer.offer().omission_bond);
                    }
                    return granted(offer);
                }
                held.push(state);
            }
        }
        // Retained offers above remain resumable under their signed terms.
        // Disabling the policy only stops new quotes and stake allocations.
        if !current.enabled {
            return Ok(refused(OfferRefusalCode::NoPolicy, 0));
        }
        if coins.is_empty() {
            return quote(&policy, current.policy.offers.omission_bond);
        }
        // The request names at most four funding inputs. Verify those exact
        // objects together at one current root instead of listing an owner.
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
        let mut total = 0_u64;
        for coin in &coins {
            let Some(state) = funding.coin(*coin).map_err(WireStatus::from)? else {
                return Ok(refused(OfferRefusalCode::NeedsFunding, required));
            };
            if state.owner != Key::from_bytes(principal).into()
                || state.delegate() != Some(Key::from_bytes(key).into())
            {
                return Ok(refused(OfferRefusalCode::NeedsFunding, required));
            }
            total = total.checked_add(state.value).ok_or_else(invalid)?;
        }
        if total != required {
            return Ok(refused(OfferRefusalCode::NeedsFunding, required));
        }
        if open >= current.policy.offers.max_open_offers {
            return Ok(refused(OfferRefusalCode::OfferLimit, 0));
        }
        let horizon = tip
            .height
            .checked_add(current.policy.offers.channel_lifetime_blocks)
            .map(BlockHeight::new)
            .ok_or_else(invalid)?;
        let stake = if let Some(policy) = current.policy.offers.stake {
            let cutoff = horizon
                .get()
                .checked_add(policy.evidence_blocks)
                .map(BlockHeight::new)
                .ok_or_else(invalid)?;
            let owner = self.authority.owner().await.map_err(unavailable)?;
            let operator = self.config.settlement_key.party_key();
            let reserved: BTreeSet<_> = held
                .iter()
                .flat_map(SetupState::funding_coins)
                .chain(coins.iter().copied())
                .collect();
            let mut after = None;
            let eligible = loop {
                let page = chain
                    .get_holdings(operator.into(), after)
                    .await
                    .map_err(unavailable)?
                    .ok_or_else(|| unavailable("delegated stake unavailable"))?;
                let coin =
                    page.delegated_coins(operator.into())
                        .into_iter()
                        .find_map(|(id, coin)| {
                            let scope = coin.delegation.scope()?;
                            (coin.owner == Key::from_bytes(*owner.as_bytes()).into()
                                && !reserved.contains(&id)
                                && coin.value > 0
                                && coin.value <= policy.max_stake_per_client
                                && scope.covers(current.policy.fixed_price, cutoff))
                            .then_some(StakeCoin {
                                id,
                                value: coin.value,
                                scope,
                                evidence_blocks: policy.evidence_blocks,
                            })
                        });
                after = page.next_holdings();
                if coin.is_some() || after.is_none() {
                    break coin;
                }
            };
            let Some(eligible) = eligible else {
                return Ok(refused(OfferRefusalCode::NoStakeAvailable, 0));
            };
            Some(eligible)
        } else {
            None
        };
        let adoption = self.adopt.try_reserve().map_err(unavailable)?;
        let addresses = self.settings.borrow().addresses.clone();
        let provisioned = provision_offer(
            ProvisionOptions {
                network: self.config.network(),
                stake,
                journal_root: self.config.journal_root(),
                policy,
                omission_bond: current.policy.offers.omission_bond,
                peer,
                payment_funding: hellas_kernel::Funding::new(
                    crate::work_config::coin_list(&coins).ok_or_else(invalid)?,
                    hellas_kernel::List::empty(CoinId::from_bytes([0; 32])),
                ),
                settlement_key: self.config.settlement_key.clone(),
                provider: self.provider.clone(),
                addresses,
                client_principal: hellas_auth::authority::PrincipalId::from_public_key(
                    hellas_auth::PublicKey::P256(principal),
                )
                .map_err(|_| invalid())?,
                client_node: Key::from_bytes(key),
                redelegate_payout: current.policy.offers.redelegate_payout,
                horizon,
            },
            &self.authority,
            &held,
            &self.needs_restart,
        )
        .await
        .map_err(unavailable)?;
        let store = SetupStore::open(
            &self.config.journal_root(),
            self.config.network(),
            provisioned.setup_id,
            Role::Provider,
            &Secp256k1Verifier::new(),
        )
        .await
        .map_err(unavailable)?;
        let (clock, service, _) =
            WorkRunner::adopt_setup(&self.config, store, mount).map_err(unavailable)?;
        registry.insert(provisioned.setup_id, service);
        adoption.send(clock);
        if self.adopt.is_closed() {
            return Err(unavailable("paid observer stopped"));
        }
        self.needs_restart
            .store(false, std::sync::atomic::Ordering::Release);
        granted(&provisioned.offer)
    }
}

#[derive(Clone, Copy)]
struct StakeCoin {
    id: CoinId,
    value: u64,
    scope: hellas_kernel::LeaseScope,
    evidence_blocks: u64,
}

#[derive(Clone)]
struct ProvisionOptions {
    stake: Option<StakeCoin>,
    network: NetworkId,
    journal_root: StoreLocation,
    policy: ProviderChannelPolicy,
    omission_bond: u64,
    payment_funding: Funding,
    peer: [u8; 32],
    settlement_key: Secp256k1Signer,
    provider: hellas_rpc::ProviderEnrollmentBundle,
    addresses: Vec<String>,
    client_principal: hellas_auth::authority::PrincipalId,
    client_node: Key,
    redelegate_payout: bool,
    horizon: BlockHeight,
}

async fn provision_offer(
    options: ProvisionOptions,
    authority: &hellas_authority::node::NodeCoordinator,
    held: &[SetupState],
    write_started: &std::sync::atomic::AtomicBool,
) -> Result<Provisioned> {
    authority.check_provider(&options.provider).await?;
    let offer = Offer::plan(options, authority.owner().await?, held)?;
    offer.journal(write_started).await
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Provisioned {
    setup_id: SetupId,
    offer: SignedPaidOffer,
}

/// A planned offer held until its setup journal records it.
struct Offer {
    options: ProvisionOptions,
    proposal: WorkChannelSetupBundleV3,
}

impl Offer {
    fn plan(
        options: ProvisionOptions,
        owner: hellas_auth::authority::PrincipalId,
        held: &[SetupState],
    ) -> Result<Self> {
        let provider = options.settlement_key.party_key();
        let parties = Parties::new(
            PartyKeys::new(
                Key::from_bytes(*options.client_principal.as_bytes()),
                options.client_node,
                Some(options.client_node),
            ),
            PartyKeys::new(
                Key::from_bytes(*owner.as_bytes()),
                provider,
                options.redelegate_payout.then_some(provider),
            ),
        );
        let proposal = if let Some(StakeCoin {
            id,
            value,
            scope,
            evidence_blocks,
        }) = options.stake
        {
            use hellas_kernel::{List, Payout, Terms, Tx, WorkSlashRoute, WorkStakeBondTerms};
            let owner = parties.taker().owner();
            // The node may reserve a scoped owner coin. Only the owner could
            // authorize an external slash award.
            let returned = Payout::lease_delegated(owner, provider, scope, value);
            let bond = WorkStakeBondTerms {
                parties: Parties::new(parties.taker(), parties.maker()),
                timeout: options.horizon,
                timeout_outputs: List::take([returned; hellas_kernel::MAX_EDGE_OUTPUTS], 1),
                max_job_price: options.policy.fixed_price,
                slash_route: WorkSlashRoute {
                    client_award: None,
                    remainder: Payout::delegated(owner, Some(provider), value),
                },
            };
            let funding = Funding::new(List::take([id; MAX_PARTY_INPUTS], 1), List::empty(id));
            let hash = Tx::open_hash(
                options.network,
                &funding,
                &Terms::work_stake_bond(bond.clone()),
            );
            let auth = hellas_kernel::PartyAuth::signer(options.settlement_key.sign(hash));
            WorkChannelSetupBundleV3::propose_bond(
                options.network,
                funding,
                bond,
                evidence_blocks,
                auth,
            )
            .map_err(hellas_channel::model::offer::PaidOfferError::from)?
        } else {
            let nonce = Digest::hash(&hellas_channel::model::work::encode_kernel(
                &options.payment_funding,
            ));
            WorkChannelSetupBundleV3::propose_unbonded(
                options.network,
                parties,
                options.horizon,
                nonce,
            )
        };
        for state in held {
            if state.setup_id() == proposal.setup_id() {
                return Err(ProvisionError::SetupCollision(proposal.setup_id()));
            }
            let reserved = state.funding_coins();
            if let Some(coin) = options
                .payment_funding
                .maker()
                .iter()
                .find(|coin| reserved.contains(coin))
            {
                return Err(ProvisionError::ReservedCoin {
                    coin: *coin,
                    setup_id: state.setup_id(),
                });
            }
        }
        Ok(Self { options, proposal })
    }

    async fn journal(self, write_started: &std::sync::atomic::AtomicBool) -> Result<Provisioned> {
        let Self { options, proposal } = self;
        let setup_id = proposal.setup_id();
        let network = options.network;
        let journal_root = options.journal_root;
        let peer = options.peer;
        let offer = SignedPaidOffer::sign(
            hellas_channel::model::offer::PaidOffer {
                provider: options.provider,
                stake: hellas_channel::model::offer::OfferedStake::from_proposal(&proposal)?,
                proposal,
                policy: options.policy,
                omission_bond: options.omission_bond,
                payment_funding: options.payment_funding,
                addresses: options.addresses,
            },
            &options.settlement_key,
        )?;
        // A failed open, append or replay can leave a committed reservation.
        // Preflight reads and signatures above this boundary cannot do so.
        write_started.store(true, std::sync::atomic::Ordering::Release);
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
        let state = reopened.into_state().await;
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
        Ok(Provisioned { setup_id, offer })
    }
}

async fn open_provider_journal(
    root: &StoreLocation,
    network: NetworkId,
    setup_id: SetupId,
) -> Result<SetupStore> {
    SetupStore::open(
        root,
        network,
        setup_id,
        Role::Provider,
        &Secp256k1Verifier::new(),
    )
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
    Authority(#[from] hellas_authority::work_store::grant::NodeStoreError),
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
    #[error(transparent)]
    Setup(#[from] hellas_channel::work_handshake::SetupExchangeError),
    #[error(transparent)]
    Query(#[from] hellas_chain::QueryError),
    #[error(transparent)]
    Config(#[from] crate::work_config::WorkConfigError),
    #[error(transparent)]
    BlockSource(#[from] hellas_channel::work_close::BlockSourceError),
}

#[cfg(test)]
mod tests;
