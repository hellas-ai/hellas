//! Settle retained funding and recover exact certified returns without funding
//! or connecting to a provider. Evidence recovery alone never submits a transaction.
use super::*;
use hellas_auth::{Digest, authority::PrincipalId};
use hellas_channel::work::ClientChannel;
use hellas_channel::work_store::{ChannelStore, SetupEnd, SetupState};
use hellas_kernel::{Key, NetworkId};
use hellas_private::StoreLocation;

/// The certified read of one client channel a close step decides from.
// Proof reads are also reached from deeply nested gateway request futures.
pub(super) fn channel_read<'a>(
    chain: &'a impl hellas_chain::FinalizedWorkView,
    channel: &hellas_channel::model::work::PaidChannel,
) -> futures::future::BoxFuture<'a, Result<hellas_chain::WorkChannelSnapshot>> {
    let query = WorkChannelQuery {
        edge: channel.edge(),
        funding: Default::default(),
    };
    Box::pin(async move {
        Ok(chain
            .work_channel_snapshot(query)
            .await?
            .ok_or(hellas_chain::QueryError::NotYetApplied)?
            .into_inner())
    })
}

/// One wake of a consumed edge's close recovery, as every watcher takes it.
/// The walk runs until the watcher's `deadline`, over `history_source` once
/// one is chosen and the watcher's own source until then. When the source in use
/// lacks the next block or fails, every configured validator is asked for
/// it in turn: the first that has it carries the walk on, and if all of
/// them answer that they no longer retain it, the read carries an
/// unverifiable close. `validators` is `None` for a watcher that has no
/// source but `chain`. Returns whether the read can now be applied.
///
/// Errors: [`CloseHistoryError::Inconsistent`] only for the watcher's own
/// source, and [`CloseHistoryError::Source`] when no validator could be asked.
#[expect(clippy::too_many_arguments, reason = "every watcher's one wake")]
pub(crate) async fn recover_close(
    snapshot: &mut hellas_chain::WorkChannelSnapshot,
    consumed: &hellas_channel::work_store::EdgeConsumed,
    history: &mut Option<hellas_chain::work_view::CloseHistory>,
    chain: &impl hellas_chain::work_view::ChannelHistory,
    history_source: &mut Option<RemoteLightClient>,
    validators: Option<&WorkConfig>,
    context: &commonware_runtime::tokio::Context,
    deadline: std::time::SystemTime,
) -> std::result::Result<bool, hellas_chain::work_view::CloseHistoryError> {
    use hellas_chain::work_view::{CloseHistoryError, CloseRecovery};
    let step = match history_source.as_ref() {
        Some(source) => {
            snapshot
                .recover_close(consumed, history, source, context, deadline)
                .await
        }
        None => {
            snapshot
                .recover_close(consumed, history, chain, context, deadline)
                .await
        }
    };
    match step {
        Ok(CloseRecovery::Recovered) => return Ok(true),
        Ok(CloseRecovery::Walking) => return Ok(false),
        Ok(CloseRecovery::Pruned { .. }) | Err(CloseHistoryError::Source(_)) => {}
        Err(error @ CloseHistoryError::Inconsistent(_)) => {
            if history_source.take().is_none() {
                return Err(error);
            }
            return Ok(false);
        }
    }
    let height = history
        .as_ref()
        .map(hellas_chain::work_view::CloseHistory::height)
        .unwrap_or(consumed.height);
    let retained = match validators {
        Some(config) => crate::client_chain::history_source(config, context, height).await,
        None => Ok(None),
    };
    match retained {
        Ok(Some(source)) => {
            *history_source = Some(source);
            Ok(false)
        }
        Ok(None) => {
            snapshot.close_unverifiable(history);
            Ok(true)
        }
        Err(error) => {
            *history_source = None;
            Err(error.into())
        }
    }
}

/// Drives one client close to finality.
///
/// The loop is shared by the live session and offline settlement because the
/// two failures it must survive are the same: a start that was not included
/// before its window closed must be replaced, and a source or sink that
/// refuses one attempt must not end the wait. `advance_close` applies each
/// read, resubmits the retained start and, once a contest is answered or its
/// window has shut, offers the adjudicated close; `prepare_close` returns the
/// retained start while it can still land and signs a replacement once it
/// cannot, and a fresh start is handed to the chain as soon as it is signed:
/// its inclusion window is counted in blocks from the read it was signed at.
/// A failed read triggers redial. A source that stops advancing must be
/// replaced by one with a later certified height. The health poll also
/// wakes when the subscribed source stops emitting blocks. A consumed edge's
/// Close is recovered a wake at a time, as [`recover_close`] describes.
pub(super) async fn settle_close<C>(
    client: &mut C,
    config: &WorkConfig,
    context: &commonware_runtime::tokio::Context,
) -> Result<()>
where
    C: ClientChannel + Send,
{
    // A verified close outlives the validators' retained history. The caller
    // can read the receipt and repair wallet discharge entirely from disk.
    if client.client().await?.state().settlement().is_some() {
        return Ok(());
    }
    let mut source_config = config.clone();
    let mut source = None;
    let mut reconnect_height = None;
    let mut health = SourceHealth::default();
    let mut history: Option<hellas_chain::work_view::CloseHistory> = None;
    let mut history_source = None;
    loop {
        let Some((chain, blocks)) = source.as_mut() else {
            let floor = health
                .reconnect_floor(client.client().await?.state().cursor().0)
                .max(reconnect_height.unwrap_or_default());
            let deadline = context.current() + OBSERVATION_MAX_AGE;
            match crate::client_chain::connect_at(&source_config, context, deadline, floor).await {
                Ok(remote) => {
                    let blocks = remote.watch_finalized();
                    source = Some((WorkBlocks::new(remote).with_min_height(floor), blocks));
                }
                // Keep the initial connection bounded. Once a close is in
                // progress, rotate through transient failures until finality.
                Err(error) if reconnect_height.is_none() => return Err(error.into()),
                Err(error @ hellas_chain::QueryError::Remote(_)) => return Err(error.into()),
                Err(error) => {
                    tracing::debug!(%error, "paid settlement is waiting for a chain source");
                    source_config.chain.rotate_validators();
                }
            }
            continue;
        };
        match close_step(
            client,
            chain,
            &mut health,
            (&mut history, &mut history_source),
            config,
            context,
        )
        .await
        {
            Ok(true) => return Ok(()),
            Ok(false) => {
                let poll = if history.is_some() {
                    OBSERVATION_SETUP_POLL
                } else {
                    OBSERVATION_POLL
                };
                super::next_wake(context, Some(blocks), poll, std::future::pending()).await;
            }
            Err(
                PaidClientError::Query(_)
                | PaidClientError::CloseHistory(_)
                | PaidClientError::CatchUp(hellas_channel::work_close::CatchUpError::Source(_)),
            ) => {
                reconnect_height = Some(chain.client().verified_height());
                source = None;
                source_config.chain.rotate_validators();
            }
            Err(error) => return Err(error),
        }
    }
}

/// One read, one close step, and a start signed and sent if none is live.
/// Returns whether the close is settled; the read that shows it settled
/// can also submit stake recovery after the evidence filing cutoff.
async fn close_step<C>(
    client: &mut C,
    chain: &WorkBlocks<RemoteLightClient>,
    health: &mut SourceHealth,
    (history, history_source): (
        &mut Option<hellas_chain::work_view::CloseHistory>,
        &mut Option<RemoteLightClient>,
    ),
    config: &WorkConfig,
    context: &commonware_runtime::tokio::Context,
) -> Result<bool>
where
    C: ClientChannel + Send,
{
    use hellas_channel::work_close::TxSink as _;
    let channel = client.client().await?.state().channel().clone();
    let mut snapshot = channel_read(chain, &channel).await?;
    let complete = if snapshot.edge().is_none() {
        let consumed = client
            .client()
            .await?
            .observe_absence(&snapshot.observed_channel())
            .await?;
        recover_close(
            &mut snapshot,
            &consumed,
            history,
            chain,
            history_source,
            Some(config),
            context,
            context.current() + OBSERVATION_SETUP_POLL,
        )
        .await?
    } else {
        true
    };
    if complete {
        let mut endpoint = client.client().await?;
        endpoint
            .advance_close(&snapshot.observed_channel(), chain, context.current())
            .await?;
        if endpoint.state().is_settled() {
            return Ok(true);
        }
        if snapshot.record().is_none()
            && snapshot.block().height < channel.payment_terms().horizon.get()
            && !endpoint.state().signatures_frozen()
        {
            match endpoint.prepare_close().await {
                Ok(start) => {
                    drop(endpoint);
                    chain
                        .submit(hellas_kernel::Tx::move_action(start))
                        .await
                        .map_err(hellas_channel::work_close::CatchUpError::from)?;
                }
                Err(hellas_channel::work_close::CloseError::Draining) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    if !health.record(
        snapshot.block().height,
        snapshot.certified_at_ms(),
        context.current(),
    ) {
        return Err(hellas_chain::QueryError::StateUnavailable(
            "the finalized source has not advanced to a recent block".into(),
        )
        .into());
    }
    Ok(false)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedChannelSettlement {
    pub network: NetworkId,
    pub channel: Digest,
    pub setup_id: SetupId,
    pub edge: EdgeId,
    pub height: u64,
    pub payload: [u8; 32],
    pub funding_value: u64,
    /// Total value paid to the client owner by the finalized close, across its outputs.
    pub client_returned: u64,
    /// Total value paid to the provider owner by the finalized close, across its outputs.
    pub provider_payout: u64,
}

/// A retained client channel identified from its signed setup journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetainedSettlementChannel {
    pub setup_id: SetupId,
    pub channel: Digest,
    pub price: u64,
    pub assurance: hellas_rpc::Assurance,
}

/// Enumerate exact retained channels without contacting a provider or reading
/// live object proofs. Unidentified, incomplete or mismatched journals fail
/// closed so an existing obligation is never silently ignored.
pub async fn retained_settlement_channels(
    root: &StoreLocation,
    network: NetworkId,
    provider: hellas_client::ProviderAddress,
    owner: PrincipalId,
    delegate: Key,
) -> Result<Vec<RetainedSettlementChannel>> {
    let verifier = Secp256k1Verifier::new();
    let mut channels = Vec::new();
    for id in funding::setup_ids(root, network).await? {
        let setup =
            SetupStore::open_existing(root, network, id, hellas_kernel::Side::A, &verifier).await?;
        let setup = setup.into_state().await;
        if let Some(channel) = retained_channel(&setup, provider, owner, delegate, None)? {
            channels.push(channel);
        }
    }
    Ok(channels)
}

/// Both listing scopes require every previously mounted channel book. A setup
/// completed before its first mount can still be discovered and closed.
pub async fn retained_wallet_channels(
    chain: &hellas_chain::chain_dir::ChainDir,
    provider: Option<hellas_client::ProviderAddress>,
    owner: PrincipalId,
    delegate: Key,
) -> Result<Vec<(hellas_client::ProviderAddress, RetainedSettlementChannel)>> {
    let mut channels = Vec::new();
    for duty in funding::wallet_duties(chain, owner, delegate, provider).await? {
        let setup = funding::open_duty(chain, &duty).await?.into_state().await;
        if let Some(channel) =
            retained_channel(&setup, duty.provider, owner, delegate, Some(&duty))?
        {
            channels.push((duty.provider, channel));
        }
    }
    Ok(channels)
}

fn retained_channel(
    setup: &SetupState,
    provider: hellas_client::ProviderAddress,
    owner: PrincipalId,
    delegate: Key,
    duty: Option<&crate::client_owner::Duty>,
) -> Result<Option<RetainedSettlementChannel>> {
    let (_, signed) = setup
        .offer()
        .ok_or(PaidClientError::MissingState("settlement signed offer"))?;
    signed.check()?;
    if hellas_client::ProviderAddress::of(&signed.offer().provider)? != provider {
        return Err(PaidClientError::RetainedEnrollment(provider));
    }
    if matches!(setup.end(), Some(SetupEnd::Aborted(_))) {
        return Ok(None);
    }
    let Some((channel, _)) = client_funding(setup, owner, delegate)? else {
        // A crash just after claim leaves only the signed offer. Revision
        // two is the first that can have exported a payment signature.
        if duty.is_some_and(|d| d.channel.is_none())
            && setup.revision() == Some(1)
            && setup.close_descriptor().is_none()
            && setup.end().is_none()
        {
            return Ok(None);
        }
        return Err(PaidClientError::MissingState("settlement channel origin"));
    };
    let offer = signed.offer();
    Ok(Some(RetainedSettlementChannel {
        setup_id: setup.setup_id(),
        channel,
        price: offer.policy.fixed_price,
        assurance: offer.provider.genesis.statement.root_kind.assurance(),
    }))
}

/// Whether this retained channel has a certified, journaled close. Spending
/// either payout coin does not change this status or require closing it again.
/// Stop/drop any session owning this channel before calling this function.
pub fn channel_is_settled(
    args: &PaidWorkOptions,
    setup_id: SetupId,
    owner: PrincipalId,
    delegate: Key,
) -> impl Future<Output = Result<bool>> {
    Box::pin(async move {
        let deadline = args.timeout.map(|timeout| args.context.current() + timeout);
        let mut recovery = open_settlement(args, setup_id, owner, delegate).await?;
        let result = observe_settlement(args, &mut recovery, deadline).await;
        let closed = recovery.journal.close().await;
        result?;
        closed?;
        discharge(args, setup_id, owner, delegate, recovery.journal.state()).await?;
        Ok(recovery.journal.state().is_settled())
    })
}

/// Recover a specific channel's settlement from its signed journals, one
/// certified read of the channel, and the included close. Its outputs remain
/// verifiable after the payout coins are spent.
/// Stop/drop any session owning this channel before calling this function.
pub fn finalized_channel_settlement(
    args: &PaidWorkOptions,
    setup_id: SetupId,
    owner: PrincipalId,
    delegate: Key,
) -> impl std::future::Future<Output = Result<Option<FinalizedChannelSettlement>>> {
    Box::pin(finalized_channel_settlement_inner(
        args, setup_id, owner, delegate,
    ))
}

async fn finalized_channel_settlement_inner(
    args: &PaidWorkOptions,
    setup_id: SetupId,
    owner: PrincipalId,
    delegate: Key,
) -> Result<Option<FinalizedChannelSettlement>> {
    let deadline = args.timeout.map(|timeout| args.context.current() + timeout);
    let mut recovery = open_settlement(args, setup_id, owner, delegate).await?;
    let result = async {
        observe_settlement(args, &mut recovery, deadline).await?;
        settlement_receipt(&recovery)
    }
    .await;
    let closed = recovery.journal.close().await;
    let value = result?;
    closed?;
    discharge(args, setup_id, owner, delegate, recovery.journal.state()).await?;
    Ok(value)
}

/// Close exactly this retained funded channel using its signed journal and
/// certified reads of the channel. This requires no provider connection,
/// owner funding authority, or new purchase. Callers bound its
/// lifetime; cancellation preserves the close intent for the next attempt.
///
/// Boxed rather than an `async fn`: callers bound it with deadlines, and its
/// state must not be composed inline in theirs.
pub fn settle_channel(
    args: &PaidWorkOptions,
    setup_id: SetupId,
    owner: PrincipalId,
    signer: &Secp256k1Signer,
) -> impl Future<Output = Result<FinalizedChannelSettlement>> {
    Box::pin(settle_channel_inner(args, setup_id, owner, signer))
}

async fn settle_channel_inner(
    args: &PaidWorkOptions,
    setup_id: SetupId,
    owner: PrincipalId,
    signer: &Secp256k1Signer,
) -> Result<FinalizedChannelSettlement> {
    let recovery = open_settlement(args, setup_id, owner, signer.party_key()).await?;
    let mut endpoint = PaidEndpoint::recover(recovery.journal, signer.clone())?;
    let result = async {
        settle_close(&mut endpoint, &args.config, &args.context).await?;
        // The receipt is read the same way after a crash. No requested or
        // merely enqueued close releases funding.
        let state = endpoint.state();
        let settled = state
            .settlement()
            .ok_or(PaidClientError::CloseUnverifiable(recovery.setup_id))?;
        receipt(
            state.channel(),
            recovery.setup_id,
            recovery.funding_value,
            settled,
        )
    }
    .await;
    let closed = endpoint.close().await;
    let value = result?;
    closed?;
    discharge(args, setup_id, owner, signer.party_key(), endpoint.state()).await?;
    Ok(value)
}

struct SettlementRecovery {
    journal: ChannelStore,
    setup_id: SetupId,
    funding_value: u64,
}

async fn discharge(
    args: &PaidWorkOptions,
    setup: SetupId,
    owner: PrincipalId,
    delegate: Key,
    state: &hellas_channel::work_store::Channel,
) -> Result<()> {
    if state.settlement().is_some() {
        crate::client_owner::close_duty(
            &args.config.chain,
            owner,
            delegate,
            args.provider,
            setup,
            state.cursor().0,
        )
        .await?;
    }
    Ok(())
}

async fn open_settlement(
    args: &PaidWorkOptions,
    setup_id: SetupId,
    owner: PrincipalId,
    delegate: Key,
) -> Result<SettlementRecovery> {
    args.validate()?;
    let verifier = Secp256k1Verifier::new();
    let setup = SetupStore::open_existing(
        &args.journal_root(),
        args.config.network(),
        setup_id,
        hellas_kernel::Side::A,
        &verifier,
    )
    .await?;
    let setup = setup.into_state().await;
    let (_, signed) = setup
        .offer()
        .ok_or(PaidClientError::MissingState("settlement signed offer"))?;
    args.trust().verify_enrollment(&signed.offer().provider)?;
    if hellas_client::ProviderAddress::of(&signed.offer().provider)? != args.provider {
        return Err(PaidClientError::RetainedEnrollment(args.provider));
    }
    let (channel_id, funding_value) = client_funding(&setup, owner, delegate)?
        .ok_or(PaidClientError::MissingState("settlement channel origin"))?;
    let duty =
        crate::client_owner::duty(&args.config.chain, owner, delegate, args.provider, setup_id)
            .await?;
    let mut journal =
        funding::recover_channel(&args.journal_root(), &duty, &setup, &args.content, None).await?;
    if let Err(error) = crate::client_owner::mark_funded(
        &args.config.chain,
        owner,
        delegate,
        args.provider,
        setup_id,
        channel_id,
        funding_value,
    )
    .await
    {
        let _ = journal.close().await;
        return Err(error.into());
    }
    Ok(SettlementRecovery {
        journal,
        setup_id,
        funding_value,
    })
}

/// Observing may record closure, but never signs, submits, or pays for work.
/// A consumed edge's Close is recovered one wake at a time, as every watcher
/// does: a walk step takes at most the busy poll, and a source that fails or
/// no longer retains the history is replaced by the next validator. The
/// operation's `deadline` bounds the whole recovery.
async fn observe_settlement(
    args: &PaidWorkOptions,
    recovery: &mut SettlementRecovery,
    deadline: Option<std::time::SystemTime>,
) -> Result<()> {
    if recovery.journal.state().is_settled() {
        return Ok(());
    }
    let verifier = Secp256k1Verifier::new();
    let mut config = args.config.clone();
    let mut history = None;
    let mut history_source = None;
    within(&args.context, deadline, "settlement recovery", async {
        let floor = recovery.journal.state().cursor().0;
        let connect_by = args.context.current() + OBSERVATION_MAX_AGE;
        let remote =
            crate::client_chain::connect_at(&config, &args.context, connect_by, floor).await?;
        let mut chain = WorkBlocks::new(remote).with_min_height(floor);
        while !recovery.journal.state().is_settled() {
            let step = async {
                let mut snapshot = channel_read(&chain, recovery.journal.state().channel()).await?;
                if snapshot.edge().is_none() {
                    let consumed = hellas_channel::work_close::observe_absence(
                        &mut recovery.journal,
                        snapshot.query().edge,
                        &snapshot.observed_channel(),
                        &verifier,
                    )
                    .await?;
                    if !recover_close(
                        &mut snapshot,
                        &consumed,
                        &mut history,
                        &chain,
                        &mut history_source,
                        Some(&args.config),
                        &args.context,
                        args.context.current() + OBSERVATION_SETUP_POLL,
                    )
                    .await?
                    {
                        return Ok(false);
                    }
                }
                hellas_channel::work_close::observe(
                    &mut recovery.journal,
                    &snapshot.observed_channel(),
                    &verifier,
                    args.context.current(),
                )
                .await?;
                Ok::<_, PaidClientError>(true)
            }
            .await;
            match step {
                Ok(true) => break,
                Ok(false) => {}
                Err(error @ (PaidClientError::Query(_) | PaidClientError::CloseHistory(_))) => {
                    tracing::debug!(%error, "settlement recovery is asking another source");
                    config.chain.rotate_validators();
                    let floor = recovery
                        .journal
                        .state()
                        .cursor()
                        .0
                        .max(chain.client().verified_height());
                    let deadline = args.context.current() + OBSERVATION_MAX_AGE;
                    let remote =
                        crate::client_chain::connect_at(&config, &args.context, deadline, floor)
                            .await?;
                    chain = WorkBlocks::new(remote).with_min_height(floor);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    })
    .await
}

fn settlement_receipt(recovery: &SettlementRecovery) -> Result<Option<FinalizedChannelSettlement>> {
    let state = recovery.journal.state();
    if !state.is_settled() {
        return Ok(None);
    }
    let close = state
        .settlement()
        .ok_or(PaidClientError::CloseUnverifiable(recovery.setup_id))?;
    receipt(
        state.channel(),
        recovery.setup_id,
        recovery.funding_value,
        close,
    )
    .map(Some)
}

fn receipt(
    channel: &hellas_channel::model::work::PaidChannel,
    setup_id: SetupId,
    funding_value: u64,
    settled: &hellas_channel::model::setup::SettlementEvidence,
) -> Result<FinalizedChannelSettlement> {
    let [client_returned, provider_payout] =
        paid_to_owners(channel.payment_terms(), &settled.payouts)?;
    Ok(FinalizedChannelSettlement {
        network: channel.network(),
        channel: channel.id(),
        setup_id,
        edge: channel.edge(),
        height: settled.height,
        payload: settled.payload,
        funding_value,
        client_returned,
        provider_payout,
    })
}

/// What a Close paid each side's owner. Owners cannot tell the sides apart
/// when one principal buys from its own provider, so each output is matched
/// in the kernel's output order: each side's own payout, A then B, then each
/// side's forfeit remainder. A remainder counts for its side only when it
/// pays that side's owner. Coins two sides would issue identically are
/// indistinguishable on chain; the earlier side in that order takes them.
fn paid_to_owners(
    terms: &hellas_kernel::ChannelTerms,
    payouts: &[hellas_kernel::Payout],
) -> Result<[u64; 2]> {
    use hellas_kernel::Side;
    let pays_own = |side: Side, payout: hellas_kernel::Payout| {
        let party = terms.parties.get(side);
        party.is_destination(payout, false) || party.is_destination(payout, true)
    };
    let pays_forfeit = |side: Side, payout: hellas_kernel::Payout| {
        side.get(&terms.side)
            .route
            .remainder
            .is_some_and(|destination| destination.payout(payout.value()) == payout)
    };
    let mut slots = [
        (Side::A, true),
        (Side::B, true),
        (Side::A, false),
        (Side::B, false),
    ]
    .into_iter();
    let mut paid = [0u64; 2];
    for payout in payouts {
        let (side, own) = slots
            .by_ref()
            .find(|&(side, own)| {
                if own {
                    pays_own(side, *payout)
                } else {
                    pays_forfeit(side, *payout)
                }
            })
            .ok_or(PaidClientError::InputMismatch("close payout destination"))?;
        if own || payout.owner() == terms.parties.get(side).owner() {
            let total = side.get_mut(&mut paid);
            *total = total
                .checked_add(payout.value())
                .ok_or(PaidClientError::InputMismatch("total close payout"))?;
        }
    }
    Ok(paid)
}
