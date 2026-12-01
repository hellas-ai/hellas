//! Settle retained funding and recover exact certified returns without funding
//! or connecting to a provider. Evidence recovery alone never submits a transaction.
use super::*;
use hellas_auth::{Digest, authority::PrincipalId};
use hellas_channel::work::ClientChannel;
use hellas_channel::work_store::ChannelStore;
use hellas_kernel::{Key, NetworkId};
use hellas_private::StoreLocation;

/// The certified read of one client channel a close step decides from.
pub(super) async fn channel_read(
    chain: &impl hellas_chain::FinalizedWorkView,
    channel: &hellas_channel::model::work::PaidChannel,
) -> Result<hellas_chain::WorkChannelSnapshot> {
    Ok(chain
        .work_channel_snapshot(WorkChannelQuery {
            edge: channel.edge(),
            funding: Default::default(),
        })
        .await?
        .ok_or(PaidClientError::MissingState(
            "no certified channel state is available",
        ))?
        .into_inner())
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
/// wakes when the subscribed source stops emitting blocks. Returns the source that observed the
/// close.
pub(super) async fn settle_close<C>(
    client: &mut C,
    config: &WorkConfig,
    timeout: std::time::Duration,
) -> Result<WorkBlocks<RemoteLightClient>>
where
    C: ClientChannel + Send,
{
    let mut source_config = config.clone();
    let mut source = None;
    let mut health = SourceHealth::default();
    loop {
        let Some((chain, blocks)) = source.as_mut() else {
            let floor = health.reconnect_floor(client.client().await?.state().cursor().0);
            let connected =
                match crate::client_chain::connect_at(&source_config, timeout, floor).await {
                    // Every validator answered for another chain: no rotation helps.
                    Err(error @ hellas_chain::QueryError::Remote(_)) => return Err(error.into()),
                    Ok(remote) => Ok((remote.clone(), remote.watch_finalized())),
                    Err(error) => Err(error),
                };
            match connected {
                Ok((remote, blocks)) => {
                    source = Some((WorkBlocks::new(remote).with_min_height(floor), blocks));
                }
                Err(error) => {
                    tracing::debug!(%error, "paid settlement is waiting for a chain source");
                    source_config.chain.rotate_validators();
                }
            }
            continue;
        };
        match close_step(client, chain, &mut health).await {
            Ok(true) => return Ok(source.expect("the source that settled").0),
            Ok(false) => {
                super::next_wake(Some(blocks), OBSERVATION_POLL, std::future::pending()).await;
            }
            Err(
                PaidClientError::Query(_)
                | PaidClientError::CatchUp(hellas_channel::work_close::CatchUpError::Source(_)),
            ) => {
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
) -> Result<bool>
where
    C: ClientChannel + Send,
{
    use hellas_channel::work_close::TxSink as _;
    let channel = client.client().await?.state().channel().clone();
    let snapshot = channel_read(chain, &channel).await?;
    let mut endpoint = client.client().await?;
    endpoint
        .advance_close(&snapshot.observed_channel(), chain)
        .await?;
    if endpoint.state().close_settled().is_some() {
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
    if !health.record(snapshot.block().height, snapshot.certified_at_ms()) {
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
    let found = hellas_channel::work_store::discover_setups(root, network).await?;
    if !found.unidentified.is_empty() {
        return Err(PaidClientError::MissingState("unidentified client journal"));
    }
    let verifier = Secp256k1Verifier::new();
    let mut channels = Vec::new();
    for entry in found
        .setups
        .into_iter()
        .filter(|s| s.side == hellas_kernel::Side::A)
    {
        let setup = SetupStore::open_existing(
            root,
            network,
            entry.setup_id,
            hellas_kernel::Side::A,
            &verifier,
        )
        .await?;
        let setup = setup.into_state().await;
        let (_, signed) = setup
            .offer()
            .ok_or(PaidClientError::MissingState("settlement signed offer"))?;
        signed.check()?;
        let actual = hellas_client::ProviderAddress::of(&signed.offer().provider)?;
        if actual.node != provider.node {
            continue;
        }
        if actual != provider {
            return Err(PaidClientError::RetainedEnrollment(provider));
        }
        if matches!(
            setup.end(),
            Some(hellas_channel::work_store::SetupEnd::Aborted(_))
        ) {
            continue;
        }
        checked_descriptor(&setup, entry.setup_id, owner, delegate)?;
        let assurance = signed
            .offer()
            .provider
            .genesis
            .statement
            .root_kind
            .assurance();
        channels.push(RetainedSettlementChannel {
            setup_id: entry.setup_id,
            price: signed.offer().policy.fixed_price,
            assurance,
        });
    }
    Ok(channels)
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
        let mut recovery = open_settlement(args, setup_id, owner, delegate).await?;
        let result = observe_settlement(&mut recovery).await;
        let closed = recovery.journal.close().await;
        result?;
        closed?;
        Ok(recovery.journal.state().close_settled().is_some())
    })
}

/// Recover a specific channel's settlement from its signed journals, one
/// certified read of the channel, and its two payout coins. Returns `None`
/// for a channel that has not closed. A payout coin already spent is an
/// error, never a zero-spend result.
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
    let mut recovery = open_settlement(args, setup_id, owner, delegate).await?;
    let result = async {
        observe_settlement(&mut recovery).await?;
        settlement_receipt(&recovery).await
    }
    .await;
    let closed = recovery.journal.close().await;
    let value = result?;
    closed?;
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
        let timeout = super::read_timeout(args.timeout);
        let chain = settle_close(&mut endpoint, &args.config, timeout).await?;
        // The receipt is read the same way after a crash. No requested or
        // merely enqueued close releases funding.
        let channel = endpoint.state().channel();
        let settled = endpoint
            .state()
            .close_settled()
            .expect("loop observed the close");
        receipt(
            &chain,
            channel,
            recovery.setup_id,
            recovery.funding_value,
            recovery.origin_height,
            settled,
        )
        .await
    }
    .await;
    let closed = endpoint.close().await;
    let value = result?;
    closed?;
    Ok(value)
}

/// Resolve only the attempt's original channel, including a close from an earlier process.
pub(crate) async fn settle_attempt(
    args: &PaidWorkOptions,
    purchase: &mut crate::transact::Purchase,
    owner: PrincipalId,
    signer: &Secp256k1Signer,
) -> Result<()> {
    let Some((channel, setup_id)) = purchase.bound_channel() else {
        return Ok(());
    };
    let recovery = open_settlement(args, setup_id, owner, signer.party_key()).await?;
    let mut endpoint = PaidEndpoint::recover(recovery.journal, signer.clone())?;
    let result: Result<()> = async {
        if endpoint.state().channel().id() != channel {
            return Err(PaidClientError::InputMismatch("attempt channel"));
        }
        // Persist the signed acceptance before closing can archive its active job.
        purchase.reconcile(endpoint.state())?;
        if purchase.outcome().is_none() {
            let timeout = super::read_timeout(args.timeout);
            settle_close(&mut endpoint, &args.config, timeout).await?;
            purchase.reconcile(endpoint.state())?;
        }
        Ok(())
    }
    .await;
    let closed = endpoint.close().await;
    result?;
    closed?;
    Ok(())
}

struct SettlementRecovery {
    journal: ChannelStore,
    chain: WorkBlocks<RemoteLightClient>,
    setup_id: SetupId,
    funding_value: u64,
    origin_height: u64,
}

fn checked_descriptor(
    setup: &hellas_channel::work_store::SetupState,
    setup_id: SetupId,
    owner: PrincipalId,
    delegate: Key,
) -> Result<&hellas_channel::model::setup::WorkChannelDescriptor> {
    let descriptor = setup
        .close_descriptor()
        .ok_or(PaidClientError::MissingState(
            "settlement channel descriptor",
        ))?;
    let client = descriptor
        .channel()
        .payment_terms()
        .parties
        .get(hellas_kernel::Side::A);
    if client.owner().to_bytes() != *owner.as_bytes()
        || client.signer() != delegate
        || client.payout_delegation().key() != Some(delegate)
        || setup.setup_id() != setup_id
    {
        return Err(PaidClientError::InputMismatch("settlement client identity"));
    }
    if setup.origin().is_none() {
        return Err(PaidClientError::MissingState("settlement channel origin"));
    }
    Ok(descriptor)
}

async fn open_settlement(
    args: &PaidWorkOptions,
    setup_id: SetupId,
    owner: PrincipalId,
    delegate: Key,
) -> Result<SettlementRecovery> {
    args.validate()?;
    let found =
        hellas_channel::work_store::discover_setups(&args.journal_root(), args.config.network())
            .await?;
    if !found.unidentified.is_empty()
        || !found
            .setups
            .iter()
            .any(|s| s.side == hellas_kernel::Side::A && s.setup_id == setup_id)
    {
        return Err(PaidClientError::MissingState("settlement setup journal"));
    }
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
    signed.check()?;
    args.trust().verify_enrollment(&signed.offer().provider)?;
    if hellas_client::ProviderAddress::of(&signed.offer().provider)? != args.provider {
        return Err(PaidClientError::RetainedEnrollment(args.provider));
    }
    let descriptor = checked_descriptor(&setup, setup_id, owner, delegate)?;
    let channel = descriptor.channel().clone();
    let origin = setup
        .origin()
        .ok_or(PaidClientError::MissingState("settlement channel origin"))?;
    let inputs = signed.offer().proposal.funding();
    let funding_value = channel
        .payment_terms()
        .funding_value(
            hellas_kernel::Side::A,
            hellas_kernel::BlockHeight::new(origin.height),
            inputs.get(hellas_kernel::Side::A).len() + inputs.get(hellas_kernel::Side::B).len(),
            hellas_chain::domain::KERNEL_FEES,
        )
        .map_err(|_| PaidClientError::InputMismatch("settlement funding value"))?;
    let mut journal = ChannelStore::open_existing(
        &args.journal_root(),
        channel.clone(),
        hellas_kernel::Side::A,
        origin,
        args.content.clone(),
        &verifier,
    )
    .await?;
    let chain = async {
        let timeout = super::read_timeout(args.timeout);
        let remote =
            crate::client_chain::connect_at(&args.config, timeout, journal.state().cursor().0)
                .await?;
        Ok(WorkBlocks::new(remote).with_min_height(journal.state().cursor().0))
    }
    .await;
    let chain = match chain {
        Ok(chain) => chain,
        Err(error) => {
            // The read failure is the cause; a close failure is secondary.
            let _ = journal.close().await;
            return Err(error);
        }
    };
    Ok(SettlementRecovery {
        journal,
        chain,
        setup_id,
        funding_value,
        origin_height: origin.height,
    })
}

/// Observing may record closure, but never signs, submits, or pays for work.
async fn observe_settlement(recovery: &mut SettlementRecovery) -> Result<()> {
    if recovery.journal.state().close_settled().is_none() {
        let channel = recovery.journal.state().channel().clone();
        let snapshot = channel_read(&recovery.chain, &channel).await?;
        hellas_channel::work_close::observe(
            &mut recovery.journal,
            &snapshot.observed_channel(),
            &Secp256k1Verifier::new(),
        )
        .await?;
    }
    Ok(())
}

async fn settlement_receipt(
    recovery: &SettlementRecovery,
) -> Result<Option<FinalizedChannelSettlement>> {
    let Some(settled) = recovery.journal.state().close_settled() else {
        return Ok(None);
    };
    receipt(
        &recovery.chain,
        recovery.journal.state().channel(),
        recovery.setup_id,
        recovery.funding_value,
        recovery.origin_height,
        settled,
    )
    .await
    .map(Some)
}

async fn receipt(
    chain: &WorkBlocks<RemoteLightClient>,
    channel: &hellas_channel::model::work::PaidChannel,
    setup_id: SetupId,
    funding_value: u64,
    origin_height: u64,
    settled: hellas_channel::work_store::CloseSettlement,
) -> Result<FinalizedChannelSettlement> {
    let (height, payload, client_returned, provider_payout) =
        close_payouts(chain, channel, origin_height, settled).await?;
    Ok(FinalizedChannelSettlement {
        network: channel.network(),
        channel: channel.id(),
        setup_id,
        edge: channel.edge(),
        height,
        payload,
        funding_value,
        client_returned,
        provider_payout,
    })
}

/// Read payouts from the actual included close, including zero returns and outputs already spent.
/// The journal can first observe absence several blocks after the close. Follow certified parents
/// back to the block that consumed the edge.
async fn close_payouts(
    chain: &WorkBlocks<RemoteLightClient>,
    channel: &hellas_channel::model::work::PaidChannel,
    origin_height: u64,
    settled: hellas_channel::work_store::CloseSettlement,
) -> Result<(u64, [u8; 32], u64, u64)> {
    use hellas_chain::{FinalizedBlockQuery, FinalizedBlockView, domain::Transaction};
    let parties = channel.payment_terms().parties;
    let mut expected = hellas_chain::domain::Digest::from(settled.payload);
    for height in (origin_height..=settled.height).rev() {
        let block = chain
            .client()
            .get_finalized_block(FinalizedBlockQuery::Payload(expected))
            .await?
            .ok_or(PaidClientError::MissingState("certified close history"))?;
        let view = FinalizedBlockView::decode(&block)
            .map_err(|_| PaidClientError::InputMismatch("certified close history"))?;
        if view.height() != height || view.payload() != expected {
            return Err(PaidClientError::InputMismatch("close history parent"));
        }
        for transaction in view.txs() {
            if let Transaction::Kernel(hellas_kernel::Tx::Close { input, outputs, .. }) =
                transaction
                && *input == channel.edge()
            {
                let paid_to = |owner| {
                    outputs
                        .iter()
                        .filter(|p| p.owner() == owner)
                        .try_fold(0u64, |sum, p| sum.checked_add(p.value()))
                        .ok_or(PaidClientError::InputMismatch("total close payout"))
                };
                return Ok((
                    height,
                    view.payload().into(),
                    paid_to(parties.get(hellas_kernel::Side::A).owner())?,
                    paid_to(parties.get(hellas_kernel::Side::B).owner())?,
                ));
            }
        }
        expected = view.parent();
    }
    Err(PaidClientError::MissingState("included channel close"))
}
