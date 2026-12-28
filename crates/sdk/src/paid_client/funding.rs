//! Wallet handoff to signed setups and their channels.
use super::*;
use crate::client_owner;
use hellas_auth::authority::PrincipalId;
use hellas_chain::chain_dir::ChainDir;
use hellas_channel::model::setup::Settlement;
use hellas_channel::work_store::{ChannelStore, SetupState, StorageError, WorkStoreError};
use hellas_client::ProviderAddress;
use hellas_kernel::{Key, Side};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredFundingChannel {
    pub reservation: [u8; 16],
    pub network: hellas_kernel::NetworkId,
    pub channel: hellas_auth::Digest,
    pub setup_id: SetupId,
    pub edge: EdgeId,
    pub funding_value: u64,
}

/// Finish a previously signed funding intent by reservation identity. This
/// cannot obtain a quote, allocate an intent, or request an owner signature.
/// Funding waits for blocks, not one read: the caller's timeout bounds the
/// whole recovery, and without one it keeps the read bound.
pub async fn recover_funding_intent(
    args: &PaidWorkOptions,
    owner: &ClientOwner,
    reservation: [u8; 16],
    approval: Option<&dyn FundingApproval>,
) -> Result<Funding> {
    args.validate()?;
    if owner.chain().as_path() != args.config.chain.as_path() {
        return Err(PaidClientError::InputMismatch("funding wallet chain"));
    }
    let context = &*args.context;
    let deadline = context.current() + args.timeout.unwrap_or(OBSERVATION_MAX_AGE);
    within(context, Some(deadline), "owner funding", async {
        let (chain, _) =
            crate::client_chain::connect_recent(&args.config, context, deadline, 0).await?;
        Ok(owner
            .recover_funding_intent(
                &chain,
                args.provider.node,
                reservation,
                crate::client_owner::FundingControls {
                    context: args.context.clone(),
                    cutoff: u64::MAX,
                    approval,
                    replay: None,
                    committed: None,
                    before_sign: None,
                },
            )
            .await?)
    })
    .await
}

/// Metadata-only recovery, including closed historical channels. The exact
/// funding coin must occur in both the signed owner intent and signed offer.
/// No quote, provider connection, signature, or transaction is created here.
/// Call only when no session owns the channel or setup journals: a channel
/// journal still held is [`PaidClientError::JournalBusy`]. This association alone
/// does not authorize release of any money; verified settlement is separate.
pub fn recover_funding_channels(
    args: &PaidWorkOptions,
    owner: &ClientOwner,
) -> impl std::future::Future<Output = Result<Vec<RecoveredFundingChannel>>> {
    Box::pin(recover_funding_channels_inner(args, owner))
}

async fn recover_funding_channels_inner(
    args: &PaidWorkOptions,
    owner: &ClientOwner,
) -> Result<Vec<RecoveredFundingChannel>> {
    if owner.chain().as_path() != args.config.chain.as_path() {
        return Err(PaidClientError::InputMismatch("funding wallet chain"));
    }
    let mut recovered = Vec::new();
    let network = args.config.network();
    let selected = wallet_duties(
        &args.config.chain,
        owner.principal(),
        owner.delegate(),
        Some(args.provider),
    )
    .await?;
    for tag in owner.tagged_duties(selected).await? {
        let duty = tag.duty;
        let setup = open_duty(&args.config.chain, &duty)
            .await?
            .into_state()
            .await;
        let binding = Binding::for_owner(&setup, owner.principal(), owner.delegate())?;
        let Some((channel, funding_value)) = binding.funding(&setup)? else {
            continue;
        };
        let signed = binding.signed;
        args.trust().verify_enrollment(&signed.offer().provider)?;
        if signed.offer().proposal.funding().get(Side::A).as_slice() != [tag.coin]
            || funding_value != tag.amount
        {
            return Err(PaidClientError::InputMismatch("signed setup funding"));
        }
        reconcile(&args.config.chain, &duty, &setup).await?;
        recovered.push(RecoveredFundingChannel {
            reservation: tag.reservation,
            network,
            channel,
            setup_id: setup.setup_id(),
            edge: signed.offer().proposal.edge(),
            funding_value,
        });
    }
    Ok(recovered)
}

/// A claimed duty needs its setup book. A staged duty can recreate the book
/// from its exact signed offer.
pub(super) async fn open_duty(chain: &ChainDir, duty: &client_owner::Duty) -> Result<SetupStore> {
    let root = chain.client_journals(&duty.provider.to_string());
    let verifier = Secp256k1Verifier::new();
    let store = if duty.pending.is_some() {
        SetupStore::open(&root, chain.network(), duty.setup, Side::A, &verifier).await?
    } else {
        SetupStore::open_existing(&root, chain.network(), duty.setup, Side::A, &verifier).await?
    };
    duty_offer(duty, store.state())?;
    Ok(store)
}

/// The client cannot arm a setup until the wallet confirms the handoff.
/// A crash before then can leave a header with or without the offer.
pub(super) fn duty_offer<'a>(
    duty: &'a client_owner::Duty,
    setup: &'a SetupState,
) -> Result<&'a SignedPaidOffer> {
    let signed = match (setup.offer(), &duty.pending) {
        (None, Some(pending)) if setup.revision().is_none() && setup.end().is_none() => pending,
        (Some((peer, signed)), _) if peer == duty.provider.node.as_bytes() => signed,
        _ => return Err(PaidClientError::MissingState("client offer")),
    };
    signed.check()?;
    if duty.setup != setup.setup_id()
        || signed.offer().proposal.setup_id() != duty.setup
        || ProviderAddress::of(&signed.offer().provider)? != duty.provider
        || duty.pending.as_ref().is_some_and(|offer| {
            offer != signed || setup.close_descriptor().is_some() || setup.origin().is_some()
        })
        || (duty.expired.is_some() && setup.origin().is_some())
        || duty.channel.is_some_and(|id| {
            setup
                .close_descriptor()
                .is_none_or(|d| d.channel().id() != id)
        })
    {
        return Err(PaidClientError::InputMismatch("wallet setup binding"));
    }
    Ok(signed)
}

/// A prior close floor is consistent with a wallet restored from before a
/// later setup. Check both inventories once per provider under the lifetime
/// wallet lock. Only a completed check permits subsequent indexed opens.
pub(super) async fn check_inventory(owner: &ClientOwner, provider: ProviderAddress) -> Result<()> {
    let mut checked = owner.checked_providers.lock().await;
    if checked.contains(&provider) {
        return Ok(());
    }
    verify_inventory(owner.chain(), owner.principal(), owner.delegate(), provider).await?;
    checked.insert(provider);
    Ok(())
}

/// A quote requested with only a principal has no owner lock to cache against.
pub(super) async fn verify_inventory(
    chain: &ChainDir,
    owner: PrincipalId,
    delegate: Key,
    provider: ProviderAddress,
) -> Result<()> {
    wallet_duties(chain, owner, delegate, Some(provider)).await?;
    Ok(())
}

/// Reconcile each provider's setup and channel books with the wallet, then
/// select only claimed, unexpired duties.
pub(super) async fn wallet_duties(
    chain: &ChainDir,
    owner: PrincipalId,
    delegate: Key,
    provider: Option<ProviderAddress>,
) -> Result<Vec<client_owner::Duty>> {
    let mut duties = client_owner::duties(chain, owner, delegate, provider).await?;
    // Reconcile both directions. Losing either store must not silently
    // turn a retained obligation into a fresh purchase or an empty wallet.
    let mut roots = std::collections::BTreeSet::new();
    if let Some(provider) = provider {
        roots.insert(provider);
    } else {
        for root in chain
            .client_journal_roots()
            .map_err(client_owner::ClientOwnerError::Io)?
        {
            let address: ProviderAddress = root
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.parse().ok())
                .ok_or(PaidClientError::InputMismatch("provider journal directory"))?;
            if root.as_path() != chain.client_journals(&address.to_string()).as_path() {
                return Err(PaidClientError::InputMismatch("provider journal directory"));
            }
            roots.insert(address);
        }
    }
    let mut indexed = std::collections::BTreeMap::new();
    for duty in &duties {
        roots.insert(duty.provider);
        indexed.insert((duty.provider, duty.setup), duty);
    }
    for address in roots {
        let root = chain.client_journals(&address.to_string());
        let channels =
            hellas_channel::work_store::scan_initialized_channels(&root, chain.network(), Side::A)
                .await?;
        for id in setup_ids(&root, chain.network()).await? {
            let Some(duty) = indexed.remove(&(address, id)) else {
                return Err(PaidClientError::InputMismatch(
                    "settlement client identity or wallet setup duty",
                ));
            };
            // A completed setup can precede its first mount. Once the wallet
            // records that mount, its accounting must still be present.
            if duty.channel.is_some_and(|id| !channels.contains(&id)) {
                return Err(PaidClientError::MissingState("funded channel book"));
            }
            if duty.pending.is_some() || duty.expired.is_some() {
                // The setup may have saved the offer just before the crash.
                // Never ignore a mismatched or already funded setup.
                let store = SetupStore::open_existing(
                    &root,
                    chain.network(),
                    id,
                    Side::A,
                    &Secp256k1Verifier::new(),
                )
                .await?;
                let signed = duty_offer(duty, store.state())?;
                check_client_party(&signed.offer().proposal, owner, delegate)?;
            }
        }
    }
    if indexed.values().any(|duty| duty.pending.is_none()) {
        return Err(PaidClientError::MissingState("wallet setup book"));
    }
    duties.retain(|d| d.pending.is_none() && d.expired.is_none());
    Ok(duties)
}

/// Only a completed setup that has never been mounted can initialize its
/// channel. Once the wallet names the channel, its accounting must exist.
pub(super) async fn recover_channel(
    root: &StoreLocation,
    duty: &client_owner::Duty,
    setup: &SetupState,
    content: &hellas_store::content::DiskStore,
    journal: Option<ChannelStore>,
) -> Result<ChannelStore> {
    let channel = setup
        .close_descriptor()
        .ok_or(PaidClientError::MissingState(
            "settlement channel descriptor",
        ))?
        .channel();
    let origin = setup
        .origin()
        .ok_or(PaidClientError::MissingState("settlement channel origin"))?;
    if duty.setup != setup.setup_id()
        || duty.pending.is_some()
        || duty.expired.is_some()
        || duty.channel.is_some_and(|id| id != channel.id())
    {
        return Err(PaidClientError::InputMismatch("wallet setup duty"));
    }
    let verifier = Secp256k1Verifier::new();
    let journal = match journal {
        Some(journal) => journal,
        None if duty.channel.is_some() => {
            ChannelStore::open_existing(
                root,
                channel.clone(),
                Side::A,
                origin,
                content.clone(),
                &verifier,
            )
            .await?
        }
        None => {
            ChannelStore::open(
                root,
                channel.clone(),
                Side::A,
                origin,
                content.clone(),
                &verifier,
            )
            .await?
        }
    };
    let state = journal.state();
    if duty
        .closed
        .is_some_and(|prior| state.settlement().is_none() || prior > state.cursor().0)
    {
        return Err(PaidClientError::MissingState("verified channel close"));
    }
    Ok(journal)
}

/// Read-only SQLite inventory. Includes incomplete offers and never joins away a
/// setup with no channel. The root belongs to exactly one provider.
pub(super) async fn setup_ids(
    root: &StoreLocation,
    network: hellas_kernel::NetworkId,
) -> Result<Vec<SetupId>> {
    let found = hellas_channel::work_store::discover_setups(root, network).await?;
    if !found.unidentified.is_empty() || found.setups.iter().any(|s| s.side != Side::A) {
        return Err(PaidClientError::MissingState("unidentified client journal"));
    }
    Ok(found.setups.into_iter().map(|s| s.setup_id).collect())
}

pub(super) enum Cursor {
    Active(u64),
    Settled(u64),
}

/// The channel's own book is authoritative for settlement. A lost wallet
/// update is repairable. A missing funded channel is never an invitation to
/// initialize a fresh payment lane.
pub(super) async fn reconcile(
    chain: &ChainDir,
    duty: &client_owner::Duty,
    setup: &SetupState,
) -> Result<Cursor> {
    let root = chain.client_journals(&duty.provider.to_string());
    let Some((settlement, floor)) = retained_status(&root, setup).await? else {
        return if duty.channel.is_some() {
            Err(PaidClientError::MissingState("funded channel book"))
        } else {
            Ok(Cursor::Active(0))
        };
    };
    if duty
        .closed
        .is_some_and(|prior| prior > floor || !matches!(settlement, Some(Settlement::Verified(_))))
    {
        return Err(PaidClientError::InputMismatch("verified channel close"));
    }
    if duty.channel.is_none() {
        mounted(chain, setup).await?;
    }
    if matches!(settlement, Some(Settlement::Verified(_))) && duty.closed != Some(floor) {
        Binding::from_setup(setup)?.close(chain, floor).await?;
    }
    Ok(if settlement.is_some() {
        Cursor::Settled(floor)
    } else {
        Cursor::Active(floor)
    })
}

async fn retained_status(
    root: &StoreLocation,
    state: &SetupState,
) -> Result<Option<(Option<Settlement>, u64)>> {
    let (Some(_), Some(descriptor)) = (state.origin(), state.close_descriptor()) else {
        return Ok(None);
    };
    match ChannelStore::retained_status(
        root,
        descriptor.channel(),
        Side::A,
        &Secp256k1Verifier::new(),
    )
    .await
    {
        Err(WorkStoreError::Storage(StorageError::Locked { path })) => {
            Err(PaidClientError::JournalBusy { path })
        }
        result => Ok(result?),
    }
}

/// The wallet identity comes from the retained signed terms, independent of
/// any current provider route or operation.
pub(super) struct Binding<'a> {
    signed: &'a SignedPaidOffer,
    owner: PrincipalId,
    delegate: Key,
    provider: ProviderAddress,
}

impl<'a> Binding<'a> {
    pub(super) fn new(signed: &'a SignedPaidOffer) -> Result<Self> {
        let offer = signed.offer();
        let party = offer.proposal.parties().get(Side::A);
        let owner =
            PrincipalId::from_public_key(hellas_auth::PublicKey::P256(party.owner().to_bytes()))
                .map_err(|_| PaidClientError::InputMismatch("funding owner"))?;
        check_client_party(&offer.proposal, owner, party.signer())?;
        Ok(Self {
            signed,
            owner,
            delegate: party.signer(),
            provider: ProviderAddress::of(&offer.provider)?,
        })
    }

    fn from_setup(state: &'a SetupState) -> Result<Self> {
        let (peer, signed) = state
            .offer()
            .ok_or(PaidClientError::MissingState("settlement signed offer"))?;
        signed.check()?;
        let binding = Self::new(signed)?;
        if binding.provider.node.as_bytes() != peer
            || state.setup_id() != signed.offer().proposal.setup_id()
        {
            return Err(PaidClientError::InputMismatch("setup identity"));
        }
        Ok(binding)
    }

    fn for_owner(state: &'a SetupState, owner: PrincipalId, delegate: Key) -> Result<Self> {
        let binding = Self::from_setup(state)?;
        if binding.owner != owner || binding.delegate != delegate {
            return Err(PaidClientError::InputMismatch("settlement client identity"));
        }
        Ok(binding)
    }

    fn funding(&self, setup: &SetupState) -> Result<Option<(hellas_auth::Digest, u64)>> {
        let Some(origin) = setup.origin() else {
            return Ok(None);
        };
        let channel = setup
            .close_descriptor()
            .ok_or(PaidClientError::MissingState(
                "settlement channel descriptor",
            ))?
            .channel();
        let inputs = self.signed.offer().proposal.funding();
        let value = channel
            .payment_terms()
            .funding_value(
                Side::A,
                hellas_kernel::BlockHeight::new(origin.height),
                inputs.get(Side::A).len() + inputs.get(Side::B).len(),
                hellas_chain::domain::KERNEL_FEES,
            )
            .map_err(|_| PaidClientError::InputMismatch("settlement funding value"))?;
        Ok(Some((channel.id(), value)))
    }

    async fn record(
        &self,
        chain: &ChainDir,
        channel: hellas_auth::Digest,
        value: u64,
    ) -> Result<()> {
        Ok(client_owner::mark_funded(
            chain,
            self.owner,
            self.delegate,
            self.provider,
            self.signed.offer().proposal.setup_id(),
            channel,
            value,
        )
        .await?)
    }

    pub(super) async fn close(&self, chain: &ChainDir, floor: u64) -> Result<()> {
        Ok(client_owner::close_duty(
            chain,
            self.owner,
            self.delegate,
            self.provider,
            self.signed.offer().proposal.setup_id(),
            floor,
        )
        .await?)
    }
}

/// Recompute both parties' actual input cost at the certified origin. The
/// settlement path needs this even when a setup is incomplete.
pub(crate) fn client_funding(
    setup: &SetupState,
    owner: PrincipalId,
    delegate: Key,
) -> Result<Option<(hellas_auth::Digest, u64)>> {
    Binding::for_owner(setup, owner, delegate)?.funding(setup)
}

pub(super) async fn mounted(chain: &ChainDir, state: &SetupState) -> Result<()> {
    let binding = Binding::from_setup(state)?;
    let (channel, value) = binding
        .funding(state)?
        .ok_or(PaidClientError::MissingState("funded setup origin"))?;
    binding.record(chain, channel, value).await
}

#[cfg(test)]
#[tokio::test]
async fn a_locked_channel_leaves_the_setup_settlement_unknown() {
    use hellas_channel::work_store::Role;
    use hellas_kernel::Side;
    let fixture = crate::test_support::PaidFixture::new();
    let root = StoreLocation::for_test(&fixture.root.path().join("client"));
    let node = iroh::SecretKey::from_bytes(&[2; 32]).public();
    fixture.write_completed_client_setup(&root, node).await;
    let setup = SetupStore::open_existing(
        &root,
        fixture.config.network(),
        fixture.proposal.setup_id(),
        Side::A,
        &Secp256k1Verifier::new(),
    )
    .await
    .unwrap();
    let mut writer = fixture.store(Role::Client).await;
    assert!(matches!(
        retained_status(&root, setup.state()).await,
        Err(PaidClientError::JournalBusy { .. })
    ));
    writer.close().await.unwrap();

    // A different process can hold SQLite without this channel's file lock.
    use sqlx::Connection as _;
    let mut other = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(root.join("paid.sqlite")),
    )
    .await
    .unwrap();
    let tx = other.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let error = retained_status(&root, setup.state()).await.unwrap_err();
    assert!(matches!(error, PaidClientError::JournalBusy { .. }));
    assert_eq!(error.storage_outcome(), Some(StorageOutcome::Unavailable));
    tx.rollback().await.unwrap();
    assert!(
        retained_status(&root, setup.state())
            .await
            .unwrap()
            .is_some_and(|(settlement, _)| settlement.is_none())
    );
}
