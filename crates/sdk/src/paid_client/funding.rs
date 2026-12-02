//! Associate archived signed funding intents with durable channel setups.
use super::*;
use crate::client_owner::FundingIntent;
use hellas_channel::model::setup::Settlement;
use hellas_channel::work_store::{ChannelStore, SetupState, WorkStoreError, journal::JournalError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredFundingChannel {
    pub reservation: [u8; 16],
    pub network: hellas_kernel::NetworkId,
    pub channel: hellas_auth::Digest,
    pub setup_id: SetupId,
    pub edge: EdgeId,
    pub funding_value: u64,
}

/// Select a source as the first stage of funding. Its expiry is the funding
/// deadline's, so it reports the owner funding timeout.
pub(super) async fn connect(
    config: &crate::work_config::WorkConfig,
    deadline: crate::client_chain::Deadline,
    floor: u64,
    purpose: crate::client_chain::TipUse,
) -> Result<(RemoteLightClient, crate::client_chain::CertifiedTip)> {
    crate::client_chain::connect_recent(config, deadline, floor, purpose)
        .await
        .map_err(|error| match error {
            hellas_chain::QueryError::ReadUnavailableTimeout { .. } => {
                crate::client_owner::ClientOwnerError::Timeout(deadline.budget()).into()
            }
            error => error.into(),
        })
}

/// Finish a previously signed funding intent by reservation identity. This
/// cannot obtain a quote, allocate an intent, or request an owner signature.
pub async fn recover_funding_intent(
    args: &PaidWorkOptions,
    owner: &ClientOwner,
    reservation: [u8; 16],
    approval: Option<&dyn FundingApproval>,
) -> Result<Funding> {
    args.validate()?;
    let deadline = crate::client_chain::Deadline::after(super::funding_timeout(args.timeout));
    let (chain, _) = connect(
        &args.config,
        deadline,
        0,
        crate::client_chain::TipUse::Proofs,
    )
    .await?;
    owner
        .recover_funding_intent(
            &chain,
            args.provider.node,
            reservation,
            crate::client_owner::FundingControls {
                deadline,
                approval,
                before_sign: None,
            },
        )
        .await
        .map_err(Into::into)
}

/// Metadata-only recovery, including closed historical channels. The exact
/// funding coin must occur in both the signed owner intent and signed offer.
/// No quote, provider connection, signature, or transaction is created here.
/// Call only when no session owns the channel or setup journals. This association alone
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
    let intents = owner.funding_intents().await?;
    if intents.is_empty() {
        return Ok(Vec::new());
    }
    let network = args.config.network();
    let found = hellas_channel::work_store::discover_setups(&args.journal_root(), network).await?;
    if !found.unidentified.is_empty() {
        return Err(PaidClientError::MissingState("unidentified funding setup"));
    }
    let verifier = Secp256k1Verifier::new();
    let mut recovered = Vec::new();
    let mut used = std::collections::BTreeSet::new();
    let mut settled = Vec::new();
    for setup in found
        .setups
        .into_iter()
        .filter(|s| s.side == hellas_kernel::Side::A)
    {
        let store = SetupStore::open_existing(
            &args.journal_root(),
            network,
            setup.setup_id,
            hellas_kernel::Side::A,
            &verifier,
        )
        .await?;
        let store = store.into_state().await;
        let Some((intent, association)) = association(args, owner, &store, &intents)? else {
            continue;
        };
        if !used.insert(intent.reservation) {
            return Err(PaidClientError::AmbiguousRecovery);
        }
        if !intent.settled
            && matches!(
                retained_settlement(&args.journal_root(), &store).await?,
                Some(Settlement::Verified(_))
            )
        {
            settled.push(intent);
        }
        recovered.push(association);
    }
    for intent in settled {
        owner.retire_funding(intent).await?;
    }
    Ok(recovered)
}

pub(super) async fn retained_settlement(
    root: &StoreLocation,
    state: &SetupState,
) -> Result<Option<Settlement>> {
    let (Some(_), Some(descriptor)) = (state.origin(), state.close_descriptor()) else {
        return Ok(None);
    };
    match ChannelStore::retained_settlement(
        root,
        descriptor.channel(),
        hellas_kernel::Side::A,
        &Secp256k1Verifier::new(),
    )
    .await
    {
        // The setup still identifies its funding. Its live channel writer owns settlement.
        Err(WorkStoreError::Journal(JournalError::Locked { .. })) => Ok(None),
        result => Ok(result?),
    }
}

pub(super) fn association<'a>(
    args: &PaidWorkOptions,
    owner: &ClientOwner,
    store: &SetupState,
    intents: &'a [FundingIntent],
) -> Result<Option<(&'a FundingIntent, RecoveredFundingChannel)>> {
    if intents.is_empty() {
        return Ok(None);
    }
    let network = args.config.network();
    let Some((_, signed)) = store.offer() else {
        return Ok(None);
    };
    signed.check()?;
    if hellas_client::ProviderAddress::of(&signed.offer().provider)? != args.provider {
        return Ok(None);
    }
    let mut matches = intents.iter().filter(|i| {
        i.network == network
            && i.provider == args.provider.node
            && i.funding.get(hellas_kernel::Side::A)
                == signed
                    .offer()
                    .proposal
                    .funding()
                    .get(hellas_kernel::Side::A)
    });
    let Some(intent) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(PaidClientError::AmbiguousRecovery);
    }
    args.trust().verify_enrollment(&signed.offer().provider)?;
    // Incomplete setups remain reserved until they produce a channel.
    let Some(descriptor) = store.close_descriptor() else {
        return Ok(None);
    };
    let Some(origin) = store.origin() else {
        return Ok(None);
    };
    let channel = descriptor.channel();
    let client = channel.payment_terms().parties.get(hellas_kernel::Side::A);
    if client.owner().to_bytes() != *owner.principal().as_bytes()
        || client.signer() != owner.delegate()
        || client.payout_delegation().key() != Some(owner.delegate())
    {
        return Err(PaidClientError::InputMismatch(
            "archived funding client identity",
        ));
    }
    let inputs = signed.offer().proposal.funding();
    let funding_value = channel
        .payment_terms()
        .funding_value(
            hellas_kernel::Side::A,
            hellas_kernel::BlockHeight::new(origin.height),
            inputs.get(hellas_kernel::Side::A).len() + inputs.get(hellas_kernel::Side::B).len(),
            hellas_chain::domain::KERNEL_FEES,
        )
        .map_err(|_| PaidClientError::InputMismatch("archived funding value"))?;
    if funding_value != intent.amount {
        return Err(PaidClientError::InputMismatch("archived funding value"));
    }
    Ok(Some((
        intent,
        RecoveredFundingChannel {
            reservation: intent.reservation,
            network,
            channel: channel.id(),
            setup_id: store.setup_id(),
            edge: channel.edge(),
            funding_value: intent.amount,
        },
    )))
}
