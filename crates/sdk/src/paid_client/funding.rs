//! Associate archived signed funding intents with durable channel setups.
use super::*;
use crate::client_owner::FundingIntent;
use hellas_channel::model::setup::Settlement;
use hellas_channel::work_store::SetupState;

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
                    approval,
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
/// This association alone does not authorize release of any money; verified
/// settlement is separate.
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
    let mut recovered = Vec::new();
    let mut used = std::collections::BTreeSet::new();
    let mut settled = Vec::new();
    let setups = args.config.setups(hellas_kernel::Side::A);
    for opening in args.openings().await? {
        let Some((intent, association)) = association(args, owner, &opening, &intents)? else {
            continue;
        };
        if !used.insert(intent.reservation) {
            return Err(PaidClientError::AmbiguousRecovery);
        }
        if !intent.settled {
            let channel = setups.progress(opening.setup_id()).await?;
            let settlement = channel.and_then(|channel| channel.settlement);
            if matches!(settlement, Some(Settlement::Verified(_))) {
                settled.push(intent);
            }
        }
        recovered.push(association);
    }
    for intent in settled {
        owner.retire_funding(intent).await?;
    }
    Ok(recovered)
}

pub(super) fn association<'a>(
    args: &PaidWorkOptions,
    owner: &ClientOwner,
    opening: &SetupState,
    intents: &'a [FundingIntent],
) -> Result<Option<(&'a FundingIntent, RecoveredFundingChannel)>> {
    if intents.is_empty() {
        return Ok(None);
    }
    let network = args.config.network();
    let offer = opening.offer().offer();
    let mut matches = intents.iter().filter(|i| {
        i.network == network
            && i.provider == args.provider.node
            && i.funding.get(hellas_kernel::Side::A)
                == offer.proposal.funding().get(hellas_kernel::Side::A)
    });
    let Some(intent) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(PaidClientError::AmbiguousRecovery);
    }
    args.trust().verify_enrollment(&offer.provider)?;
    // Incomplete setups remain reserved until they produce a channel.
    let Some(origin) = opening.origin() else {
        return Ok(None);
    };
    let channel = opening.descriptor().channel();
    check_client_party(&offer.proposal, owner.principal(), owner.delegate())?;
    let funding_value = funded_value(opening, origin)?;
    if funding_value != intent.amount {
        return Err(PaidClientError::InputMismatch("archived funding value"));
    }
    Ok(Some((
        intent,
        RecoveredFundingChannel {
            reservation: intent.reservation,
            network,
            channel: channel.id(),
            setup_id: opening.setup_id(),
            edge: channel.edge(),
            funding_value: intent.amount,
        },
    )))
}
