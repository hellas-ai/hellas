//! Associate archived signed funding intents with durable channel setups.
use super::*;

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
) -> Result<(RemoteLightClient, crate::client_chain::CertifiedTip)> {
    crate::client_chain::connect_recent(config, deadline, floor)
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
    let (chain, _) = connect(&args.config, deadline, 0).await?;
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
/// Call only when no session owns the setup journals. This association alone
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
    for setup in found
        .setups
        .into_iter()
        .filter(|s| s.side == hellas_kernel::Side::A)
    {
        let store = SetupStore::open(
            &args.journal_root(),
            network,
            setup.setup_id,
            hellas_kernel::Side::A,
            &verifier,
        )
        .await?;
        let store = store.into_state().await;
        let Some((_, signed)) = store.offer() else {
            continue;
        };
        signed.check()?;
        if hellas_client::ProviderAddress::of(&signed.offer().provider)? != args.provider {
            continue;
        }
        args.trust().verify_enrollment(&signed.offer().provider)?;
        let matches: Vec<_> = intents
            .iter()
            .filter(|i| {
                i.network == network
                    && i.provider == args.provider.node
                    && i.funding.get(hellas_kernel::Side::A)
                        == signed
                            .offer()
                            .proposal
                            .funding()
                            .get(hellas_kernel::Side::A)
            })
            .collect();
        if matches.is_empty() {
            continue;
        }
        if matches.len() != 1 {
            return Err(PaidClientError::AmbiguousRecovery);
        }
        let intent = matches[0];
        // Incomplete setups remain reserved until they produce a channel.
        let Some(descriptor) = store.close_descriptor() else {
            continue;
        };
        if store.origin().is_none() {
            continue;
        }
        let channel = descriptor.channel();
        let client = channel.payment_terms().parties.get(hellas_kernel::Side::A);
        if client.owner().to_bytes() != *owner.principal().as_bytes()
            || client.signer() != owner.delegate()
            || client.payout_delegation().key() != Some(owner.delegate())
            || store.setup_id() != setup.setup_id
        {
            return Err(PaidClientError::InputMismatch(
                "archived funding client identity",
            ));
        }
        if !used.insert(intent.reservation) {
            return Err(PaidClientError::AmbiguousRecovery);
        }
        recovered.push(RecoveredFundingChannel {
            reservation: intent.reservation,
            network,
            channel: channel.id(),
            setup_id: setup.setup_id,
            edge: channel.edge(),
            funding_value: intent.amount,
        });
    }
    Ok(recovered)
}
