use super::{ClientArgs, Context, line, show};
use hellas_sdk::paid_client::{channel_is_settled, retained_settlement_channels, settle_channel};
use hellas_sdk::work_config::WorkConfig;
type CliResult<T> = super::super::CliResult<T>;

pub(super) async fn config(args: &ClientArgs, context: &Context) -> CliResult<WorkConfig> {
    let mut chain = context.chain.clone();
    if !args.validators.is_empty() {
        chain = chain.with_validators(args.validators.clone())?;
    }
    Ok(WorkConfig::from_chain_dir(chain)?)
}

pub(super) async fn settle(args: &ClientArgs, context: &Context) -> CliResult<()> {
    let provider = args.paid_provider()?;
    let config = config(args, context).await?;
    let journals = context.chain.client_journals(&provider.address.to_string());
    if !journals.exists() {
        return show(line(format!("no open channels with {}", provider.address))).await;
    }
    let owner = hellas_auth::authority::PrincipalId::from_public_key(
        hellas_auth::PublicKey::P256(context.owner()?.party_key().to_bytes()),
    )?;
    let channels = retained_settlement_channels(
        &journals,
        config.network(),
        provider.address,
        owner,
        context.settlement.party_key(),
    )
    .await?;
    let content = hellas_sdk::chain_home::open_client_content(&context.chain).await?;
    let mut closed = 0;
    for channel in channels {
        let options = args.options_with_config(
            channel.price,
            args.assurance.unwrap_or_default().max(channel.assurance),
            config.clone(),
            content.clone(),
            &context.context,
        )?;
        if channel_is_settled(
            &options,
            channel.setup_id,
            owner,
            context.settlement.party_key(),
        )
        .await?
        {
            continue;
        }
        let receipt =
            settle_channel(&options, channel.setup_id, owner, &context.settlement).await?;
        show(line(format!(
            "settled channel {}: provider payout {}",
            receipt.channel, receipt.provider_payout
        )))
        .await?;
        closed += 1;
    }
    content.close().await;
    show(line(format!(
        "settled {closed} channels with {}",
        provider.address
    )))
    .await
}
