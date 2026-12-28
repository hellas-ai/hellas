use super::{ClientArgs, Context, line, node_error, show};

/// Close every channel retained with this provider. The provider may be gone.
pub(super) async fn settle(args: &ClientArgs, context: &Context) -> super::super::CliResult<()> {
    let provider = args.paid_provider()?.address;
    let node = context.node();
    let channels = node
        .retained_channels(Some(provider))
        .await
        .map_err(node_error)?;
    if channels.is_empty() {
        return show(line(format!("no open channels with {provider}"))).await;
    }
    let mut closed = 0;
    for channel in channels {
        let channel = args.reach(channel)?;
        if node
            .settlement(&channel)
            .await
            .map_err(node_error)?
            .is_some()
        {
            continue;
        }
        let receipt = node.settle(channel).await.map_err(node_error)?;
        show(line(format!(
            "settled channel {}: provider payout {}",
            receipt.channel, receipt.provider_payout
        )))
        .await?;
        closed += 1;
    }
    show(line(format!("settled {closed} channels with {provider}"))).await
}
