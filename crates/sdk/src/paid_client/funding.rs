//! Which channels came from the amounts an application approved.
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

/// Every channel with this provider that an approved amount funded, closed ones
/// included. It reads the home alone. A channel listed here says nothing about
/// what came back from it: that is [`finalized_channel_settlement`].
pub async fn recover_funding_channels(
    args: &PaidWorkOptions,
    owner: &ClientOwner,
) -> Result<Vec<RecoveredFundingChannel>> {
    let mut channels = Vec::new();
    let setups = args.config.setups(hellas_kernel::Side::A);
    let reserved = setups.reserved(owner.owner(), owner.delegate()).await?;
    for (reservation, funding_value, opening) in reserved {
        let provider = &opening.offer().offer().provider;
        if opening.origin().is_none()
            || hellas_client::ProviderAddress::of(provider)? != args.provider
        {
            continue;
        }
        let channel = opening.descriptor().channel();
        channels.push(RecoveredFundingChannel {
            reservation,
            network: channel.network(),
            channel: channel.id(),
            setup_id: opening.setup_id(),
            edge: channel.edge(),
            funding_value,
        });
    }
    Ok(channels)
}
