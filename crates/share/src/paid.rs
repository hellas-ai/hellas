//! A standing paid offer takes its execution policy from the resource catalogue.
use anyhow::{Context, Result};
use hellas_admission::Revision;
use hellas_auth::authority::GrantId;
use hellas_authority::model::grant::{
    admin::{WorkControlCommand, WorkControlReply},
    records::GrantPolicy,
};
use hellas_channel::model::{
    paid_policy::{OfferPolicy, OfferTiming, PaidPolicy},
    work::PaidChannelPolicy,
};
use hellas_rpc::services::host_control::HostControlClientImpl;
use hellas_sdk::node_control::admin::work;
use hellas_wire::StreamTransport;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaidTerms {
    pub channel_policy: PaidChannelPolicy,
    pub fixed_price: u64,
    pub timing: OfferTiming,
    pub offers: OfferPolicy,
}

impl PaidTerms {
    pub fn for_resource(self, resource: &GrantPolicy) -> Result<PaidPolicy> {
        anyhow::ensure!(
            resource
                .invocation_policy
                .admissions
                .iter()
                .any(|a| matches!(a, hellas_rpc::protocol::invocation::Admission::Fetch { .. })),
            "publishing a shared offer requires a Fetch admission"
        );
        let policy = PaidPolicy {
            channel_policy: self.channel_policy,
            fixed_price: self.fixed_price,
            timing: self.timing,
            offers: self.offers,
            invocation_policy: resource.invocation_policy.clone(),
        };
        policy.check()?;
        Ok(policy)
    }
}

pub async fn publish_paid<T>(
    client: &HostControlClientImpl<T>,
    authorization: GrantId,
    resource: &str,
    terms: PaidTerms,
    expected_revision: Revision,
) -> Result<Revision>
where
    T: StreamTransport + Send + Sync,
    T::Stream: Send + 'static,
{
    let WorkControlReply::Catalogue(resources) =
        work(client, authorization, &WorkControlCommand::Catalogue).await?
    else {
        anyhow::bail!("catalogue reply required");
    };
    let policy = resources
        .iter()
        .find(|p| p.name == resource)
        .context("shared resource is absent from the catalogue")?;
    let command = WorkControlCommand::SetPaidPolicy {
        expected_revision,
        policy: Box::new(terms.for_resource(policy)?),
    };
    let WorkControlReply::PaidPolicyChanged { revision } =
        work(client, authorization, &command).await?
    else {
        anyhow::bail!("paid policy revision required");
    };
    Ok(revision)
}
