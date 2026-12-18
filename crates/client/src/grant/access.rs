//! One access file, one provider: the grant client a device runs.
//!
//! [`AccessClient`] opens the access bundle addressed to this device's
//! principal and node key, pins the provider it names, and runs Fetch jobs
//! under the grant's signed terms. It keeps no attempt files: a proposal left
//! unresolved by a crash is recovered from the channel journal before the
//! next job, never proposed twice.
use super::{
    GrantClientError, GrantSession, GrantSessionOptions, GrantTransport, GrantWorkResult,
    UnpinnedOffer, access_bundle::AccessBundle, bind_endpoint,
};
use crate::fetch::{FetchProduct, ResponseCap};
use anyhow::{Context as _, ensure};
use hellas_auth::authority::{NodeKey, PrincipalId, ResourceId, UnixMillis};
use hellas_authority::model::grant::records::{GrantPolicy, grant_producer};
use hellas_fetch::http::HttpFetchRequest;
use hellas_private::StoreLocation;
use hellas_rpc::{Assurance, FetchContract, http_fetch::HttpFetchResponse};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

/// What [`AccessClient::open`] needs besides the access file.
pub struct AccessOptions {
    /// The provider the caller expects; the access file names one anyway.
    pub provider: Option<crate::ProviderAddress>,
    /// The resource to use when the grant holds several.
    pub resource: Option<ResourceId>,
    /// The least assurance the provider's enrollment must carry.
    pub assurance: Assurance,
    pub apple_policy: crate::ApplePolicy,
    /// Bounds each connection and control call.
    pub control_timeout: Duration,
}
impl Default for AccessOptions {
    fn default() -> Self {
        Self {
            provider: None,
            resource: None,
            assurance: Assurance::default(),
            apple_policy: Default::default(),
            control_timeout: Duration::from_secs(90),
        }
    }
}

/// A verified Fetch result: the provider signed the transcript the output
/// was read from, and the output fits the grant's signed bounds.
pub struct GrantFetch {
    pub request: HttpFetchRequest,
    pub result: GrantWorkResult,
}
impl GrantFetch {
    /// The HTTP response the provider signed.
    pub fn http_response(&self) -> anyhow::Result<HttpFetchResponse> {
        let output = hellas_rpc::protocol::invocation::fetch::decode_output(
            &self.result.output,
            &self.result.provider_key,
        )
        .with_context(|| format!("work {} failed", self.result.work_id))?;
        Ok(HttpFetchResponse::from_output(&self.request, &output)?)
    }
}

pub struct AccessClient {
    session: GrantSession,
    resource: ResourceId,
    endpoint: iroh::Endpoint,
}

impl AccessClient {
    /// Open the grant in the access file at `file` for `principal`, whose
    /// device is `identity`. Journals live under `home`.
    pub async fn open(
        file: &Path,
        identity: &crate::identity::LocalIdentity,
        principal: &hellas_kernel::SoftPasskey,
        home: &StoreLocation,
        options: AccessOptions,
        context: commonware_runtime::tokio::Context,
    ) -> anyhow::Result<Self> {
        let principal = PrincipalId::from_public_key(hellas_auth::PublicKey::P256(
            principal.party_key().to_bytes(),
        ))?;
        let holder = NodeKey::from_public_key(identity.node_key.public_key())?;
        let bundle = AccessBundle::load(file, &principal, &holder)
            .with_context(|| format!("access file {}", file.display()))?;
        ensure!(
            bundle.offers.len() == 1,
            "a job uses an access file with one offer"
        );
        let (offers, application) = bundle.into_parts();
        let offer = &offers[0];
        let resource = select_policy(&offer.offer().grant.policies, options.resource)?.resource;
        let provider = crate::ProviderAddress::of(&offer.offer().provider)?;
        ensure!(
            options.provider.is_none_or(|expected| provider == expected),
            "the access file names another provider"
        );
        let trust = provider.trust(
            options.assurance,
            options.apple_policy,
            crate::identity::assertion_counters(home),
        );
        let target = UnpinnedOffer::decode(&offer.encode()?, UnixMillis(0))?.pin(&trust)?;
        let endpoint = bind_endpoint(identity.transport_key.clone()).await?;
        let session = GrantSession::open(
            GrantSessionOptions {
                target,
                principal,
                signer: Arc::new(identity.node_key.clone()),
                application: Arc::new(application),
                journal_root: home.child(data_root(home, &principal)?).child("channels"),
                control_timeout: options.control_timeout,
                context: Arc::new(context),
            },
            GrantTransport::Remote(endpoint.clone()),
        )
        .await;
        match session {
            Ok(session) => Ok(Self {
                session,
                resource,
                endpoint,
            }),
            Err(error) => {
                endpoint.close().await;
                Err(error.into())
            }
        }
    }

    /// The grant's resource this client uses.
    pub fn resource(&self) -> ResourceId {
        self.resource
    }

    /// The provider's current signed policy for this client's resource.
    pub fn policy(&self) -> anyhow::Result<&GrantPolicy> {
        self.session
            .offer()
            .offer()
            .grant
            .policies
            .iter()
            .find(|policy| policy.resource == self.resource)
            .context("the provider's offer no longer holds this resource")
    }

    /// Run one Fetch under the grant. The request is admitted under the
    /// provider's current terms for the resource, completed under them,
    /// and its result verified before it is returned.
    pub async fn fetch(
        &mut self,
        request: HttpFetchRequest,
        contract: &FetchContract,
        product: FetchProduct,
        cap: ResponseCap,
    ) -> anyhow::Result<GrantFetch> {
        self.session.recover().await?;
        self.session.refresh().await?;
        let assurance = self.session.assurance();
        let policy = self.policy()?.clone();
        let job = crate::fetch::fetch_job(
            &policy.invocation_policy,
            contract,
            request,
            product,
            cap,
            0,
            assurance,
        )?;
        let input = job.input();
        input.admits(&policy.invocation_policy, false)?;
        let runner = hellas_auth::PublicKey::Secp256k1(
            grant_producer(&self.session.offer().offer().provider)
                .map_err(GrantClientError::from)?
                .to_bytes(),
        );
        let prepared = input.prepare_for(
            &input.manifest()?,
            self.session.execution_signer(),
            rand::random(),
            runner,
            &policy.invocation_policy,
            false,
            assurance,
        )?;
        let crate::job::JobInput::Fetch { request, .. } = input else {
            anyhow::bail!("not a Fetch job");
        };
        let request = HttpFetchRequest::decode(request)?;
        let content = input.content();
        let delivery = self
            .session
            .propose_resource(
                self.resource,
                prepared,
                &content,
                job.source_hints(),
                None,
                None,
            )
            .await?;
        let collected = delivery.collect(None, None, None).await?;
        let result = self.session.complete(collected).await?;
        Ok(GrantFetch { request, result })
    }

    /// Close the session's journal and the endpoint.
    pub async fn close(mut self) -> anyhow::Result<()> {
        let result = self.session.shutdown().await;
        self.endpoint.close().await;
        Ok(result?)
    }
}

/// The one grant policy for `resource`, or the only one when none is named.
pub fn select_policy<'a>(
    policies: impl IntoIterator<Item = &'a GrantPolicy>,
    resource: Option<ResourceId>,
) -> anyhow::Result<&'a GrantPolicy> {
    let mut selected = policies
        .into_iter()
        .filter(|policy| resource.is_none_or(|id| policy.resource == id));
    let policy = selected
        .next()
        .context("grant contains no matching resource")?;
    ensure!(
        selected.next().is_none(),
        "grant resource is ambiguous; select --resource"
    );
    Ok(policy)
}

/// One private tree per principal, named by its curve and compressed key.
pub fn data_root(home: &Path, principal: &PrincipalId) -> anyhow::Result<PathBuf> {
    let base = crate::identity::grant_data_path(home);
    Ok(base.join(format!("p256-{}", hex::encode(principal.as_bytes()))))
}
