//! Private grant terms and signed Offers. Decoding is bounded, canonical and
//! revalidates enrollment; no discovery record confers grant authority.
use super::{budget::*, *};
use hellas_auth::authority::ContactCard;
use hellas_auth::{ProducerSigningKey, PublicKey, Signature};
use hellas_kernel::NetworkId;
use hellas_rpc::protocol::invocation::{Admission, InvocationPolicy, fetch::FetchRoutePolicy};
use hellas_rpc::protocol::value::{BoundedCborError, canonical_dag_cbor, decode_canonical_bounded};
use hellas_rpc::{
    PlatformCredential, PlatformEnrollment, ProviderEnrollmentBundle, RootKind, RootProof,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use std::num::NonZeroU64;

pub use hellas_channel::model::grant::records::{
    GrantError, MAX_ENROLLMENT_BYTES, MAX_OFFER_BYTES, check_grant_provider, grant_producer,
    grant_transport, network, provider_bytes,
};

pub const MAX_WORK_POLICIES: usize = 16;

pub const MAX_CONTACT_CARD_BYTES: usize = 4 * 1024;

/// A node's self-attested enrollment, as an operator pins it to reach that
/// node: a software root signs its node and transport keys. This is machine
/// identity, never a principal and never Work authorization.
pub fn decode_enrollment(bytes: &[u8]) -> Result<ProviderEnrollmentBundle, GrantError> {
    if bytes.len() > MAX_ENROLLMENT_BYTES {
        return Err(GrantError::Malformed);
    }
    let bundle =
        ProviderEnrollmentBundle::from_canonical_bytes(bytes).map_err(|_| GrantError::Malformed)?;
    verify_software_enrollment(&bundle)?;
    Ok(bundle)
}
pub fn verify_software_enrollment(provider: &ProviderEnrollmentBundle) -> Result<(), GrantError> {
    check_grant_provider(provider)?;
    let statement = &provider.genesis.statement;
    let RootProof::Software(signature) = &provider.genesis.root_proof else {
        return Err(GrantError::UnsupportedRoot);
    };
    if statement.root_kind != RootKind::Software
        || provider.platform != PlatformEnrollment::Absent
        || statement.platform_credential != PlatformCredential::Absent
    {
        return Err(GrantError::UnsupportedRoot);
    }
    hellas_auth::signature::verify_digest_signature(
        &statement.root_public_key,
        signature,
        Digest::hash(&statement.canonical_bytes()),
    )
    .map_err(|_| GrantError::Signature)
}
/// Canonical, bounded contact card bytes.
pub fn encode_contact_card(card: &ContactCard) -> Result<Vec<u8>, GrantError> {
    let bytes = canonical_dag_cbor(card).map_err(|_| GrantError::Malformed)?;
    if bytes.len() > MAX_CONTACT_CARD_BYTES {
        return Err(GrantError::Malformed);
    }
    Ok(bytes)
}
/// A canonical card whose passkey assertion verifies.
pub fn decode_contact_card(bytes: &[u8]) -> Result<ContactCard, GrantError> {
    decode_canonical_bounded(bytes, MAX_CONTACT_CARD_BYTES).map_err(|_| GrantError::Malformed)
}
/// Check the provider's enrollment for internal consistency. Each consumer
/// applies its own app and build requirements when connecting to the provider.
pub fn verify_provider(provider: &ProviderEnrollmentBundle) -> Result<(), GrantError> {
    use hellas_attestation::{AnchorTime, AppleCredential};
    let PlatformEnrollment::AppleAppAttest(enrollment) = &provider.platform else {
        return verify_software_enrollment(provider);
    };
    check_grant_provider(provider)?;
    let identity = hellas_attestation::apple_credential_identity(&enrollment.attestation_object)
        .map_err(|_| GrantError::Signature)?;
    let credential = hellas_attestation::register_apple(
        &AppleCredential {
            attestation: enrollment.attestation_object.clone(),
            client_data_hash: enrollment.client_data_hash,
        },
        hellas_attestation::apple_app_attest_root_ca(),
        AnchorTime(enrollment.validation_time),
    )
    .map_err(|_| GrantError::Signature)?;
    let claims = hellas_attestation::verify_apple_provider_genesis(&provider.genesis, &credential)
        .map_err(|_| GrantError::Signature)?;
    if claims.cd_hash != identity.cd_hash {
        return Err(GrantError::Signature);
    }
    Ok(())
}

/// Whether a resource revision preserves work already admitted under its old terms.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigChange {
    #[default]
    Keep,
    Release,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantPolicy {
    pub resource: hellas_auth::authority::ResourceId,
    pub account: hellas_auth::authority::ResourceId,
    pub revision: Revision,
    pub name: String,
    #[serde(default)]
    pub config_change: ConfigChange,
    /// The provider's registered render target for this resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_evaluator: Option<String>,
    #[serde(with = "policy_bytes")]
    pub invocation_policy: InvocationPolicy,
    pub http: Option<super::resource::HttpResource>,
    pub responses: Option<hellas_rpc::protocol::invocation::responses::ResponsesResource>,
    pub pricing: super::pricing::Pricing,
}
impl GrantPolicy {
    /// The paid channel signs only its invocation policy. Include the same
    /// request terms that the grant signs in its resource terms.
    pub fn paid_invocation_policy(&self) -> InvocationPolicy {
        use hellas_rpc::protocol::invocation::fetch::{SharedResource, SharedTerms};
        let mut policy = self.invocation_policy.clone();
        for entry in &mut policy.admissions {
            let Admission::Fetch { admission } = entry else {
                continue;
            };
            let terms = match admission.contract.schema() {
                hellas_rpc::FetchSchema::StatelessResponsesV1 => {
                    self.responses.clone().map(SharedTerms::Responses)
                }
                hellas_rpc::FetchSchema::HttpV1 => self
                    .http
                    .as_ref()
                    .map(|http| SharedTerms::Http(http.template())),
            };
            admission.resource = terms.map(|terms| {
                Box::new(SharedResource {
                    resource: self.resource,
                    terms,
                })
            });
        }
        policy
    }

    pub fn render_evaluators(&self) -> std::collections::BTreeSet<&str> {
        if let Some(evaluator) = self.backend_evaluator.as_deref() {
            return [evaluator].into();
        }
        self.invocation_policy
            .compute_rules()
            .filter_map(|rule| rule.evaluator.as_deref())
            .collect()
    }

    pub(crate) fn changed(&self, previous: Option<&Self>) -> Result<Option<Self>, GrantError> {
        let mut next = self.clone();
        if let Some(old) = previous {
            next.revision = old.revision;
            next.pricing.revision = old.pricing.revision;
            if next.pricing != old.pricing {
                next.pricing.revision = old.pricing.revision.next().ok_or(GrantError::Limits)?;
            }
            if next == *old {
                return Ok(None);
            }
            next.revision = old.revision.next().ok_or(GrantError::Limits)?;
        }
        Ok(Some(next))
    }

    pub fn validate(&self) -> Result<(), GrantError> {
        if self.revision.0 == 0 || self.name.is_empty() || self.name.len() > 64 {
            return Err(GrantError::Malformed);
        }
        self.invocation_policy
            .validate()
            .map_err(|_| GrantError::Malformed)?;
        if let Some(evaluator) = &self.backend_evaluator {
            hellas_rpc::Application::new(
                evaluator.clone(),
                hellas_rpc::protocol::invocation::compute::ADAPTOR,
            )
            .map_err(|_| GrantError::Malformed)?;
            if !self
                .invocation_policy
                .compute_rules()
                .any(|r| r.evaluator.as_ref().is_none_or(|e| e == evaluator))
            {
                return Err(GrantError::Malformed);
            }
        }
        self.pricing.validate().map_err(|_| GrantError::Limits)?;
        // A price needs a reservation that bounds its meter; input tokens have
        // only a floor (see `budget::overran`).
        if self.pricing.rates.as_ref().is_some_and(|rates| {
            rates
                .iter()
                .any(|rate| !self.supports(rate.meter) || input(rate.meter))
        }) {
            return Err(GrantError::Limits);
        }
        let fetch: Vec<_> = self
            .invocation_policy
            .admissions
            .iter()
            .filter_map(|a| match a {
                Admission::Fetch { admission } => Some(admission),
                _ => None,
            })
            .collect();
        let responses = fetch
            .iter()
            .any(|a| a.contract.schema() == hellas_rpc::FetchSchema::StatelessResponsesV1);
        let http = fetch
            .iter()
            .any(|a| a.contract.schema() == hellas_rpc::FetchSchema::HttpV1);
        if responses != self.responses.is_some()
            || http != self.http.is_some()
            || fetch.iter().any(|a| a.resource.is_some())
        {
            return Err(GrantError::Malformed);
        }
        if (self.responses.is_some() || self.http.is_some())
            && fetch
                .iter()
                .any(|a| !matches!(a.route, FetchRoutePolicy::SealedRoute { .. }))
        {
            return Err(GrantError::OutOfScope);
        }
        if let Some(resource) = &self.responses {
            resource.validate().map_err(|_| GrantError::Malformed)?;
            // Each output token can stream as an event; a cap the event limit
            // cannot carry lets an ordinary long answer end as a failure.
            if fetch.iter().any(|a| {
                resource.max_output_tokens
                    > hellas_rpc::protocol::invocation::responses::max_output_cap(
                        a.limits.max_output_events,
                    )
            }) {
                return Err(GrantError::OutputCap);
            }
        }
        if let Some(resource) = &self.http {
            resource.validate().map_err(|_| GrantError::Malformed)?;
        }

        Ok(())
    }
    /// A limit this resource can enforce. Input tokens are known only after
    /// a request ran, so only calendar and total windows can count them.
    pub fn check_limit(&self, limit: &Limit) -> Result<(), GrantError> {
        if !self.supports(limit.meter) {
            return Err(GrantError::Limits);
        }
        if input(limit.meter) && matches!(limit.window, Window::Held | Window::Bucket { .. }) {
            return Err(GrantError::InputWindow);
        }
        Ok(())
    }
    pub fn supports(&self, meter: Meter) -> bool {
        if meter == Meter::UsdMicros {
            return self.pricing.rates.is_some();
        }
        match meter {
            Meter::Requests => true,
            Meter::InputTokens | Meter::CachedInputTokens | Meter::OutputTokens => {
                self.responses.is_some()
                    || self
                        .http
                        .as_ref()
                        .is_some_and(|r| r.accounting != super::resource::AccountingProfile::None)
            }
            Meter::DeviceMillis | Meter::UsdMicros => false,
        }
    }
}
/// Input meters, known only after a request ran.
fn input(meter: Meter) -> bool {
    matches!(meter, Meter::InputTokens | Meter::CachedInputTokens)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantDef {
    pub id: GrantId,
    pub revision: Revision,
    pub budget: BudgetNode,
    pub policies: Vec<GrantPolicy>,
    pub max_job_millis: NonZeroU64,
    pub enabled: bool,
    pub allow_account_backed: bool,
}
impl GrantDef {
    pub fn validate(&self) -> Result<(), GrantError> {
        if self.revision.0 == 0
            || !matches!(self.budget, BudgetNode::Subject { .. })
            || self.policies.is_empty()
            || self.policies.len() > MAX_WORK_POLICIES
        {
            return Err(GrantError::Limits);
        }
        let mut names = std::collections::BTreeSet::new();
        let mut policies = std::collections::BTreeSet::new();
        for policy in &self.policies {
            policy.validate()?;
            if !names.insert(&policy.name) || !policies.insert(policy.resource) {
                return Err(GrantError::Malformed);
            }
            let account_backed = policy.invocation_policy.admissions.iter().any(|a| match a {
                Admission::Compute(_) => false,
                Admission::Fetch { admission } => {
                    admission.contract.schema() == hellas_rpc::FetchSchema::StatelessResponsesV1
                        || policy.http.as_ref().is_none_or(|r| r.account_backed)
                }
            });
            if !self.allow_account_backed && account_backed {
                return Err(GrantError::AccountBacked);
            }
        }
        Ok(())
    }
    pub fn admit(&self) -> Result<(), GrantError> {
        if self.enabled {
            Ok(())
        } else {
            Err(GrantError::Paused)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    #[serde(with = "network")]
    pub network: NetworkId,
    #[serde(with = "provider_bytes")]
    pub provider: ProviderEnrollmentBundle,
    pub grant: GrantDef,
    pub generation: u64,
    pub sequence: u64,
    pub valid_until: UnixMillis,
    pub addresses: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOffer {
    offer: Offer,
    signature: Signature,
}
impl SignedOffer {
    pub fn sign(offer: Offer, key: &ProducerSigningKey) -> Result<Self, GrantError> {
        offer.validate()?;
        if key.public_key() != PublicKey::Secp256k1(grant_producer(&offer.provider)?.to_bytes()) {
            return Err(GrantError::Signature);
        }
        let signature = key
            .sign_digest(offer.digest()?)
            .map_err(|_| GrantError::Signature)?;
        let signed = Self { offer, signature };
        if signed.encode()?.len() > MAX_OFFER_BYTES {
            return Err(GrantError::StateCapacity);
        }
        Ok(signed)
    }
    pub fn offer(&self) -> &Offer {
        &self.offer
    }
    pub fn encode(&self) -> Result<Vec<u8>, GrantError> {
        canonical_dag_cbor(self).map_err(|_| GrantError::Malformed)
    }
    pub fn decode(bytes: &[u8], now: UnixMillis) -> Result<Self, GrantError> {
        let signed: Self =
            decode_canonical_bounded(bytes, MAX_OFFER_BYTES).map_err(|error| match error {
                BoundedCborError::InputLimit => GrantError::StateCapacity,
                _ => GrantError::Malformed,
            })?;
        signed.offer.validate()?;
        hellas_auth::signature::verify_digest_signature(
            &PublicKey::Secp256k1(grant_producer(&signed.offer.provider)?.to_bytes()),
            &signed.signature,
            signed.offer.digest()?,
        )
        .map_err(|_| GrantError::Signature)?;
        if signed.offer.valid_until <= now {
            return Err(GrantError::Expired);
        }
        Ok(signed)
    }
}
impl Offer {
    fn validate(&self) -> Result<(), GrantError> {
        check_grant_provider(&self.provider)?;
        self.grant.validate()?;
        if self.addresses.len() > 16
            || self.addresses.iter().any(|a| a.len() > 512)
            || self.sequence == 0
        {
            return Err(GrantError::Malformed);
        }
        Ok(())
    }
    fn digest(&self) -> Result<Digest, GrantError> {
        let body = canonical_dag_cbor(self).map_err(|_| GrantError::Malformed)?;
        Ok(hellas_channel::model::work::xfh(
            b"hellas.work.offer.v2",
            &[&body],
        ))
    }
    pub fn channel(&self, client: ChannelClient) -> ChannelId {
        grant_channel_id(
            self.network,
            self.provider.content_id(),
            self.grant.id,
            client,
            self.generation,
        )
    }
}

mod policy_bytes {
    use super::*;
    pub fn serialize<S: Serializer>(p: &InvocationPolicy, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&p.canonical_bytes().map_err(serde::ser::Error::custom)?)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<InvocationPolicy, D::Error> {
        InvocationPolicy::from_canonical_bytes(&serde_bytes::ByteBuf::deserialize(d)?)
            .map_err(D::Error::custom)
    }
}
