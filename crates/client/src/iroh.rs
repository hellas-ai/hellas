//! Native transport discovery and connection-bound provider authentication.
use crate::error::ClientContext;
use crate::{ClientError, ClientResult};
use hellas_attestation::{
    AnchorTime, AppleCredential, ApplePolicy, RegisteredAppleCredential, apple_app_attest_root_ca,
};
use hellas_auth::{Digest, PublicKey};
use hellas_rpc::pb::execute::{OpenRequest, OpenResponse, open_response};
use hellas_rpc::{
    AppleAppAttestEnrollment, Assurance, ContentId, PlatformCredential, PlatformEnrollment,
    ProviderEnrollmentBundle, RootKind, RootProof,
};
use hellas_storage::home::HomeDatabase;
use hellas_wire::iroh::IrohTransport;
use hellas_wire::iroh::swarm::{DhtBackend, MdnsBackend, PeerExchangeBackend, ServiceRegistry};
use hellas_wire::{Metadata, MethodMarker, PeerIdentity, ServiceMarker, StreamTransport};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use std::sync::{Arc, Mutex};

mod address;
pub use address::{ProviderAddress, ProviderAddressError};

#[derive(Clone)]
pub struct ProviderTrustAnchor {
    pub expected_genesis: ContentId,
    pub required_assurance: Assurance,
    policy: ApplePolicy,
    database: HomeDatabase,
    credential: Arc<Mutex<Option<RegisteredAppleCredential>>>,
}

impl ProviderTrustAnchor {
    pub fn new(
        expected_genesis: ContentId,
        required_assurance: Assurance,
        policy: ApplePolicy,
        database: HomeDatabase,
    ) -> Self {
        Self {
            expected_genesis,
            required_assurance,
            policy,
            database,
            credential: Arc::new(Mutex::new(None)),
        }
    }

    #[cfg(feature = "grant")]
    pub(crate) fn require_job(
        &mut self,
        job: &crate::job::Job,
        provider: &ProviderEnrollmentBundle,
    ) -> ClientResult<()> {
        let (assurance, policy) = job
            .required_trust(self.required_assurance, &self.policy)
            .map_err(|error| ClientError::source("provider trust requirements", error))?;
        if assurance != self.required_assurance || policy != self.policy {
            // A credential registered against another policy cannot be reused.
            let narrowed = Self::new(
                self.expected_genesis,
                assurance,
                policy,
                self.database.clone(),
            );
            narrowed.verify_enrollment(provider)?;
            *self = narrowed;
        }
        Ok(())
    }

    pub fn policy(&self) -> &ApplePolicy {
        &self.policy
    }

    fn registered_credential(
        &self,
        enrollment: &AppleAppAttestEnrollment,
    ) -> ClientResult<RegisteredAppleCredential> {
        let mut registered = self.credential.lock().map_err(|_| {
            ClientError::protocol("provider App Attest enrollment credential cache is unavailable")
        })?;
        let credential = AppleCredential {
            attestation: enrollment.attestation_object.clone(),
            client_data_hash: enrollment.client_data_hash,
        };
        if let Some(existing) = registered.as_ref() {
            if existing.id != credential.content_id() {
                return Err(ClientError::protocol(
                    "provider App Attest enrollment changed after registration",
                ));
            }
            return Ok(existing.clone());
        }
        let verified = self
            .policy
            .register(
                &credential,
                apple_app_attest_root_ca(),
                AnchorTime(enrollment.validation_time),
            )
            .map_err(|source| {
                ClientError::source("provider App Attest enrollment registration failed", source)
            })?;
        *registered = Some(verified.clone());
        Ok(verified)
    }
}

impl std::fmt::Debug for ProviderTrustAnchor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderTrustAnchor")
            .field("expected_genesis", &self.expected_genesis)
            .field("required_assurance", &self.required_assurance)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl PartialEq for ProviderTrustAnchor {
    fn eq(&self, other: &Self) -> bool {
        self.expected_genesis == other.expected_genesis
            && self.required_assurance == other.required_assurance
            && self.policy == other.policy
            && self.database == other.database
            && Arc::ptr_eq(&self.credential, &other.credential)
    }
}
impl Eq for ProviderTrustAnchor {}

impl ProviderTrustAnchor {
    /// Verify reusable enrollment evidence, without advancing a live assertion
    /// counter. Every remote connection must additionally authenticate Open.
    pub fn verify_enrollment(&self, bundle: &ProviderEnrollmentBundle) -> ClientResult<()> {
        if bundle.content_id() != self.expected_genesis {
            return Err(ClientError::protocol("provider genesis pin mismatch"));
        }
        let genesis = &bundle.genesis;
        let statement = &genesis.statement;
        if (self.required_assurance == Assurance::AppleAppAttest || self.policy.has_explicit_pins())
            && statement.root_kind != RootKind::SecureEnclave
        {
            return Err(ClientError::protocol(
                "Apple App Attest assurance requires a Secure Enclave provider root",
            ));
        }
        match (&statement.root_kind, &genesis.root_proof, &bundle.platform) {
            (RootKind::Software, RootProof::Software(signature), PlatformEnrollment::Absent)
                if statement.platform_credential == PlatformCredential::Absent =>
            {
                hellas_auth::signature::verify_digest_signature(
                    &statement.root_public_key,
                    signature,
                    Digest::hash(&statement.canonical_bytes()),
                )
                .map_err(|e| {
                    ClientError::source("provider enrollment root signature is invalid", e)
                })?;
            }
            (
                RootKind::SecureEnclave,
                RootProof::AppleAppAttest(_),
                PlatformEnrollment::AppleAppAttest(enrollment),
            ) => {
                let credential = self.registered_credential(enrollment)?;
                hellas_attestation::verify_apple_provider_genesis(&bundle.genesis, &credential)
                    .and_then(|claims| self.policy.check_build(claims))
                    .map_err(|e| {
                        ClientError::source(
                            "provider enrollment root assertion or credential is invalid",
                            e,
                        )
                    })?;
            }
            _ => {
                return Err(ClientError::protocol(
                    "provider enrollment root evidence is inconsistent",
                ));
            }
        }
        Ok(())
    }
}

/// A remote dial target: the canonical iroh identity plus optional dial hints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteNodeTarget {
    pub addr: ::iroh::EndpointAddr,
    pub provider_trust: ProviderTrustAnchor,
}

impl RemoteNodeTarget {
    pub fn node_id(&self) -> ::iroh::EndpointId {
        self.addr.id
    }

    pub fn direct(node_id: ::iroh::EndpointId, provider_trust: ProviderTrustAnchor) -> Self {
        Self {
            addr: ::iroh::EndpointAddr::from(node_id),
            provider_trust,
        }
    }
}

/// Client discovery registry and its peer-exchange ingestion handle.
pub struct ClientDiscovery {
    pub registry: ServiceRegistry,
    pub peer_exchange: PeerExchangeBackend,
    pub mdns_subscribed: Result<tokio::sync::watch::Receiver<bool>, String>,
}

/// Build the native client discovery registry.
pub fn build_client_registry(endpoint: &::iroh::Endpoint) -> ClientResult<ClientDiscovery> {
    let dht = DhtBackend::new(endpoint).client_context("failed to start DHT discovery")?;
    let peer_exchange = PeerExchangeBackend::new();
    let mut registry = ServiceRegistry::new(endpoint);
    let mdns_subscribed = match MdnsAddressLookup::builder()
        .advertise(false)
        .build(endpoint.id())
    {
        Ok(mdns) => {
            endpoint
                .address_lookup()
                .client_context("iroh endpoint has no address lookup registry")?
                .add(mdns.clone());
            let (ready, subscribed) = tokio::sync::watch::channel(false);
            registry.add(MdnsBackend::new(mdns).notify_subscribed(ready));
            Ok(subscribed)
        }
        Err(error) => Err(format!("failed to start mDNS discovery: {error}")),
    };
    registry.add(dht);
    registry.add(peer_exchange.clone());

    Ok(ClientDiscovery {
        registry,
        peer_exchange,
        mdns_subscribed,
    })
}

/// Authenticates a provider on this live connection before disclosing a request.
pub async fn confidential_open<M>(
    transport: &IrohTransport,
    trust: &ProviderTrustAnchor,
) -> ClientResult<PublicKey>
where
    M: MethodMarker<Request = OpenRequest, Response = OpenResponse>,
{
    let (exporter, nonce, peer, response) = request_open::<M>(transport).await?;
    verify_open_response(
        trust,
        &exporter,
        &nonce,
        <M::Service as ServiceMarker>::ALPN.as_bytes(),
        peer,
        response,
    )
    .await
}

async fn request_open<M>(
    transport: &IrohTransport,
) -> ClientResult<([u8; 32], [u8; 32], PeerIdentity, OpenResponse)>
where
    M: MethodMarker<Request = OpenRequest, Response = OpenResponse>,
{
    let context = transport.context();
    let exporter = context.open_exporter.ok_or_else(|| {
        ClientError::protocol("live QUIC connection did not expose a confidential-open exporter")
    })?;
    let peer = context.peer.ok_or_else(|| {
        ClientError::protocol("live QUIC connection did not expose its remote peer identity")
    })?;
    let nonce: [u8; 32] = rand::random();
    let response = hellas_rpc::call::unary::<_, M>(
        transport,
        OpenRequest {
            nonce: nonce.to_vec(),
        },
        Metadata::new(),
    )
    .await
    .map_err(|status| ClientError::wire("provider declined confidential open", status))?;
    Ok((exporter, nonce, peer, response))
}

async fn verify_open_response(
    trust: &ProviderTrustAnchor,
    exporter: &[u8; 32],
    nonce: &[u8; 32],
    alpn: &[u8],
    peer: PeerIdentity,
    response: OpenResponse,
) -> ClientResult<PublicKey> {
    // The out-of-band pin is the trust anchor. Check it before interpreting
    // any attacker-controlled genesis fields or proof bytes.
    let actual_genesis = ContentId::hash(&response.provider_genesis);
    if actual_genesis != trust.expected_genesis {
        return Err(ClientError::protocol(format!(
            "provider genesis pin mismatch: expected {}, got {}",
            trust.expected_genesis, actual_genesis
        )));
    }

    let bundle = ProviderEnrollmentBundle::from_canonical_bytes(&response.provider_genesis)
        .map_err(|source| {
            ClientError::source("provider returned invalid enrollment bundle", source)
        })?;
    trust.verify_enrollment(&bundle)?;
    let genesis = &bundle.genesis;
    if genesis.statement.transport_public_key != PublicKey::Ed25519(peer.0) {
        return Err(ClientError::protocol(format!(
            "provider transport key mismatch: pinned genesis names {:?}, live QUIC peer is {peer:#}",
            genesis.statement.transport_public_key
        )));
    }
    let binding = hellas_rpc::open_proof_binding(
        exporter,
        nonce,
        &genesis.statement.producer_public_key,
        actual_genesis,
        alpn,
    );

    let producer_key = genesis.statement.producer_public_key;
    match genesis.statement.root_kind {
        RootKind::Software => {
            if !matches!(bundle.platform, PlatformEnrollment::Absent) {
                return Err(ClientError::protocol(
                    "software provider has unexpected platform enrollment",
                ));
            }
            let signature = match response.proof {
                Some(open_response::Proof::ProducerSignature(signature)) => signature,
                _ => {
                    return Err(ClientError::protocol(
                        "software provider open response is missing its producer signature",
                    ));
                }
            };
            let signature =
                hellas_rpc::signature_wire::signature_from_pb(signature).map_err(|source| {
                    ClientError::source("provider open signature is malformed", source)
                })?;
            hellas_auth::signature::verify_digest_signature(
                &genesis.statement.producer_public_key,
                &signature,
                binding,
            )
            .map_err(|source| {
                ClientError::source("provider open signature verification failed", source)
            })
        }
        RootKind::SecureEnclave => {
            let PlatformEnrollment::AppleAppAttest(enrollment) = &bundle.platform else {
                return Err(ClientError::protocol(
                    "Secure Enclave provider bundle has no Apple App Attest enrollment",
                ));
            };
            let assertion = match response.proof {
                Some(open_response::Proof::AppleAppAttestAssertion(assertion)) => assertion,
                _ => {
                    return Err(ClientError::protocol(
                        "Apple provider open response is missing its App Attest assertion",
                    ));
                }
            };
            let credential = trust.registered_credential(enrollment)?;
            let claims = trust
                .policy
                .verify_assertion(&assertion, binding.as_bytes(), &credential)
                .map_err(|source| {
                    ClientError::source(
                        "provider App Attest open assertion verification failed",
                        source,
                    )
                })?;
            let advanced = hellas_authority::work_store::advance_apple_counter(
                &trust.database,
                &credential.public_key,
                claims.counter,
            )
            .await
            .map_err(|source| {
                ClientError::source(
                    "provider App Attest open assertion counter advancement failed",
                    source,
                )
            })?;
            if !advanced {
                return Err(ClientError::protocol("assertion counter did not increase"));
            }
            Ok(())
        }
    }?;
    Ok(producer_key)
}

#[cfg(test)]
mod tests;
