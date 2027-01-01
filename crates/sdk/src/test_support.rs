//! A funded, metadata-only Fetch channel for SDK boundary tests.
use hellas_private::Durability::Crash;
use hellas_private::StoreLocation;
// Client and provider feature suites use different parts of this fixture.
pub(crate) use crate::provider::tests::host::{Host, RemoteHost, provider_enrollment};
use crate::work_config::WorkConfig;
use hellas_auth::ProducerSigningKey;
use hellas_chain::genesis::{ChainProfile, CustomChainFile};

pub(crate) fn chain_dir(
    home: &std::path::Path,
    network: NetworkId,
) -> hellas_chain::chain_dir::ChainDir {
    let known = ChainProfile::known(hellas_chain::genesis::Chain::Devnet);
    if network.as_str() == known.network_id() {
        return hellas_chain::chain_dir::ChainDir::new(
            &StoreLocation::from_home(home, Crash),
            &known,
        );
    }
    let mut genesis = known.genesis().clone();
    genesis.network_id = network.as_str().into();
    chain_dir_with_genesis(home, &genesis)
}

pub(crate) fn chain_dir_with_genesis(
    home: &std::path::Path,
    genesis: &hellas_chain::genesis::Genesis,
) -> hellas_chain::chain_dir::ChainDir {
    use commonware_cryptography::{Hasher as _, Sha256};
    let known = ChainProfile::known(hellas_chain::genesis::Chain::Devnet);
    let genesis_json = serde_json::to_string(genesis).unwrap();
    let mut trust = known.trust().clone();
    trust.network_id = genesis.network_id.clone();
    trust.genesis_sha256 = hex::encode(Sha256::hash(&[genesis_json.as_bytes()]));
    let profile = ChainProfile::custom(CustomChainFile {
        trust,
        validators: vec!["ws://unused.invalid".into()],
        genesis_json,
    })
    .unwrap();
    hellas_chain::chain_dir::ChainDir::new(&StoreLocation::from_home(home, Crash), &profile)
}

#[cfg(all(test, feature = "integration-tests"))]
pub(crate) fn chain_dir_with_variant(
    home: &std::path::Path,
    network: NetworkId,
    variant: u64,
) -> hellas_chain::chain_dir::ChainDir {
    let known = ChainProfile::known(hellas_chain::genesis::Chain::Devnet);
    let mut genesis = known.genesis().clone();
    genesis.network_id = network.as_str().into();
    genesis.allocations[0].balance += variant;
    chain_dir_with_genesis(home, &genesis)
}
use hellas_channel::model::setup::{ObservedChannel, ReadyChannel, WorkChannelDescriptor};
use hellas_channel::model::work::{PaidChannelPolicy, private_policy_commitment};
use hellas_channel::work::{ClientService, JobProposal, WorkService};
use hellas_channel::work_store::{
    ChannelStore, Role, SetupDriver, SetupOrigin, SetupResources, SetupState, Setups,
};
use hellas_kernel::{
    BlockHeight, Decode as _, Edge, Key, List, NetworkId, Parties, PartyKeys, Secp256k1Signer,
    Side, TermsHash,
};
use hellas_rpc::protocol::invocation::fetch::{FetchAdmission, FetchLimits, FetchRoutePolicy};
use hellas_rpc::protocol::invocation::{Admission, InvocationPolicy, Limits};
use hellas_rpc::{Assurance, Retention};

pub(crate) use crate::test_identity::{address, enrollment};

pub(crate) const PRICE: u64 = 10;

pub(crate) async fn application_profile(
    node: &hellas_authority::node::NodeCoordinator,
    administrator: &hellas_auth::authority::CredentialSecret,
    subject: hellas_auth::authority::PrincipalId,
    allowance: hellas_auth::authority::GrantId,
) -> std::sync::Arc<crate::node_control::profile::ClientProfile> {
    let credential =
        crate::test_node::execution_credential(node, administrator, subject, allowance).await;
    let caller = hellas_authority::test_support::session(node, administrator).await;
    std::sync::Arc::new(crate::node_control::profile::ClientProfile {
        authority: caller.authority(),
        authorization: crate::test_node::EXECUTION_AUTHORIZATION,
        credential,
        local: None,
    })
}
/// A request to the test resource exactly as the gateway re-encodes it. Its
/// body is `{"input":"sdk-private-request","max_output_tokens":8,"model":"fixture","store":false}`.
pub(crate) const BODY: &[u8] = br#"{"url":"https://api.openai.com/v1/responses","method":"POST","headers":[],"body_base64":"eyJpbnB1dCI6InNkay1wcml2YXRlLXJlcXVlc3QiLCJtYXhfb3V0cHV0X3Rva2VucyI6OCwibW9kZWwiOiJmaXh0dXJlIiwic3RvcmUiOmZhbHNlfQ==","tls":{"roots":{"mode":"web_pki"},"spki_sha256":[]},"max_response_bytes":4096}"#;
const HORIZON: u64 = 500;

pub(crate) struct PaidFixture {
    pub root: tempfile::TempDir,
    pub payment: Edge,
    pub descriptor: WorkChannelDescriptor,
    pub config: WorkConfig,
    pub policy: hellas_channel::model::setup::ProviderChannelPolicy,
    pub proposal: hellas_channel::model::bundle::ChannelSetup,
}

pub(crate) fn signer(byte: u8) -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([byte; 32]).unwrap()
}

impl PaidFixture {
    pub fn new() -> Self {
        Self::on_network(NetworkId::new("sdk-paid-test").unwrap())
    }

    pub fn on_network(network: NetworkId) -> Self {
        Self::with_funding(network, [11, 12])
    }

    pub fn with_funding(network: NetworkId, coins: [u8; 2]) -> Self {
        let root = tempfile::tempdir().unwrap();
        let channel_policy = PaidChannelPolicy::one_way(40, 40);
        let mut terms = hellas_channel::test_support::channel::payment_terms();
        terms.parties = Parties::new(
            PartyKeys::sole(signer(1).party_key()),
            PartyKeys::sole(signer(2).party_key()),
        );
        terms.horizon = BlockHeight::new(HORIZON);
        terms.timing.admission = 49;
        terms.timing.evidence = terms.timing.admission
            + terms.timing.dispatch
            + terms.timing.delivery
            + terms.timing.filing;
        terms.private_policy_commitment =
            private_policy_commitment(network, &[9; 32], &channel_policy);
        let ids = coins.map(|k| hellas_kernel::CoinId::from_bytes([k; 32]));
        let funding = hellas_kernel::Funding::new(
            List::take([ids[0]; hellas_kernel::MAX_PARTY_INPUTS], 1),
            List::take([ids[1]; hellas_kernel::MAX_PARTY_INPUTS], 1),
        );
        let proposal =
            hellas_channel::model::bundle::ChannelSetup::offer(network, funding, terms).unwrap();
        let policy = hellas_channel::model::setup::ProviderChannelPolicy {
            timing: terms.timing,
            fixed_price: fixed_price(),
            network,
            policy_salt: [9; 32],
            channel_policy,
            invocation_policy: work_policy(),
        };
        let descriptor = policy.admit(proposal.edge(), terms).unwrap();
        let value = terms.side.iter().map(|s| s.cap + s.deposit).sum();
        let payment = edge(
            value,
            0,
            signer(1).party_key(),
            signer(2).party_key(),
            terms.hash(),
            0b1100,
        );
        let config = WorkConfig {
            chain: chain_dir(root.path(), network),
            database: hellas_storage::home::HomeDatabase::at(&StoreLocation::for_test(root.path())),
        };
        Self {
            root,
            payment,
            descriptor,
            config,
            policy,
            proposal,
        }
    }

    pub async fn buyer_opening(
        &self,
        setups: &Setups,
        owner: hellas_auth::authority::PrincipalId,
        provider: iroh::EndpointId,
        resources: SetupResources,
    ) -> (SetupDriver, SetupState) {
        use hellas_channel::model::{
            bundle::ChannelSetup,
            offer::{PaidOffer, SignedPaidOffer},
        };
        let delegate = resources.signer.party_key();
        let mut terms = *self.proposal.terms();
        terms.parties = Parties::new(
            PartyKeys::new(
                Key::from_bytes(*owner.as_bytes()),
                delegate,
                hellas_kernel::CoinDelegation::Plain(delegate),
            ),
            terms.parties.get(Side::B),
        );
        let proposal =
            ChannelSetup::offer(self.policy.network, self.proposal.funding().clone(), terms)
                .unwrap();
        let offer = PaidOffer {
            provider: enrollment(provider).0,
            proposal,
            policy: self.policy.clone(),
        };
        let offer = SignedPaidOffer::sign(offer, &signer(2)).unwrap();
        let peer = hellas_wire::peers::PeerId::from_bytes(*provider.as_bytes());
        setups.create(peer, offer, resources).await.unwrap()
    }

    pub async fn store(&self, role: Role) -> ChannelStore {
        let name = if role == Role::Client {
            "client"
        } else {
            "provider"
        };
        let root = self.root.path().join(name);
        let location = StoreLocation::for_test(&root);
        let content = hellas_channel::test_support::channel::content_store(&root).await;
        let store = hellas_channel::test_support::channel::open_channel(
            &location,
            self.descriptor.channel().clone(),
            if role == Role::Client {
                Side::A
            } else {
                Side::B
            },
            SetupOrigin {
                edge: self.descriptor.channel().edge(),
                height: 1,
                payload: hellas_channel::test_support::channel::payload_at(1),
            },
            content.clone(),
        )
        .await
        .unwrap();
        content.finish_recovery().await.unwrap();
        store
    }

    /// One fresh certified read of the fixture channel at `height`.
    pub fn observed<'a>(
        &'a self,
        height: u64,
        record: Option<&'a hellas_kernel::ChannelRecord>,
    ) -> ObservedChannel<'a> {
        hellas_channel::test_support::channel::observed_at(height, &self.payment, record)
    }

    pub async fn advance_observer(
        &self,
        observer: &hellas_channel::work::ChannelObserver,
        height: u64,
    ) {
        let observed = self.observed(height, None);
        observer.drive().unwrap().observe(&observed).await.unwrap();
        observer
            .observe_ready(self.descriptor.check_ready(&observed).unwrap())
            .await
            .unwrap();
    }

    fn ready(&self) -> ReadyChannel {
        self.descriptor
            .check_ready(&self.observed(1, None))
            .unwrap()
    }

    /// Open both channels before either side samples the first certified observation.
    pub async fn services(&self) -> (ClientService, WorkService) {
        let store = self.store(Role::Client).await;
        let provider = self.provider().await;
        (self.client_from_store(store).await, provider)
    }

    pub async fn client(&self) -> ClientService {
        self.client_from_store(self.store(Role::Client).await).await
    }

    pub async fn client_from_store(&self, store: ChannelStore) -> ClientService {
        let ready = self.ready();
        let endpoint =
            hellas_channel::test_support::channel::endpoint(ready.clone(), store, signer(1))
                .unwrap();
        hellas_channel::test_support::channel::client_service(endpoint, ready).await
    }

    pub async fn provider(&self) -> WorkService {
        let store = self.store(Role::Provider).await;
        let endpoint =
            hellas_channel::test_support::channel::endpoint(self.ready(), store, signer(2))
                .unwrap();
        WorkService::new(hellas_channel::test_support::context(), endpoint)
    }

    pub fn proposal(&self) -> JobProposal {
        let events = hellas_rpc::fetch::build_input_events_with_retention(
            hellas_rpc::fetch::FetchTarget::Generic,
            "openai",
            "responses",
            BODY,
            hellas_rpc::FetchContract::http().unwrap().manifest_id(),
            Assurance::ProducerSigned,
            &ProducerSigningKey::from_secret_bytes([1; 32]).unwrap(),
            Retention::Ephemeral,
        )
        .unwrap();
        JobProposal {
            prepared_input: hellas_rpc::protocol::invocation::fetch::prepare(
                &events,
                &hellas_rpc::FetchContract::http().unwrap(),
                ProducerSigningKey::from_secret_bytes([2; 32])
                    .unwrap()
                    .public_key(),
                work_policy().canonical_bytes().unwrap(),
                [1; 32],
            )
            .unwrap(),
        }
    }
}

fn edge(
    value: u64,
    reserve: u64,
    party_a: Key,
    party_b: Key,
    terms: TermsHash,
    allowed: u8,
) -> Edge {
    // Canonical kernel edges, including their close permissions.
    let mut bytes = vec![1, 5];
    bytes.extend_from_slice(&value.to_be_bytes());
    bytes.extend_from_slice(&reserve.to_be_bytes());
    bytes.extend_from_slice(&[1, 2]);
    bytes.extend_from_slice(&[0; 32]);
    bytes.extend_from_slice(&[1, 1]);
    bytes.extend_from_slice(&HORIZON.to_be_bytes());
    bytes.extend_from_slice(&[1, 3]);
    // Each party: owner, signer, and an absent payout delegate.
    for party in [party_a, party_b] {
        bytes.extend_from_slice(&party.to_bytes());
        bytes.extend_from_slice(&party.to_bytes());
        bytes.push(0);
    }
    bytes.extend_from_slice(terms.as_bytes());
    bytes.push(allowed);
    Edge::decode_exact(&bytes).unwrap()
}

/// The metadata-only Fetch policy this fixture's channel admits.
pub(crate) fn work_policy() -> InvocationPolicy {
    InvocationPolicy {
        admissions: vec![Admission::Fetch {
            admission: FetchAdmission {
                resource: None,
                contract: hellas_rpc::FetchContract::http().unwrap(),
                route: FetchRoutePolicy::sealed_route("openai", "responses").unwrap(),
                limits: FetchLimits {
                    max_request_body_bytes: 4096,
                    max_output_events: 64,
                    max_spool_bytes: 65536,
                    max_encoded_result_frame: 65536,
                    max_encoded_prepared_input: 65536,
                },
            },
        }],
        limits: Limits {
            max_upload_bytes: 65536,
            max_output_bytes: 16384,
            max_steps: 1,
            execution_timeout_ms: 60_000,
        },
    }
}

fn fixed_price() -> u64 {
    PRICE
}

/// Exercise the actual generic upload path before reference-only acceptance.
pub async fn accept_uploaded(
    fixture: &PaidFixture,
    service: &hellas_channel::work::WorkService,
    client: &hellas_channel::work::ClientService,
    request: &hellas_rpc::pb::work::AcceptWorkRequest,
) -> hellas_rpc::pb::work::AcceptWorkResponse {
    let (wire, upload) = upload_paid_input(fixture, service, client, request).await;
    let response = service.accept(&wire, None).await.unwrap();
    drop(upload);
    async {
        while service.content_upload_count().await.unwrap() != 0 {
            tokio::task::yield_now().await;
        }
    }
    .await;
    response
}

pub async fn upload_paid_input(
    fixture: &PaidFixture,
    service: &hellas_channel::work::WorkService,
    client: &hellas_channel::work::ClientService,
    request: &hellas_rpc::pb::work::AcceptWorkRequest,
) -> (
    hellas_rpc::pb::work::AcceptWorkRequest,
    hellas_channel::work::admission::CancelOnFailure,
) {
    use hellas_channel::model::work::{WorkAuthorization, signing_hash, work_id};
    let authorization = WorkAuthorization::decode_exact(&request.authorization).unwrap();
    let id = work_id(fixture.descriptor.channel(), &authorization);
    let bytes = client
        .with_state(|state| state.job_by_id(id).unwrap().prepared_input().to_vec())
        .await
        .unwrap();
    let (wire, mut frames) = hellas_channel::test_support::channel::input_uploads(
        fixture.descriptor.channel(),
        request,
        &bytes,
    );
    if let Some(hellas_rpc::pb::content::upload_request::Part::Open(open)) = &mut frames[0].part {
        let opening = open.work.as_mut().unwrap();
        opening.binding_signature = signer(1)
            .sign(signing_hash(hellas_channel::job::opening_digest(
                opening, &[7; 32],
            )))
            .as_bytes()
            .to_vec();
    }
    let connection = hellas_channel::work::admission::Cancellation::new();
    let _stop = hellas_channel::work::admission::CancelOnFailure(vec![connection.clone()]);
    upload_frames(frames, async |requests| {
        service
            .upload_stream(
                requests,
                hellas_wire::TransportContext {
                    open_exporter: Some([7; 32]),
                    ..Default::default()
                },
                connection.clone(),
            )
            .await
    })
    .await
    .expect("fresh positive acceptance completes its content upload");
    (wire, _stop)
}

/// Drive one real generic stream, respecting complete-on-Open for cached objects.
pub async fn upload_frames(
    frames: Vec<hellas_rpc::pb::content::UploadRequest>,
    open: impl AsyncFnOnce(
        std::pin::Pin<
            Box<
                dyn futures::Stream<
                        Item = Result<
                            hellas_rpc::pb::content::UploadRequest,
                            hellas_wire::WireStatus,
                        >,
                    > + Send,
            >,
        >,
    ) -> Result<
        hellas_rpc::call::ResponseStream<hellas_rpc::pb::content::UploadResponse>,
        hellas_wire::WireStatus,
    >,
) -> Result<(), hellas_wire::WireStatus> {
    use futures::StreamExt as _;
    use hellas_rpc::pb::content::upload_request::Part;
    let mut frames = frames.into_iter();
    let (send, receive) = futures::channel::mpsc::unbounded();
    send.unbounded_send(Ok(frames.next().unwrap())).unwrap();
    let mut replies = open(Box::pin(receive)).await?;
    loop {
        let reply = replies.next().await.expect("one answer per sent frame")?;
        match frames.find(|frame| !reply.complete || matches!(frame.part, Some(Part::Open(_)))) {
            Some(frame) => send.unbounded_send(Ok(frame)).unwrap(),
            None => {
                drop(send);
                return hellas_channel::test_support::drive_upload(Ok(replies)).await;
            }
        }
    }
}

/// A one-backend daemon fixture; production callers supply the document's map.
pub fn gateway(
    backend: crate::Backend,
    evaluator: Option<String>,
    signer: std::sync::Arc<hellas_auth::ProducerSigningKey>,
) -> std::sync::Arc<crate::ExecutorGateway> {
    crate::ExecutorGateway::new(
        [(
            "test".into(),
            crate::BackendEntry {
                backend,
                evaluator,
                max_in_flight: std::num::NonZeroUsize::new(32).unwrap(),
            },
        )]
        .into(),
        signer,
        hellas_channel::test_support::context(),
    )
}

pub fn jobs() -> std::sync::Arc<hellas_gateway::jobs::Jobs> {
    std::sync::Arc::new(hellas_gateway::jobs::Jobs::new(
        Default::default(),
        hellas_channel::test_support::context(),
    ))
}
pub fn job() -> std::sync::Arc<hellas_gateway::jobs::Job> {
    request_job(&jobs())
}
pub fn request_job(
    jobs: &std::sync::Arc<hellas_gateway::jobs::Jobs>,
) -> std::sync::Arc<hellas_gateway::jobs::Job> {
    jobs.admit(&hellas_gateway::jobs::Request {
        origin: hellas_gateway::jobs::Origin::Local,
        method: "POST".into(),
        path: "/test".into(),
    })
    .unwrap()
}

pub(crate) use hellas_gateway::test_server as server;

/// A fake HIP gfx1151 device, so daemon tests run local backends on hosts
/// without a GPU. It has no CUDA device.
#[cfg(feature = "compute")]
pub(crate) fn open_gpu(
    dialect: hellas_executor::GpuDialect,
) -> Result<hellas_executor::catena::Gpu, String> {
    match dialect {
        hellas_executor::GpuDialect::Hip => Ok(hellas_executor::catena::Gpu {
            dialect,
            ordinal: 0,
            arch: "gfx1151".into(),
        }),
        hellas_executor::GpuDialect::Cuda => Err("no CUDA device".into()),
    }
}
