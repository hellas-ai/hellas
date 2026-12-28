use super::*;
use hellas_auth::test_support::{
    Actor,
    actors::{AGENT, OPERATOR, STRANGER},
};
use hellas_authority::node::NodeCoordinator;
use hellas_authority::work_store::grant::NodeStore;
use hellas_channel::model::acceptance::ChainNotReady;
use hellas_channel::model::offer::{SignedPaidOffer, request_digest};
use hellas_channel::test_support::backend::{Backend, Completion, Reply};
use hellas_channel::work::{
    BackendFault, WorkBackend,
    admission::{CapacityDomain, WorkPermit},
};
use hellas_channel::work_store::{SetupAbort, SetupEnd, SetupStore};
use hellas_kernel::{Funding, List, Side};
use hellas_private::StoreLocation;
use hellas_rpc::pb::work::{
    ExchangeSetupRequest, OfferRefusalCode, RequestOfferRequest, RequestOfferResponse,
    exchange_setup_response, request_offer_response::Outcome,
};
use hellas_rpc::protocol::invocation::compute::{
    Arg, Bind, Call, Declared, OutputKind, Plan, Step, StepArg, Stop, ValueKind,
};
use hellas_rpc::protocol::invocation::{Admission, Limits};
use hellas_rpc::services::work_setup::{WorkSetup, WorkSetupServer};
use hellas_sdk::engine::{
    ExecutionError, ExecutionResult, ExecutionTarget, Payment, Session, Stored,
};
use hellas_sdk::paid_client::SessionOpenMode;
use hellas_sdk::paid_provider::{
    MountedSetup, MountedWork, WorkRunner, WorkRunnerConfig, WorkWatcher,
};
use hellas_sdk::work_router::WorkRouter;
use hellas_wire::{
    Dispatcher, Metadata, ServiceMarker, StreamTransport, WireStatus, iroh::IrohTransport,
};
use iroh::{Endpoint, EndpointAddr, TransportAddr, endpoint::presets};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

const JOB_PRICE: u64 = 20;
const FUNDING: u64 = 401;

/// The executor's own compile child, validation and signed driver over the
/// Hex-generated scalar C ABI, built for the host instead of a GPU. Only the
/// device is a double; it counts loads, and the source it compiles is read
/// from A's content store.
#[derive(Clone, Default)]
struct HostCompute(Arc<HostComputeState>);
#[derive(Default)]
struct HostComputeState {
    permits: std::sync::OnceLock<Arc<tokio::sync::Semaphore>>,
    calls: AtomicUsize,
    loads: AtomicUsize,
    store: std::sync::Mutex<Option<LocalStore>>,
    pause: AtomicBool,
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
}
impl HostCompute {
    fn calls(&self) -> usize {
        self.0.calls.load(SeqCst)
    }
    fn loads(&self) -> usize {
        self.0.loads.load(SeqCst)
    }
    async fn have(&self, object: hellas_rpc::ContentRef) -> bool {
        let store = self.0.store.lock().unwrap().clone();
        match store {
            Some(store) => store
                .open_verified(&Scope::Owner, object, None)
                .await
                .unwrap()
                .is_some(),
            None => false,
        }
    }
}
impl WorkBackend for HostCompute {
    fn try_admit(
        &self,
        backend: &hellas_channel::work::admission::BackendKey,
        _caller: hellas_auth::PublicKey,
    ) -> Result<WorkPermit, BackendFault> {
        let domain = backend.domain();
        if domain != CapacityDomain::Gpu {
            return Err(
                hellas_channel::work::admission::AdmissionError::Unsupported(domain).into(),
            );
        }
        let permits = self
            .0
            .permits
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(1)));
        Ok(WorkPermit::new(
            domain,
            permits.clone().try_acquire_owned().map_err(|_| {
                BackendFault::from(hellas_channel::work::admission::AdmissionError::Capacity)
            })?,
        ))
    }
    async fn execute(
        &self,
        input: hellas_channel::work::Admitted<PreparedInvocation>,
    ) -> Result<Vec<hellas_rpc::OutputEventEnvelope>, BackendFault> {
        use hellas_executor::catena::{assets::Assets, driver, program::BoundProgram};
        let (prepared, limits, content, admission) = input.into_parts_and_admission();
        let _running = admission
            .reserve(CapacityDomain::Gpu, async {
                self.try_admit(
                    &hellas_channel::work::admission::BackendKey::of(&prepared)?,
                    prepared.request.runner_public_key,
                )
            })
            .await?
            .dispatch(hellas_channel::test_support::current())
            .await?;
        self.0.calls.fetch_add(1, SeqCst);
        *self.0.store.lock().unwrap() = match &content.0 {
            LocalStore::Disk(store) => Some(LocalStore::Disk(store.clone())),
            _ => None,
        };
        if self.0.pause.load(SeqCst) {
            self.0.started.notify_one();
            self.0.release.notified().await;
        }
        let opened = BoundProgram::open(
            &content,
            &prepared,
            &limits,
            &hellas_client::model::evaluator(hellas_client::model::GpuDialect::Hip, "gfx1151"),
        )
        .await
        .map_err(|error| error.to_string());
        let state = self.0.clone();
        tokio::task::spawn_blocking(move || -> Result<_, String> {
            let dialect = hellas_executor::GpuDialect::Hip;
            let key = ProducerSigningKey::from_secret_bytes([2; 32]).unwrap();
            // As the executor does: a preparation failure, an invalid plan
            // included, is a signed Failed terminal.
            let (program, mut readers) = match opened.and_then(|(environment, sources, readers)| {
                BoundProgram::compile_cancellable(
                    environment,
                    sources,
                    &prepared,
                    &limits,
                    &std::env::current_exe().unwrap(),
                    &hellas_executor::catena::Cancellation::default(),
                    dialect,
                )
                .map(|program| (program, readers))
                .map_err(|error| error.to_string())
            }) {
                Ok(program) => program,
                Err(_) => {
                    return invocation::output::OutputStream::new(
                        &prepared.request,
                        &key,
                        invocation::MAX_INVOCATION_BYTES,
                    )
                    .and_then(|stream| stream.fail(invocation::output::FailureReason::Compilation))
                    .map(|(_, events)| events)
                    .map_err(|e| e.to_string());
                }
            };
            driver::execute_signed(
                &mut HostScalarDevice::new(state),
                &program,
                &prepared,
                &limits,
                &Assets::new(0, dialect),
                &Default::default(),
                &mut readers,
                &key,
                |_| Ok(()),
            )
            .map(|(_, events)| events)
            .map_err(|e| e.to_string())
        })
        .await
        .map_err(BackendFault::caused_by)?
        .map_err(|e| BackendFault::caused_by(hellas_executor::ExecutorError::Execution(e)))
    }
}

/// Compiles the generated C ABI with the host C++ compiler. The header
/// aborts on any GPU operation; there is no arithmetic model here.
struct HostScalarDevice {
    dir: tempfile::TempDir,
    library: Option<libloading::Library>,
    signatures: Vec<catena_lang::runtime::GeneratedFunction>,
    state: Arc<HostComputeState>,
}
impl HostScalarDevice {
    fn new(state: Arc<HostComputeState>) -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            library: None,
            signatures: vec![],
            state,
        }
    }
}
type DeviceResult<T> = Result<T, Box<dyn std::error::Error>>;
impl hellas_executor::catena::driver::Device for HostScalarDevice {
    fn load(
        &mut self,
        module: &catena_lang::runtime::RuntimeModule,
    ) -> DeviceResult<hellas_executor::catena::Cancellation> {
        self.state.loads.fetch_add(1, SeqCst);
        let dir = self.dir.path();
        std::fs::create_dir_all(dir.join("hip"))?;
        std::fs::write(
            dir.join("hip/hip_runtime.h"),
            "#pragma once\n#include <cstdlib>\n#define __host__\n#define __device__\nusing hipError_t = int;\nconstexpr int hipSuccess = 0;\ninline const char* hipGetErrorString(int) { std::abort(); }\ninline int hipMalloc(void**, size_t) { std::abort(); }\nstruct dim3 { unsigned x,y,z; dim3(unsigned a,unsigned b,unsigned c):x(a),y(b),z(c){} };\n",
        )?;
        std::fs::write(dir.join("module.cpp"), &module.source)?;
        let output = std::process::Command::new("c++")
            .args(["-std=c++17", "-shared", "-fPIC", "-O1", "-I"])
            .arg(dir)
            .arg(dir.join("module.cpp"))
            .arg("-o")
            .arg(dir.join("module.so"))
            .output()?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
        }
        self.library = Some(unsafe { libloading::Library::new(dir.join("module.so"))? });
        self.signatures = module.functions.clone();
        Ok(hellas_executor::catena::Cancellation::default())
    }
    fn call(
        &mut self,
        entry: &str,
        args: Vec<catena_lang::runtime::Value<'_>>,
    ) -> DeviceResult<Vec<catena_lang::runtime::Value<'static>>> {
        use catena_lang::runtime::{Value, ValueKind};
        let signature = self
            .signatures
            .iter()
            .find(|f| f.source_name == entry)
            .ok_or("unknown entry")?;
        assert_eq!(signature.outputs, vec![ValueKind::U64]);
        let args: Vec<u64> = args
            .into_iter()
            .map(|v| match v {
                Value::U64(n) => n,
                _ => panic!("the scalar double takes u64 arguments"),
            })
            .collect();
        let lib = self.library.as_ref().unwrap();
        let symbol = signature.symbol.as_bytes();
        let mut result = 0;
        unsafe {
            match args.as_slice() {
                [] => lib.get::<unsafe extern "C" fn(*mut u64)>(symbol)?(&mut result),
                [a] => lib.get::<unsafe extern "C" fn(u64, *mut u64)>(symbol)?(*a, &mut result),
                [a, b] => lib.get::<unsafe extern "C" fn(u64, u64, *mut u64)>(symbol)?(
                    *a,
                    *b,
                    &mut result,
                ),
                _ => return Err("unsupported scalar arity".into()),
            }
        }
        Ok(vec![Value::U64(result)])
    }
}

/// Only the device is a double. Setup, Work, journals, clocks and owner
/// signatures use the native services and the six-validator chain.
fn composition_policies() -> Vec<hellas_authority::model::grant::records::GrantPolicy> {
    let mut compute = hellas_authority::test_support::compute::Compute.policy();
    compute.resource = auth::ResourceId(Digest::hash(b"composition compute"));
    let mut http = hellas_authority::test_support::definition(
        auth::GrantId([71; 16]),
        hellas_channel::test_support::principal(1).0,
    )
    .policies
    .remove(0);
    http.name = "http".into();
    hellas_authority::test_support::use_http(
        &mut http,
        hellas_authority::test_support::unmetered_resource("https://provider.fixture"),
    );
    vec![compute, http]
}

#[derive(Default)]
struct OfferControls {
    funded_held: AtomicBool,
    offer_held: AtomicBool,
    unavailable: AtomicUsize,
    funding_refusal: AtomicUsize,
    funding_requests: std::sync::Mutex<Vec<RequestOfferRequest>>,
}

struct Provider {
    network: hellas_kernel::NetworkId,
    enrollment: hellas_rpc::ProviderEnrollmentBundle,
    controls: Arc<OfferControls>,
    endpoint: Endpoint,
    clock: WorkWatcher,
    serving: tokio::task::JoinHandle<()>,
    admin: hellas_authority::grant_service::WorkAdministration,
    grants: hellas_authority::grant_service::GrantService,
    compute: HostCompute,
    content: hellas_store::content::DiskStore,
}

#[derive(Clone)]
struct RecoveringSetup {
    inner: MountedSetup,
    controls: Arc<OfferControls>,
}

impl hellas_rpc::services::work_setup::WorkSetupHandler for RecoveringSetup {
    async fn request_offer(
        &self,
        request: RequestOfferRequest,
        context: hellas_wire::TransportContext,
    ) -> Result<impl Into<hellas_rpc::call::WithTrailer<RequestOfferResponse>> + Send, WireStatus>
    {
        if self.controls.offer_held.load(SeqCst) {
            return Err(WireStatus::new(
                hellas_wire::WireCode::Unavailable,
                "held offer response",
            ));
        }
        if !request.funding_coins.is_empty() {
            if self.controls.funded_held.load(SeqCst) {
                self.controls.unavailable.fetch_add(1, SeqCst);
                return Err(ChainNotReady::StaleTip.into_status());
            }
            let step = self.controls.funding_refusal.load(SeqCst);
            if step != 0 {
                self.controls
                    .funding_requests
                    .lock()
                    .unwrap()
                    .push(request.clone());
                if step == 1 {
                    self.controls.funding_refusal.store(2, SeqCst);
                    return Ok(RequestOfferResponse {
                        outcome: Some(
                            hellas_rpc::pb::work::request_offer_response::Outcome::Refused(
                                hellas_channel::model::offer::OfferRefusal::NeedsFunding {
                                    required: FUNDING,
                                }
                                .to_wire()
                                .unwrap(),
                            ),
                        ),
                    }
                    .into());
                }
                self.controls.funding_refusal.store(0, SeqCst);
            }
        }
        let result = self.inner.request_offer(request, context).await;
        if result
            .as_ref()
            .is_err_and(|status| status.code() == hellas_wire::WireCode::Unavailable)
        {
            self.controls.unavailable.fetch_add(1, SeqCst);
        }
        result.map(Into::<hellas_rpc::call::WithTrailer<RequestOfferResponse>>::into)
    }

    async fn exchange_setup(
        &self,
        request: ExchangeSetupRequest,
        context: hellas_wire::TransportContext,
    ) -> Result<
        impl Into<hellas_rpc::call::WithTrailer<hellas_rpc::pb::work::ExchangeSetupResponse>> + Send,
        WireStatus,
    > {
        self.inner.exchange_setup(request, context).await
    }
}
impl Provider {
    fn start<'a>(
        root: &'a std::path::Path,
        config: WorkConfig,
        compute: HostCompute,
        identity: NodeIdentity,
    ) -> impl std::future::Future<Output = Self> + 'a {
        Box::pin(Self::start_inner(root, config, compute, identity))
    }

    async fn start_inner(
        root: &std::path::Path,
        config: WorkConfig,
        compute: HostCompute,
        identity: NodeIdentity,
    ) -> Self {
        let network = config.network();
        let enrollment = provider_enrollment(&identity);
        let location = StoreLocation::for_test(&root.join("authority"));
        let store = NodeStore::open(
            &location,
            hellas_authority::model::grant::grant_network(),
            Some(enrollment.clone()),
            UnixMillis(1),
        )
        .await
        .unwrap();
        let authority = NodeCoordinator::new(store, hellas_channel::test_support::context());
        let key = Arc::new(ProducerSigningKey::from_secret_bytes([2; 32]).unwrap());
        let content = hellas_channel::test_support::channel::content_store(root).await;
        let grants = hellas_authority::grant_service::GrantService::from_node(
            authority.clone(),
            &enrollment,
            key.clone(),
            Backend {
                signer: key.clone(),
                finish: Completion::Immediate,
                reply: Reply::events(Reply::http(200, "application/json", "{}")),
                ..Default::default()
            },
            vec![],
            content.clone(),
        )
        .await
        .unwrap();
        let admin = hellas_authority::grant_service::WorkAdministration::new(
            grants.clone(),
            std::num::NonZeroU64::new(5000).unwrap(),
        );
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(identity.transport_key())
            .alpns(vec![
                WorkSetup::ALPN.as_bytes().to_vec(),
                hellas_rpc::services::work::Work::ALPN.as_bytes().to_vec(),
            ])
            .clear_ip_transports()
            .bind_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
            .unwrap()
            .bind()
            .await
            .unwrap();
        let setup = MountedSetup::with_content_store(content.clone());
        let work = MountedWork::with_backend(compute.clone());
        let runner = WorkRunner::discover(
            WorkRunnerConfig {
                chain: config.chain.clone(),
                settlement_key: provider_settlement(),
                context: std::sync::Arc::new(hellas_channel::test_support::context()),
            },
            work.clone(),
            setup.clone(),
        )
        .await
        .unwrap()
        .on_chain(
            config.clone(),
            authority,
            enrollment.clone(),
            endpoint
                .bound_sockets()
                .iter()
                .map(ToString::to_string)
                .collect(),
        );
        content.finish_recovery().await.unwrap();
        let clock = WorkWatcher::spawn(runner);
        let controls = Arc::new(OfferControls::default());
        let setup = RecoveringSetup {
            inner: setup,
            controls: controls.clone(),
        };
        let router = WorkRouter::both(
            work,
            grants.clone(),
            hellas_channel::test_support::context(),
        );
        let open = Arc::new(hellas_sdk::ProviderOpen::new(key, enrollment.clone(), None).unwrap());
        let server = endpoint.clone();
        let serving = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Some(incoming) = server.accept().await {
                let setup = setup.clone();
                let router = router.clone();
                let open = open.clone();
                connections.spawn(async move {
                    let connection = incoming.await.unwrap();
                    let is_setup = connection.alpn() == WorkSetup::ALPN.as_bytes();
                    let transport = IrohTransport::new(connection);
                    if is_setup {
                        let dispatcher =
                            hellas_rpc::open::OpenDispatcher::<
                                _,
                                _,
                                hellas_rpc::services::work_setup::Open,
                            >::new(WorkSetupServer(setup), open);
                        while let Ok(Some(inbound)) = transport.accept().await {
                            if let Err(error) =
                                Dispatcher::<IrohTransport>::dispatch(&dispatcher, inbound).await
                            {
                                eprintln!("fixture WorkSetup dispatch failed: {error}");
                            }
                        }
                    } else {
                        let Ok(dispatcher) = router.accept_iroh(&transport, open).await else {
                            return;
                        };
                        while let Ok(Some(inbound)) = transport.accept().await {
                            if let Err(error) = dispatcher.dispatch(inbound).await {
                                eprintln!("fixture Work dispatch failed: {error}");
                            }
                        }
                    }
                });
            }
            while let Some(result) = connections.join_next().await {
                result.unwrap();
            }
        });
        Self {
            network,
            enrollment,
            controls,
            endpoint,
            clock,
            serving,
            admin,
            grants,
            compute,
            content,
        }
    }
    async fn policy(
        &self,
        secret: &auth::CredentialSecret,
        revision: u64,
        policy: hellas_channel::model::paid_policy::PaidPolicy,
    ) {
        let node = self.admin.node();
        let caller = hellas_authority::test_support::session(&node, secret).await;
        self.admin
            .execute(
                &caller,
                auth::GrantId([0; 16]),
                hellas_authority::model::grant::admin::WorkControlCommand::SetPaidPolicy {
                    expected_revision: hellas_admission::Revision(revision),
                    policy: Box::new(policy),
                },
            )
            .await
            .unwrap();
    }
    /// Ask for an offer with an unaltered request.
    async fn offer(
        &self,
        client: &Endpoint,
        owner: Actor,
        key: &Secp256k1Signer,
        coins: &[CoinId],
    ) -> Result<RequestOfferResponse, WireStatus> {
        request(client, self, owner, key, coins, None).await
    }
    fn addr(&self) -> EndpointAddr {
        EndpointAddr::from_parts(
            self.endpoint.id(),
            self.endpoint
                .bound_sockets()
                .into_iter()
                .map(TransportAddr::Ip),
        )
    }
    async fn stop(mut self) -> Result<(), hellas_sdk::paid_provider::PaidProviderError> {
        self.endpoint.close().await;
        let result = self.clock.shutdown().await;
        self.serving.await.unwrap();
        self.content.close().await;
        result
    }

    async fn shutdown(self) {
        self.stop().await.unwrap();
    }
}

// Keep the buyer identity but forget paths to the provider's released UDP port.
async fn restart_client(client: Endpoint) -> Endpoint {
    let key = client.secret_key().clone();
    client.close().await;
    bind_paid_endpoint(key).await.unwrap()
}

async fn connect_offer(client: &Endpoint, provider: &Provider) -> IrohTransport {
    let connection = client
        .connect(provider.addr(), WorkSetup::ALPN.as_bytes())
        .await
        .unwrap();
    let transport = IrohTransport::new(connection);
    let home = tempfile::tempdir().unwrap();
    let trust = hellas_client::ProviderAddress::of(&provider.enrollment)
        .unwrap()
        .trust(
            Assurance::ProducerSigned,
            Default::default(),
            hellas_sdk::identity::assertion_counters(home.path()),
        );
    hellas_client::confidential_open::<hellas_rpc::services::work_setup::Open>(&transport, &trust)
        .await
        .unwrap();
    transport
}

async fn request(
    client: &Endpoint,
    provider: &Provider,
    owner: Actor,
    key: &Secp256k1Signer,
    coins: &[CoinId],
    mutation: Option<&str>,
) -> Result<RequestOfferResponse, WireStatus> {
    let network = provider.network;
    let transport = connect_offer(client, provider).await;
    let mut request = RequestOfferRequest {
        client_principal: owner.principal().as_bytes().to_vec(),
        client_key: key.party_key().to_bytes().to_vec(),
        client_delegation: hellas_channel::model::work::encode_kernel(
            &hellas_kernel::CoinDelegation::Plain(key.party_key()),
        ),
        funding_coins: Vec::new(),
        quoted_terms: Vec::new(),
        signature: vec![],
    };
    let mut exporter = transport.context().open_exporter.unwrap();
    if !coins.is_empty() {
        let digest = request_digest(
            network,
            provider.enrollment.content_id(),
            &request,
            &exporter,
        );
        request.signature = key
            .sign(hellas_kernel::PayloadHash::from_bytes(*digest.as_bytes()))
            .as_bytes()
            .to_vec();
        let quoted = hellas_rpc::call::unary::<_, hellas_rpc::services::work_setup::RequestOffer>(
            &transport,
            request.clone(),
            Metadata::new(),
        )
        .await?;
        let Some(Outcome::Quote(quote)) = quoted.outcome else {
            return Ok(quoted);
        };
        request.quoted_terms = quote.channel_terms;
        request.funding_coins = coins.iter().map(|c| c.to_bytes().to_vec()).collect();
    }
    if mutation == Some("exporter") {
        exporter[0] ^= 1;
    }
    let signed_network = if mutation == Some("network") {
        hellas_kernel::NetworkId::new("wrong-network").unwrap()
    } else {
        network
    };
    let genesis = if mutation == Some("provider") {
        ContentId::from_bytes([7; 32])
    } else {
        provider.enrollment.content_id()
    };
    let hash = request_digest(signed_network, genesis, &request, &exporter);
    request.signature = key
        .sign(hellas_kernel::PayloadHash::from_bytes(*hash.as_bytes()))
        .as_bytes()
        .to_vec();
    match mutation {
        Some("principal") => request.client_principal = ROOT.principal().as_bytes().to_vec(),
        Some("key") => request.client_key = provider_settlement().party_key().to_bytes().to_vec(),
        Some("coin") => request.funding_coins[0][0] ^= 1,
        Some("terms") => request.quoted_terms[0] ^= 1,
        Some("signature") => request.signature[0] ^= 1,
        _ => {}
    }
    hellas_rpc::call::unary::<_, hellas_rpc::services::work_setup::RequestOffer>(
        &transport,
        request,
        Metadata::new(),
    )
    .await
}
async fn exchange_setup(
    transport: &IrohTransport,
    offer: &SignedPaidOffer,
    bundle: Vec<u8>,
) -> Option<exchange_setup_response::Outcome> {
    let request = ExchangeSetupRequest {
        setup_id: offer.offer().proposal.setup_id().to_bytes().to_vec(),
        bundle,
    };
    hellas_rpc::call::unary::<_, hellas_rpc::services::work_setup::ExchangeSetup>(
        transport,
        request,
        Metadata::new(),
    )
    .await
    .unwrap()
    .outcome
}
fn granted(response: RequestOfferResponse) -> Box<SignedPaidOffer> {
    let Some(Outcome::Granted(granted)) = response.outcome else {
        panic!("expected offer, got {response:?}")
    };
    Box::new(SignedPaidOffer::decode(&granted.offer).unwrap())
}
fn refused(response: RequestOfferResponse, code: OfferRefusalCode) {
    let Some(Outcome::Refused(refused)) = response.outcome else {
        panic!("expected refusal, got {response:?}")
    };
    assert_eq!(refused.code, code as i32);
}
fn files(root: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    entries
        .map(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() { files(&path) } else { 1 }
        })
        .sum()
}
fn revised_proposal(
    offer: &SignedPaidOffer,
    key: &Secp256k1Signer,
    funding: Funding,
    change_window: bool,
) -> hellas_channel::model::bundle::ChannelSetup {
    use hellas_channel::model::bundle::ChannelSetup;
    let original = &offer.offer().proposal;
    let mut terms = *original.terms();
    if change_window {
        terms.timing.response += 1;
    }
    let proposed = ChannelSetup::offer(original.network(), funding, terms).unwrap();
    let digest = proposed.consent(Side::A, hellas_kernel::Authority::Signer);
    proposed
        .sign(Side::A, hellas_kernel::PartyAuth::signer(key.sign(digest)))
        .unwrap()
}

// Construct the large scenario future outside its parent's poll frame. Boxing
// it at the await site still leaves debug construction temporaries on that
// parent's stack while setup polls and decodes finalized transactions.
fn compute_and_settle<'a>(
    devnet: &'a mut Devnet,
    options: PaidWorkOptions,
    endpoint: &'a Endpoint,
    key: &'a Secp256k1Signer,
    provider: &'a Provider,
    original: &'a SignedPaidOffer,
) -> impl std::future::Future<Output = ()> + 'a {
    Box::pin(compute_and_settle_inner(
        devnet, options, endpoint, key, provider, original,
    ))
}

async fn compute_and_settle_inner(
    devnet: &mut Devnet,
    options: PaidWorkOptions,
    endpoint: &Endpoint,
    key: &Secp256k1Signer,
    provider: &Provider,
    original: &SignedPaidOffer,
) {
    let compute = &provider.compute;
    let owner = Arc::new(
        hellas_sdk::client_owner::ClientOwner::new(
            Arc::new(FRIEND.passkey()),
            key.party_key(),
            &options.config.chain,
        )
        .unwrap(),
    );
    let store = SetupStore::open(
        &options.journal_root(),
        devnet.network(),
        original.offer().proposal.setup_id(),
        Side::A,
        &hellas_kernel::Secp256k1Verifier::new(),
    )
    .await
    .unwrap();
    let mut setup = hellas_channel::work_handshake::SetupEndpoint::new(
        store,
        key.clone(),
        hellas_channel::work_handshake::PaymentAdmission::Proposes(Box::new(
            original.offer().policy.clone(),
        )),
    );
    setup
        .import_offer(*options.provider.node.as_bytes(), original.clone())
        .await
        .unwrap();
    drop(setup);
    // This fixture supplies an already-delegated coin outside the wallet.
    hellas_sdk::client_owner::seed_fixture_duty(
        &options.config.chain,
        owner.principal(),
        owner.delegate(),
        original,
    )
    .await
    .unwrap();
    let coin = original
        .offer()
        .proposal
        .funding()
        .get(hellas_kernel::Side::A)
        .iter()
        .next()
        .copied()
        .unwrap();
    provider.controls.offer_held.store(true, SeqCst);
    let budget = Duration::from_millis(100);
    let context = hellas_channel::test_support::context();
    let started = context.current();
    let error = hellas_sdk::paid_client::request_paid_quote(
        &options,
        endpoint,
        key,
        FRIEND.principal(),
        Some(started + budget),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            error,
            hellas_sdk::paid_client::PaidClientError::OfferUnavailable { ref source }
                if source.code() == hellas_wire::WireCode::Unavailable
                    && source.message() == "held offer response"
        ),
        "bounded quote expiry: {error}"
    );
    let elapsed = context.current().duration_since(started).unwrap();
    assert!(elapsed >= budget);
    provider.controls.offer_held.store(false, SeqCst);
    devnet.seal().await;

    provider.controls.funded_held.store(true, SeqCst);
    let attempts = provider.controls.unavailable.load(SeqCst);
    let error = provider
        .offer(endpoint, FRIEND, key, &[coin])
        .await
        .unwrap_err();
    assert_eq!(error.code(), hellas_wire::WireCode::Unavailable);
    assert_eq!(
        ChainNotReady::from_status(&error),
        Some(ChainNotReady::StaleTip)
    );
    assert!(provider.controls.unavailable.load(SeqCst) > attempts);
    provider.controls.funded_held.store(false, SeqCst);
    devnet.seal().await;
    let open = open_session_as(&options, endpoint, key, owner.clone(), SessionOpenMode::Any);
    tokio::pin!(open);
    let mut session = include_submissions(devnet, &mut open).await.unwrap();
    assert_eq!(
        session.descriptor().channel().payment_terms().side[1].deposit,
        0
    );
    assert_eq!(session.setup_id(), original.offer().proposal.setup_id());
    // An open channel is resumed from the client's journal. Asking again
    // quotes a new channel, which the consumed payment coin cannot fund.
    refused(
        provider
            .offer(endpoint, FRIEND, key, &[coin])
            .await
            .unwrap(),
        OfferRefusalCode::NeedsFunding,
    );
    // The sealing driver finishes its last block even when setup wins the
    // race. Reopen from journals on that stable tip before testing payment.
    session.shutdown().await;
    drop(session);
    let mut session = open_session_as(&options, endpoint, key, owner.clone(), SessionOpenMode::Any)
        .await
        .unwrap();
    assert_eq!(session.setup_id(), original.offer().proposal.setup_id());
    // Job 1: A has never seen this program. B uploads it, A compiles and runs
    // it, and B pays exactly the price for the signed result.
    let client_key = client_producer();
    let (k, nonce) = (u64::from(rand::random::<u32>()), rand::random::<u32>());
    let (job, source) = compute_job(&increment(k), increment_plan(Arg::U64(41))).await;
    let first_job = job.clone();
    let terms = hellas_sdk::engine::ExecutionTerms::Paid { price: job.price() };
    let attempt_path = Stored::paid(
        &options.config.chain,
        options.provider,
        owner.principal(),
        &job,
        [4; 16],
    );
    let target = ExecutionTarget {
        network: options.config.network(),
        provider: options.provider,
    };
    let mut attempt = attempt_path.open().await.unwrap();
    attempt.bind_target(target).await.unwrap();
    let run = async |session: &mut PaidWorkSession,
                     attempt: &mut hellas_sdk::engine::ExecutionAttempt| {
        execute(
            Session::Paid(session),
            first_job.input().clone(),
            terms,
            &client_key,
            Default::default(),
            Some(attempt),
        )
        .await
    };
    let Some(ExecutionResult::Paid(result)) = run(&mut session, &mut attempt).await.unwrap().live
    else {
        panic!("paid result")
    };
    let first_work = result.work_id;
    assert!(hellas_kernel::SigVerifier::verify_sig(
        &hellas_kernel::Secp256k1Verifier::new(),
        result.acceptance_signature,
        session.descriptor().channel().signer(Side::B),
        session
            .descriptor()
            .channel()
            .job_consent(result.work_id, Side::B),
    ));
    assert!(attempt.inspect().await.unwrap().result_available);
    attempt.reported().await.unwrap();
    assert!(attempt.inspect().await.unwrap().reported);
    assert!(run(&mut session, &mut attempt).await.is_err());
    assert_eq!(compute.calls(), 1);
    // Missing receipt and interrupted proposal both require recovery without execution.
    let paid = attempt_path.record().await.unwrap();
    for (id, has_acceptance) in [(1, true), (2, false)] {
        let mut record = paid.clone();
        if !has_acceptance {
            record.disposition = None;
            record.authorization = None;
            record.work = None;
        }
        let path = attempt_path.with_id([id; 16]);
        path.seed(&record).await;
        let mut reopened = path.reopen().await.unwrap();
        let facts = reopened.inspect().await.unwrap();
        if has_acceptance {
            assert_eq!(facts.payment, Payment::Paid);
        }
        assert!(!facts.result_available);
        assert!(!facts.reported);
        assert!(matches!(
            run(&mut session, &mut reopened).await,
            Err(ExecutionError::RecoveryRequired)
        ));
        assert_eq!(compute.calls(), 1);
    }
    assert_eq!(
        (result.job_price, result.credited_cumulative),
        (JOB_PRICE, JOB_PRICE)
    );
    assert_eq!(
        result.provider_key,
        ProducerSigningKey::from_secret_bytes([2; 32])
            .unwrap()
            .public_key()
    );
    assert_eq!(result.output.artifacts.len(), 1);
    assert_eq!(
        result.output.artifacts[0].bytes.as_bytes(),
        (41 + k).to_le_bytes()
    );
    assert!(compute.have(source).await, "A retained B's uploaded source");
    assert_eq!(provider.content.stats().unwrap().outstanding, 0);
    assert_eq!((compute.calls(), compute.loads()), (1, 1));
    assert!(
        !session
            .with_state(|state| state.is_closing())
            .await
            .unwrap()
    );

    // 8a: a step bound over A's policy is refused; nothing is uploaded,
    // compiled or credited.
    let mut over = counter_plan();
    over.step.as_mut().unwrap().stop.max_steps = 65;
    let (job, source) = compute_job(&increment(k ^ 1), over).await;
    assert!(
        session
            .run_for_test(unchecked(&job, &session, nonce), &job.content(), None)
            .await
            .is_err()
    );
    assert!(!compute.have(source).await);
    assert_eq!(provider.content.stats().unwrap().outstanding, 0);
    assert_eq!(compute.calls(), 1);
    assert_eq!(credited(&session).await, JOB_PRICE);

    // 8b: a mistyped argument fails validation after acceptance. A signs the
    // Failed terminal, nothing is loaded, and B retires the job unpaid.
    let (job, _) = compute_job(&increment(k ^ 3), increment_plan(Arg::U32(41))).await;
    let Err(error) = transact(&mut session, &job, &client_key, None, None).await else {
        panic!("a mistyped argument produced a payable result");
    };
    assert!(
        matches!(
            error,
            ExecutionError::Paid(hellas_sdk::paid_client::PaidClientError::InvocationFailed { .. })
        ),
        "{error}"
    );
    assert_eq!((compute.calls(), compute.loads()), (2, 1));
    assert_eq!(credited(&session).await, JOB_PRICE);

    // 8d: a counter streams one signed event per step and stops on its match.
    let streamed = Arc::new(std::sync::Mutex::new(0usize));
    let progress = streamed.clone();
    let (job, _) = compute_job(COUNTER, counter_plan()).await;
    let result = transact(
        &mut session,
        &job,
        &client_key,
        Some(Arc::new(move |_| {
            *progress.lock().unwrap() += 1;
            Ok(())
        })),
        None,
    )
    .await
    .unwrap();
    let metadata: invocation::compute::RunMetadata =
        hellas_rpc::value::decode_canonical_dag_cbor(result.output.metadata.as_bytes()).unwrap();
    assert_eq!(
        metadata,
        invocation::compute::RunMetadata {
            steps: 5,
            stop: Some(invocation::compute::StopReason::Matched(5)),
        }
    );
    assert_eq!(
        *streamed.lock().unwrap(),
        5 + 1,
        "one signed event per step, then the terminal"
    );
    assert_eq!(result.credited_cumulative, 2 * JOB_PRICE);

    // 9: interrupted after A accepted, the same work resumes and pays once.
    let (job, _) = compute_job(&increment(k ^ 2), increment_plan(Arg::U64(41))).await;
    let stored = Stored::paid(
        &options.config.chain,
        options.provider,
        owner.principal(),
        &job,
        [5; 16],
    );
    let mut attempt = stored.open().await.unwrap();
    attempt.bind_target(target).await.unwrap();
    let calls = compute.calls();
    compute.0.pause.store(true, SeqCst);
    {
        let first = transact(&mut session, &job, &client_key, None, Some(&mut attempt));
        tokio::pin!(first);
        tokio::select! {
            result = &mut first => panic!("job completed before interruption: {:?}", result.err()),
            () = compute.0.started.notified() => {},
        }
    }
    let interrupted = session
        .with_state(|state| state.jobs().last().unwrap().work_id())
        .await
        .unwrap();
    session.shutdown().await;
    drop(session);
    let mut session = open_session_as(&options, endpoint, key, owner.clone(), SessionOpenMode::Any)
        .await
        .unwrap();
    compute.0.pause.store(false, SeqCst);
    compute.0.release.notify_one();
    let result = transact(&mut session, &job, &client_key, None, Some(&mut attempt))
        .await
        .unwrap();
    assert_eq!(result.work_id, interrupted);
    assert_eq!(compute.calls(), calls + 1);
    assert_eq!(result.credited_cumulative, CREDITED - JOB_PRICE);

    // A different explicit attempt is a new purchase, even for identical input.
    let mut second = attempt_path.with_id([3; 16]).open().await.unwrap();
    second.bind_target(target).await.unwrap();
    let calls = compute.calls();
    let Some(ExecutionResult::Paid(second_result)) =
        run(&mut session, &mut second).await.unwrap().live
    else {
        panic!("paid result")
    };
    assert_ne!(second_result.work_id, first_work);
    assert_eq!(compute.calls(), calls + 1);
    assert_eq!(second_result.credited_cumulative, CREDITED);

    // 10: the settled close pays A exactly the credited total.
    session.shutdown().await;
    drop(session);
    let closed = sealing_while(
        devnet,
        Duration::from_millis(100),
        hellas_sdk::paid_client::settle_channel(
            &options,
            original.offer().proposal.setup_id(),
            owner.principal(),
            key,
        ),
    )
    .await
    .unwrap();
    assert_eq!(closed.provider_payout, CREDITED);
    let receipt = hellas_sdk::paid_client::finalized_channel_settlement(
        &options,
        original.offer().proposal.setup_id(),
        owner.principal(),
        owner.delegate(),
    )
    .await
    .unwrap()
    .expect("settled channel has finalized evidence");
    assert_eq!(closed, receipt);
    assert_eq!(receipt.provider_payout, CREDITED);
    assert_eq!(
        receipt.client_returned + receipt.provider_payout,
        receipt.funding_value
    );
}

const CREDITED: u64 = 4 * JOB_PRICE;
const COUNTER: &str = r#"(def program initialize : [] -> (u64 val) = const.u64.0x0000000000000000)
(def program advance : {(u64 val) (u64 val)} -> (u64 val)
= ({smolcat.value.named smolcat.value.named stdlib.numeric.numeric.u64} stdlib.numeric.+ :.forget))
"#;
fn increment(k: u64) -> String {
    format!(
        "(def program increment : (u64 val) -> (u64 val) = ({{_ const.u64.0x{k:016X}}} {{smolcat.value.named smolcat.value.named stdlib.numeric.numeric.u64}} stdlib.numeric.+ :.forget))\n"
    )
}
fn increment_plan(arg: Arg) -> Plan {
    Plan {
        calls: vec![Call {
            entry: "increment".into(),
            args: vec![arg],
            bind: vec![Bind::Name("answer".into())],
        }],
        step: None,
        outputs: vec![Declared {
            slot: "answer".into(),
            kind: OutputKind::Scalar(ValueKind::U64),
        }],
    }
}
fn counter_plan() -> Plan {
    let value = || Bind::Name("value".into());
    Plan {
        calls: vec![Call {
            entry: "initialize".into(),
            args: vec![],
            bind: vec![value()],
        }],
        step: Some(Step {
            entry: "advance".into(),
            args: vec![
                StepArg::Arg(Arg::Slot {
                    name: "value".into(),
                }),
                StepArg::Arg(Arg::U64(1)),
            ],
            bind: vec![value()],
            emit: "value".into(),
            stop: Stop {
                any_of: vec![5],
                max_steps: 64,
            },
        }),
        outputs: vec![Declared {
            slot: "value".into(),
            kind: OutputKind::Scalar(ValueKind::U64),
        }],
    }
}
async fn compute_job(source: &str, plan: Plan) -> (hellas_sdk::job::Job, hellas_rpc::ContentRef) {
    let mut bytes: Vec<_> = catena_lang::stdlib::core_sources()
        .map(|text| text.as_bytes().to_vec())
        .collect();
    let mut sources: Vec<_> = bytes
        .iter()
        .map(|text| hellas_rpc::ContentRef::for_bytes(text))
        .collect();
    let source_ref = hellas_rpc::ContentRef::for_bytes(source.as_bytes());
    sources.push(source_ref);
    bytes.push(source.as_bytes().to_vec());
    let environment = invocation::compute::Environment {
        sources,
        model: Default::default(),
    };
    bytes.push(environment.canonical_bytes().unwrap());
    let content = source_content(bytes).await;
    let job = hellas_sdk::job::Job::compute(
        JOB_PRICE,
        hellas_channel::test_support::channel::evaluator(),
        environment,
        plan,
        vec![],
        content,
    )
    .await
    .unwrap();
    (job, source_ref)
}
/// `Job::prepare` without B's policy pre-check, as a client that skips it.
fn unchecked(
    job: &hellas_sdk::job::Job,
    session: &PaidWorkSession,
    nonce: u32,
) -> PreparedInvocation {
    let hellas_sdk::job::JobInput::Compute { plan, .. } = job.input() else {
        unreachable!()
    };
    let input = invocation::InvocationInput {
        parameters: hellas_rpc::JsonBytes(plan.canonical_bytes().unwrap()),
        artifacts: vec![],
    };
    let request = invocation::InvocationRequest {
        execution_environment: job.manifest().content_id(),
        input: input.content_id().unwrap(),
        runner_public_key: ProducerSigningKey::from_secret_bytes([2; 32])
            .unwrap()
            .public_key(),
        nonce: [
            nonce.to_le_bytes(),
            [0; 4],
            [0; 4],
            [0; 4],
            [0; 4],
            [0; 4],
            [0; 4],
            [0; 4],
        ]
        .concat()
        .try_into()
        .unwrap(),
        assurance: Assurance::ProducerSigned,
        retain: true,
    };
    PreparedInvocation::new(
        request,
        &job.manifest(),
        input,
        session
            .descriptor()
            .invocation_policy()
            .canonical_bytes()
            .unwrap(),
    )
    .unwrap()
}
#[expect(
    clippy::result_large_err,
    reason = "tests match the SDK's own error type"
)]
async fn transact(
    session: &mut PaidWorkSession,
    job: &hellas_sdk::job::Job,
    key: &ProducerSigningKey,
    progress: Option<hellas_channel::work::PaidProgress>,
    attempt: Option<&mut hellas_sdk::engine::ExecutionAttempt>,
) -> Result<hellas_sdk::paid_client::PaidWorkResult, ExecutionError> {
    let observers = hellas_sdk::engine::ExecutionObservers {
        progress,
        ..Default::default()
    };
    hellas_sdk::engine::buy(session, job, key, observers, attempt).await
}
async fn credited(session: &PaidWorkSession) -> u64 {
    session
        .with_state(|state| state.ledger(Side::A).credited_cumulative())
        .await
        .unwrap()
}

pub(super) fn exercise(
    runtime: commonware_runtime::tokio::Context,
) -> impl std::future::Future<Output = ()> {
    Box::pin(exercise_inner(runtime))
}

struct Case {
    identity: NodeIdentity,
    root: tempfile::TempDir,
    devnet: Devnet,
    owners: [GenesisOwner; 5],
    keys: [Secp256k1Signer; 5],
    config: WorkConfig,
    compute: HostCompute,
    provider: Provider,
    endpoint: Endpoint,
    third_peer: Endpoint,
    policy: hellas_channel::model::paid_policy::PaidPolicy,
    secret: auth::CredentialSecret,
    first: Box<SignedPaidOffer>,
    second: Box<SignedPaidOffer>,
    third: Box<SignedPaidOffer>,
}

async fn exercise_inner(runtime: commonware_runtime::tokio::Context) {
    let case = Box::pin(allocate(runtime)).await;
    Box::pin(finish(case)).await;
}

async fn submit_reshape(
    chain: &RemoteLightClient,
    owner: &GenesisOwner,
    plan: hellas_sdk::coin_owner::OwnerReshape,
) {
    let auth = owner.authorize(plan.payload_hash());
    let tx = plan.authorize(auth).unwrap();
    chain
        .submit_tx(hellas_chain::domain::Transaction::Kernel(tx))
        .await
        .unwrap();
}

async fn allocate(runtime: commonware_runtime::tokio::Context) -> Box<Case> {
    let identity = provider_identity();
    let root = tempfile::tempdir().unwrap();
    let owners = [
        (0x11, 39),
        (0x13, 3 * FUNDING),
        (0x12, 2 * FUNDING),
        (0x14, FUNDING),
        (0x16, FUNDING),
    ]
    .map(|(byte, balance)| GenesisOwner {
        kind: OwnerKind::Passkey,
        secret_scalar: [byte; 32],
        balance,
    });
    let actors = [ROOT, FRIEND, OPERATOR, AGENT, STRANGER];
    let keys = [2, 0x21, 0x23, 0x24, 0x25]
        .map(|byte| Secp256k1Signer::from_secret_scalar([byte; 32]).unwrap());
    let mut devnet = Devnet::start(
        runtime,
        DevnetConfig {
            name: "sdk_automatic_offers",
            owners: owners.to_vec(),
            full_nodes: 1,
        },
    )
    .await;
    // Paid parties refuse certified state that falls behind the local
    // clock, so the chain certifies while a test seals nothing.
    devnet.keep_certifying();
    devnet.seal().await;
    let trust_config = work_config(&devnet, root.path().join("paid"));
    let profile = &trust_config.chain;
    let verifier = std::sync::Arc::new(
        hellas_chain::proof_verify::ProofVerifier::for_profile(profile).unwrap(),
    );
    let chain = RemoteLightClient::connect(devnet.light_client_url(0), verifier)
        .await
        .unwrap();
    let mut payment_coins = Vec::new();
    let mut change = Vec::new();
    let interrupted_chain = devnet.chain_dir(&root.path().join("interrupted-home"), 0);
    let interrupted_owner = hellas_sdk::client_owner::ClientOwner::new(
        Arc::new(AGENT.passkey()),
        keys[3].party_key(),
        &interrupted_chain,
    )
    .unwrap();
    for index in 0..owners.len() {
        assert_eq!(
            owners[index].key().into_kernel().to_bytes(),
            *actors[index].principal().as_bytes()
        );
        if index == 3 {
            // The interrupted buyer must have an actual signed reservation
            // bound to the offer, including its exclusive input claims.
            let funding = include_submissions(
                &mut devnet,
                interrupted_owner.fund(&chain, identity.transport_key().public(), FUNDING),
            )
            .await
            .unwrap();
            payment_coins.push(funding.get(Side::A).as_slice()[0]);
            continue;
        }
        let (tx, coin) = delegate_allocation(
            devnet.allocations(),
            &owners[index],
            keys[index].party_key().into(),
        );
        if index > 2 {
            chain.submit_tx(tx).await.unwrap();
            payment_coins.push(coin);
            continue;
        }
        let hellas_chain::domain::Transaction::Kernel(hellas_kernel::Tx::Owner(reshape)) = tx
        else {
            panic!("owner delegation")
        };
        let selected: Vec<_> = reshape.inputs().iter().copied().collect();
        let key = keys[index].party_key();
        let delegation = if index == 0 {
            hellas_kernel::CoinDelegation::Scoped(
                key,
                hellas_kernel::DepositScope {
                    max_deposit: 12,
                    max_award: 12,
                    remainder: hellas_kernel::PayoutDestination::commitment(None),
                    max_job_price: JOB_PRICE,
                    expiry: hellas_kernel::BlockHeight::new(100_000),
                },
            )
        } else {
            hellas_kernel::CoinDelegation::Plain(key)
        };
        let plan = hellas_sdk::coin_owner::OwnerReshape::prepare(
            &chain,
            devnet.network(),
            owners[index].key().into_kernel(),
            &selected,
            delegation,
            Some(if index == 0 { 12 } else { FUNDING }),
        )
        .await
        .unwrap();
        if index == 0 {
            assert_eq!(plan.outputs().len(), 4);
            let outputs: Vec<_> = plan.outputs().iter().cloned().collect();
            assert_eq!(
                outputs.iter().map(|p| p.value()).collect::<Vec<_>>(),
                vec![12, 12, 12, 3]
            );
            assert_eq!(
                outputs[3],
                hellas_kernel::Payout::new(owners[0].key().into_kernel(), 3)
            );
            assert!(
                plan.clone()
                    .authorize(hellas_kernel::Auth::native(
                        keys[0].sign(plan.payload_hash())
                    ))
                    .is_err(),
                "node delegation never grants reshape authority"
            );
            payment_coins.push(coin);
        } else {
            let ids: Vec<_> = plan.output_ids().iter().copied().collect();
            assert_eq!(ids.len(), if index == 1 { 3 } else { 2 });
            payment_coins.push(ids[0]);
            change.extend_from_slice(&ids[1..]);
        }
        submit_reshape(&chain, &owners[index], plan).await;
    }
    devnet.seal().await;
    // Delegate the buyers' spare splits to one another. A third split is one unit short.
    let [friend, short, operator] = change[..] else {
        unreachable!()
    };
    let mut modified = Vec::new();
    for (index, delegate, coin, split) in [
        (1, 2, friend, None),
        (2, 1, operator, None),
        (1, 1, short, Some(FUNDING - 1)),
    ] {
        let key = keys[delegate].party_key();
        let owner = &owners[index];
        let plan = hellas_sdk::coin_owner::OwnerReshape::prepare(
            &chain,
            devnet.network(),
            owner.key().into_kernel(),
            &[coin],
            hellas_kernel::CoinDelegation::Plain(key),
            split,
        )
        .await
        .unwrap();
        let id = *plan.output_ids().iter().next().unwrap();
        modified.push((id, index, key, split.unwrap_or(FUNDING)));
        submit_reshape(&chain, owner, plan).await;
    }
    let [(friend_alt, ..), (operator_alt, ..), (short_coin, ..)] = modified[..] else {
        unreachable!()
    };
    devnet.seal().await;
    for (id, index, delegate, amount) in modified {
        let coin = chain
            .get_objects(vec![hellas_chain::domain::ObjectKey::Coin(id)])
            .await
            .unwrap()
            .unwrap()
            .coin(id)
            .unwrap()
            .expect("a live coin");
        assert_eq!(coin.owner.into_kernel(), owners[index].key().into_kernel());
        assert_eq!(coin.delegate().map(|key| key.into_kernel()), Some(delegate));
        assert_eq!(coin.value, amount);
    }
    let (store, secret) =
        hellas_authority::test_support::common_node::bootstrap_node_with_credential(
            &root.path().join("authority"),
            hellas_authority::model::grant::grant_network(),
            Some(provider_enrollment(&identity)),
            UnixMillis(1),
        )
        .await
        .unwrap();
    drop(store);
    let config = trust_config;
    let channels = config.chain.provider().join("channels");
    let compute = HostCompute::default();
    let start = || {
        Provider::start(
            root.path(),
            config.clone(),
            compute.clone(),
            identity.clone(),
        )
    };
    let mut provider = start().await;
    let endpoint = bind_paid_endpoint(iroh::SecretKey::generate())
        .await
        .unwrap();
    refused(
        provider
            .offer(&endpoint, FRIEND, &keys[1], &[])
            .await
            .unwrap(),
        OfferRefusalCode::NoPolicy,
    );
    assert_eq!(files(&channels), 0);
    let mut policy = paid_policy();
    policy.invocation_policy = InvocationPolicy {
        admissions: vec![Admission::evaluator(
            hellas_channel::test_support::channel::evaluator(),
        )],
        limits: Limits {
            max_upload_bytes: 1 << 20,
            max_output_bytes: 4096,
            max_steps: 64,
            execution_timeout_ms: 10_000,
        },
    };
    policy.fixed_price = JOB_PRICE;
    policy.offers.a = hellas_kernel::SideTerms {
        cap: FUNDING,
        ..Default::default()
    };
    policy.offers.b = hellas_kernel::SideTerms {
        job_price_max: JOB_PRICE,
        ..Default::default()
    };
    policy.timing.filing = Some(0);
    policy.timing.evidence = Some(0);
    policy.offers.max_open_offers = 2;
    provider.policy(&secret, 0, policy.clone()).await;
    for field in [
        "principal",
        "key",
        "coin",
        "terms",
        "signature",
        "network",
        "provider",
        "exporter",
    ] {
        assert!(
            request(
                &endpoint,
                &provider,
                FRIEND,
                &keys[1],
                &[payment_coins[1]],
                Some(field)
            )
            .await
            .is_err(),
            "signed {field}"
        );
    }
    assert_eq!(files(&channels), 0);
    let delegate = keys[0].party_key().into();
    let stake = devnet.holdings(0, delegate).await.delegated_coins(delegate)[0].0;
    use OfferRefusalCode::{NeedsFunding, TermsRefused};
    for (actor, key, coins, expected) in [
        (ROOT, 1, vec![payment_coins[1]], NeedsFunding),
        (FRIEND, 2, vec![payment_coins[1]], NeedsFunding),
        (ROOT, 0, vec![stake], TermsRefused),
        (FRIEND, 1, vec![short_coin], NeedsFunding),
        (FRIEND, 1, vec![payment_coins[1], short_coin], NeedsFunding),
    ] {
        refused(
            provider
                .offer(&endpoint, actor, &keys[key], &coins)
                .await
                .unwrap(),
            expected,
        );
    }
    assert_eq!(files(&channels), 0);
    let quote = provider
        .offer(&endpoint, FRIEND, &keys[1], &[])
        .await
        .unwrap();
    let Some(Outcome::Quote(quote)) = quote.outcome else {
        panic!("quote")
    };
    assert_eq!(quote.funding_value, FUNDING);
    assert_eq!(files(&channels), 0);
    let offer = async |provider: &Provider, endpoint: &Endpoint, i: usize| {
        provider
            .offer(endpoint, actors[i], &keys[i], &[payment_coins[i]])
            .await
    };
    std::fs::create_dir_all(config.chain.provider()).unwrap();
    std::fs::write(&channels, b"blocked journal root").unwrap();
    assert!(offer(&provider, &endpoint, 1).await.is_err());
    std::fs::remove_file(&channels).unwrap();
    assert!(
        offer(&provider, &endpoint, 1).await.is_err(),
        "an ambiguous durable failure cannot be followed by another allocation"
    );
    assert!(matches!(
        provider.stop().await,
        Err(hellas_sdk::paid_provider::PaidProviderError::Mount(
            hellas_sdk::paid_provider::MountError::OfferAllocation(_)
        ))
    ));
    let endpoint = restart_client(endpoint).await;
    provider = start().await;
    let first = granted(offer(&provider, &endpoint, 1).await.unwrap());
    assert_eq!(
        quote.provider_channel_policy,
        hellas_rpc::protocol::value::encode_bounded(
            &first.offer().policy,
            hellas_authority::model::grant::records::MAX_OFFER_BYTES
        )
        .unwrap()
    );
    let replay = async |provider: &Provider, peer: &Endpoint| {
        let again = offer(provider, peer, 1).await.unwrap();
        assert_eq!(granted(again).encode().unwrap(), first.encode().unwrap());
    };
    let before = files(&channels);
    for (actor, index, coin, limit) in [
        (FRIEND, 2, friend_alt, "principal"),
        (OPERATOR, 1, operator_alt, "key"),
    ] {
        assert!(
            provider
                .offer(&endpoint, actor, &keys[index], &[coin])
                .await
                .is_err(),
            "one live offer per {limit}"
        );
    }
    replay(&provider, &endpoint).await;
    assert_eq!(files(&channels), before);
    let other_peer = bind_paid_endpoint(iroh::SecretKey::generate())
        .await
        .unwrap();
    replay(&provider, &other_peer).await;
    let transport = connect_offer(&other_peer, &provider).await;
    let denied = exchange_setup(&transport, &first, vec![]).await;
    assert!(matches!(
        denied,
        Some(exchange_setup_response::Outcome::Refused(_))
    ));
    for change in ["response window", "funding"] {
        let mut funding = first.offer().proposal.funding().clone();
        if change == "funding" {
            funding = Funding::new(
                List::take([CoinId::from_bytes([0xee; 32]); 4], 1),
                List::empty(CoinId::from_bytes([0; 32])),
            );
        }
        let proposal = revised_proposal(&first, &keys[1], funding, change == "response window");
        let transport = connect_offer(&endpoint, &provider).await;
        let refused = exchange_setup(&transport, &first, proposal.encode()).await;
        assert!(
            matches!(refused, Some(exchange_setup_response::Outcome::Refused(_))),
            "changed {change} cannot get a provider payment signature"
        );
    }
    refused(
        offer(&provider, &endpoint, 2).await.unwrap(),
        OfferRefusalCode::OfferLimit,
    );
    let second = granted(offer(&provider, &other_peer, 2).await.unwrap());
    other_peer.close().await;
    let third_peer = bind_paid_endpoint(iroh::SecretKey::generate())
        .await
        .unwrap();
    refused(
        offer(&provider, &third_peer, 3).await.unwrap(),
        OfferRefusalCode::OfferLimit,
    );
    policy.offers.max_open_offers = 3;
    provider.policy(&secret, 1, policy.clone()).await;
    let third = granted(offer(&provider, &third_peer, 3).await.unwrap());
    // Simulate a client interrupted after accepting revision one. Its funding
    // stays live; recovery after the horizon must ask for a fresh offer.
    let interrupted_root = interrupted_chain.client_journals(
        &hellas_client::ProviderAddress::of(&provider.enrollment)
            .unwrap()
            .to_string(),
    );
    let location = StoreLocation::for_test(&interrupted_root);
    let mut interrupted = SetupStore::open(
        &location,
        devnet.network(),
        third.offer().proposal.setup_id(),
        Side::A,
        &hellas_kernel::Secp256k1Verifier::new(),
    )
    .await
    .unwrap();
    interrupted
        .commit(
            hellas_channel::work_store::SetupRecord::Offer {
                peer: *provider.endpoint.id().as_bytes(),
                offer: third.clone(),
            },
            &hellas_kernel::Secp256k1Verifier::new(),
        )
        .await
        .unwrap();
    drop(interrupted);
    interrupted_owner.stage_fixture(&third, true).await.unwrap();
    drop(interrupted_owner);
    policy.offers.max_open_offers = 4;
    provider.policy(&secret, 2, policy.clone()).await;
    for offer in [&first, &second, &third] {
        let proposal = &offer.offer().proposal;
        assert_eq!(proposal.terms().side[1].deposit, 0);
        assert!(proposal.funding().get(Side::B).is_empty());
    }
    // A restart reads both standing terms and original offers from their journals.
    provider.shutdown().await;
    let third_peer = restart_client(third_peer).await;
    let endpoint = restart_client(endpoint).await;
    provider = start().await;
    assert_eq!(
        provider
            .admin
            .node()
            .paid_policy()
            .await
            .unwrap()
            .unwrap()
            .revision,
        hellas_admission::Revision(3)
    );
    replay(&provider, &endpoint).await;
    Box::new(Case {
        identity,
        root,
        devnet,
        owners,
        keys,
        config,
        compute,
        provider,
        endpoint,
        third_peer,
        policy,
        secret,
        first,
        second,
        third,
    })
}

/// Exercise granted Compute on the endpoint that also serves paid work.
fn grant_composition<'a>(
    provider: &'a Provider,
    secret: &'a auth::CredentialSecret,
    root: &'a std::path::Path,
) -> futures::future::BoxFuture<'a, ()> {
    Box::pin(async move {
        use hellas_authority::model::grant::{
            budget::{Limit, Meter, Window},
            records::{Offer, SignedOffer},
        };
        use hellas_authority::test_support::{common_node, definition};
        use hellas_channel::test_support::principal;
        use hellas_client::grant::profile::ClientProfile;
        use hellas_client::grant::{GrantSessionOptions, GrantTransport, UnpinnedOffer};

        let subject = principal(1).0;
        let data_root = root.join("composition-grants");
        let policies = composition_policies();
        let mut definition = definition(auth::GrantId([71; 16]), subject);
        definition.policies = policies.clone();
        let mut admin =
            common_node::WorkAdmin::new(provider.grants.clone(), secret, policies).await;
        admin.capacity(4, vec![]).await;
        admin
            .budgets(
                common_node::POOL,
                subject,
                vec![Limit::new(Meter::Requests, Window::Total, 2)],
                2,
            )
            .await;
        admin.create(definition.clone()).await;
        let node = provider.grants.node();
        let credential =
            common_node::execution_credential(&node, secret, subject, definition.id).await;
        let caller = hellas_authority::test_support::session(&node, secret).await;
        let now = hellas_channel::test_support::now();
        let signed = SignedOffer::sign(
            Offer {
                network: hellas_authority::model::grant::grant_network(),
                provider: provider.enrollment.clone(),
                grant: definition.clone(),
                generation: 0,
                sequence: 1,
                valid_until: UnixMillis(now.0 + 600_000),
                addresses: provider
                    .endpoint
                    .bound_sockets()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            },
            &ProducerSigningKey::from_secret_bytes([2; 32]).unwrap(),
        )
        .unwrap();
        let target = UnpinnedOffer::decode(&signed.encode().unwrap(), now)
            .unwrap()
            .pin(&hellas_client::ProviderTrustAnchor::new(
                provider.enrollment.content_id(),
                Assurance::ProducerSigned,
                Default::default(),
                hellas_sdk::identity::assertion_counters(root),
            ))
            .unwrap();
        let location = StoreLocation::for_test(&data_root.join("channels"));
        let options = GrantSessionOptions {
            target,
            principal: subject,
            signer: Arc::new(principal(1).1),
            application: Arc::new(ClientProfile {
                authority: caller.authority(),
                authorization: common_node::EXECUTION_AUTHORIZATION,
                credential,
                local: None,
            }),
            journal_root: location.clone(),
            control_timeout: Duration::from_secs(10),
            context: std::sync::Arc::new(hellas_channel::test_support::context()),
        };
        let transport = bind_paid_endpoint(iroh::SecretKey::generate())
            .await
            .unwrap();
        let environment = hellas_channel::test_support::channel::environment();
        let content = source_content([environment.canonical_bytes().unwrap()]).await;
        let input = hellas_sdk::job::JobInput::Compute {
            evaluator: hellas_channel::test_support::channel::evaluator(),
            environment,
            plan: hellas_channel::test_support::channel::plan(),
            inputs: vec![],
            content: content.into(),
        };
        let terms = hellas_sdk::engine::ExecutionTerms::Grant {
            resource: definition.policies[0].resource,
        };
        let job = hellas_sdk::job::Job::from_input(0, input.clone()).unwrap();
        let resource = definition.policies[0].resource;
        let stored = Stored::grant(&options, resource, &job, [1; 16]);
        let mut attempt = stored.unwrap().open().await.unwrap();
        let transport = GrantTransport::Remote(transport.clone());
        let mut session = hellas_sdk::engine::open_grant(options.clone(), transport, &mut attempt)
            .await
            .unwrap();
        let result = execute(
            Session::Grant(&mut session),
            input,
            terms,
            &principal(1).1,
            Default::default(),
            Some(&mut attempt),
        )
        .await
        .unwrap();
        assert!(matches!(result.live, Some(ExecutionResult::Grant(_))));
        session.shutdown().await.unwrap();
        drop(session);
    })
}

async fn finish(case: Box<Case>) {
    let Case {
        identity,
        root,
        mut devnet,
        owners,
        keys,
        config,
        compute,
        mut provider,
        endpoint,
        third_peer,
        policy,
        secret,
        first,
        second,
        third,
    } = *case;
    let options = PaidWorkOptions {
        content: fresh_client_content(&root.path().join("client-store")).await,
        config: config.clone(),
        provider: hellas_client::ProviderAddress::of(&provider.enrollment).unwrap(),
        provider_addrs: provider.endpoint.bound_sockets(),
        assurance: Assurance::ProducerSigned,
        apple_policy: Default::default(),
        expected_price: JOB_PRICE,
        // The fixture chain seals far faster than a watcher polls.
        acceptance: hellas_channel::model::acceptance::TermsAcceptance {
            min_response_wait: std::time::Duration::ZERO,
            ..Default::default()
        },
        timeout: Some(Duration::from_secs(120)),
        context: std::sync::Arc::new(hellas_channel::test_support::context()),
    };
    compute_and_settle(
        &mut devnet,
        options.clone(),
        &endpoint,
        &keys[1],
        &provider,
        &first,
    )
    .await;
    assert_eq!(compute.calls(), 5);
    assert_eq!(
        holdings(&devnet, owners[1].key())
            .await
            .iter()
            .map(|(_, v)| *v)
            .sum::<u64>(),
        owners[1].balance - CREDITED
    );
    let expiry = [&first, &second, &third]
        .into_iter()
        .map(|offer| offer.offer().proposal.terms().horizon.get())
        .max()
        .unwrap();
    devnet.seal_through(expiry).await;
    let held = holdings(&devnet, owners[0].key()).await;
    assert_eq!(held.iter().map(|(_, v)| *v).sum::<u64>(), 39 + CREDITED);
    assert_eq!(held.iter().filter(|(_, v)| *v == 12).count(), 3);
    assert_eq!(held.iter().filter(|(_, v)| *v == CREDITED).count(), 1);
    let transport = connect_offer(&third_peer, &provider).await;
    async {
        loop {
            let response = exchange_setup(&transport, &third, vec![]).await;
            if matches!(response, Some(exchange_setup_response::Outcome::Refused(ref r)) if r.code == hellas_channel::work::WorkRefusal::NotReady.code() as i32) { break; }
            hellas_channel::test_support::context().sleep(hellas_channel::work::OBSERVATION_SETUP_POLL).await;
        }
    }.await;
    drop(transport);
    third_peer.close().await;
    provider.shutdown().await;
    let start = || {
        Provider::start(
            root.path(),
            config.clone(),
            compute.clone(),
            identity.clone(),
        )
    };
    let location = StoreLocation::for_test(&config.chain.provider().join("channels"));
    let store = SetupStore::open(
        &location,
        devnet.network(),
        third.offer().proposal.setup_id(),
        Side::B,
        &hellas_kernel::Secp256k1Verifier::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        store.state().end(),
        Some(SetupEnd::Aborted(SetupAbort::OpenExpired))
    );
    drop(store);
    let endpoint = restart_client(endpoint).await;
    provider = start().await;

    provider.policy(&secret, 3, policy.clone()).await;
    let mut fresh_args = options;
    fresh_args.config.chain = devnet.chain_dir(&root.path().join("interrupted-home"), 0);
    fresh_args.provider_addrs = provider.endpoint.bound_sockets();
    let agent_owner = Arc::new(
        hellas_sdk::client_owner::ClientOwner::new(
            Arc::new(AGENT.passkey()),
            keys[3].party_key(),
            &fresh_args.config.chain,
        )
        .unwrap(),
    );
    provider.controls.funded_held.store(true, SeqCst);
    let attempts = provider.controls.unavailable.load(SeqCst);
    let open = open_session_as(
        &fresh_args,
        &endpoint,
        &keys[3],
        agent_owner.clone(),
        SessionOpenMode::Any,
    );
    let mut fresh = include_submissions(&mut devnet, async {
        tokio::pin!(open);
        // One session retries its funded offer while the provider source is unavailable.
        tokio::select! {
            result = &mut open => panic!("session ended before funded offer recovery: {}", result.err().map_or_else(|| "unexpected success".into(), |error| error.to_string())),
            () = async { while provider.controls.unavailable.load(SeqCst) < attempts + 2 { tokio::task::yield_now().await; } } => {},
        }
        provider.controls.funding_refusal.store(1, SeqCst);
        provider.controls.funded_held.store(false, SeqCst);
        open.await
    }).await.unwrap();
    {
        let requests = provider.controls.funding_requests.lock().unwrap();
        assert_eq!(requests.len(), 2, "one refusal and one retry");
        assert_eq!(
            requests[0].funding_coins,
            [third.offer().proposal.funding().get(Side::A).as_slice()[0]
                .to_bytes()
                .to_vec()],
            "replacement spends the original reserved coin"
        );
        assert_eq!(
            requests[0], requests[1],
            "retry uses the identical signed request"
        );
    }
    assert_ne!(
        fresh.setup_id(),
        third.offer().proposal.setup_id(),
        "expired client revision one cannot pin recovery to a dead offer"
    );
    let setup_id = fresh.setup_id();
    assert_eq!(
        fresh.descriptor().channel().payment_terms().side[1].deposit,
        0
    );
    fresh.shutdown().await;
    drop(fresh);
    // The client settles its edge while the provider is down.
    provider.shutdown().await;
    assert_eq!(
        sealing_while(
            &mut devnet,
            Duration::from_millis(100),
            hellas_sdk::paid_client::settle_channel(
                &fresh_args,
                setup_id,
                agent_owner.principal(),
                &keys[3],
            )
        )
        .await
        .unwrap()
        .provider_payout,
        0
    );
    let endpoint = restart_client(endpoint).await;
    provider = start().await;
    fresh_args.provider_addrs = provider.endpoint.bound_sockets();
    // The restarted provider can post the deposit under its original delegated scope.
    let mut policy = policy;
    policy.offers.b.deposit = 12;
    policy.offers.b.penalty.violation = 12;
    policy.offers.b.route.award = 12;
    policy.timing.filing = Some(4);
    policy.timing.evidence =
        Some(policy.timing.admission + policy.timing.dispatch + policy.timing.delivery + 4);
    let revision = provider
        .admin
        .node()
        .paid_policy()
        .await
        .unwrap()
        .unwrap()
        .revision;
    provider.policy(&secret, revision.0, policy).await;
    let mut reopened = include_submissions(
        &mut devnet,
        open_session_as(
            &fresh_args,
            &endpoint,
            &keys[3],
            agent_owner.clone(),
            SessionOpenMode::Any,
        ),
    )
    .await
    .unwrap();
    assert_ne!(
        reopened.setup_id(),
        setup_id,
        "the same client is granted a new channel"
    );
    assert_eq!(
        reopened.descriptor().channel().payment_terms().side[1].deposit,
        12
    );
    reopened.shutdown().await;
    drop(reopened);
    grant_composition(&provider, &secret, root.path()).await;
    provider.grants.drain().await.unwrap();
    provider.shutdown().await;
    endpoint.close().await;
    devnet.shutdown().await;
}
