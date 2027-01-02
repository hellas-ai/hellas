//! Shared funded-channel and signed invocation fixtures for paid-work tests.

use super::transport::transport_pair;
use crate::job::{check_paid_input, paid_result};
use crate::model::setup::ObservedChannel;
use crate::model::work::{
    PaidChannel, PaidWorkError, WorkAuthorization, WorkResult, encode_kernel, signing_hash, work_id,
};
use crate::work::{
    BackendFault, ClientChannel as _, JobProposal, PaidEndpoint, RunOutcome, WorkBackend,
    WorkService, fetch_result_stream, run_accepted_work,
};
use hellas_kernel::{ChannelTerms, ChannelTiming, Penalty, PenaltyRoute, Side, SideTerms};
use hellas_private::StoreLocation;
use hellas_rpc::protocol::invocation::output::SignedOutput;
use hellas_rpc::services::work::WorkServer;
use hellas_wire::mux::MuxTransport;
use hellas_wire::{Dispatcher, StreamTransport};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use crate::model::setup::{ProviderChannelPolicy, ReadyChannel, WorkChannelDescriptor};
use crate::model::work::{PaidChannelPolicy, private_policy_commitment};
use crate::work_store::{
    ChannelRecord, ChannelStore, SetupDriver, SetupOrigin, SetupResources, SetupState, Setups,
};
use hellas_auth::{Digest, ProducerSigningKey, PublicKey};
use hellas_kernel::{
    BlockHeight, Decode as _, Edge, EdgeId, Fees, NetworkId, Parties, PartyKeys, Secp256k1Signer,
    Secp256k1Verifier,
};
use hellas_rpc::protocol::invocation::{
    self, Admission, Artifact, InvocationInput, InvocationPolicy, InvocationRequest, Limits,
    PreparedInvocation, compute, output,
};
use hellas_rpc::{Assurance, JsonBytes, OutputEventEnvelope, ProgramManifest};
use hellas_storage::{Transaction as _, home::HomeDatabase};

pub const HORIZON: u64 = 500;
pub const PRICE: u64 = 10;
pub const CREDIT_LIMIT: u64 = 40;

pub const CAP_A: u64 = 399;
pub const DEPOSIT_A: u64 = 601;
pub const DEPOSIT_B: u64 = 64;
pub const PAYMENT_VALUE: u64 = CAP_A + DEPOSIT_A + DEPOSIT_B;
pub const SALT: [u8; 32] = [0x5a; 32];

/// The finalized block both endpoints have processed through.
pub const CURSOR: u64 = 10;

/// The prompt this fixture's bundle carries, in tokens.
pub const PROMPT_TOKENS: u64 = 4;

/// A frame bound no legal delivery here comes close to.
pub const WIDE_FRAME: u32 = 262_144;

const FORMAT_VERSION: u8 = 1;
const TAG_EDGE: u8 = 5;
/// Agreed and Contested occupy bits two and three in the kernel close set.
const CHANNEL_CLOSES: u8 = 0b1100;

pub fn network() -> NetworkId {
    let Some(network) = NetworkId::new("hellas-test") else {
        panic!("a short ascii id is a legal network id");
    };
    network
}

/// The side-specific authorization digest for jobs on the fixture network.
pub fn job_consent(work: Digest, side: Side) -> hellas_kernel::PayloadHash {
    hellas_kernel::consent_digest(
        network(),
        signing_hash(work),
        side,
        hellas_kernel::Authority::Signer,
    )
}

pub fn signer(byte: u8) -> Secp256k1Signer {
    let Ok(signer) = Secp256k1Signer::from_secret_scalar([byte; 32]) else {
        panic!("a fixed scalar is a key");
    };
    signer
}

pub fn client() -> Secp256k1Signer {
    signer(0x21)
}

pub fn provider() -> Secp256k1Signer {
    signer(0x22)
}

pub fn edge() -> EdgeId {
    EdgeId::from_bytes([0x22; EdgeId::LENGTH])
}

/// A distinct payload digest per synthetic block.
pub fn payload_at(height: u64) -> [u8; 32] {
    let mut payload = [0xc0; 32];
    for (slot, byte) in payload.iter_mut().zip(height.to_be_bytes()) {
        *slot = byte;
    }
    payload
}

/// The local clock, as a fixture block's certified timestamp.
pub fn now_ms() -> u64 {
    super::now().0
}

/// A proof-checked read of one edge and its optional contest at the given height.
pub fn observed_at<'a>(
    height: u64,
    payment: &'a Edge,
    record: Option<&'a hellas_kernel::ChannelRecord>,
) -> ObservedChannel<'a> {
    ObservedChannel {
        settlement: None,
        height,
        certified_at_ms: now_ms(),
        payload: payload_at(height),
        payment: Some(payment),
        record,
    }
}

/// A canonical finalized start from side A, at the zero values before either lane moves.
pub fn contest_at(edge: EdgeId, height: u64) -> hellas_kernel::ChannelRecord {
    hellas_kernel::ChannelRecord {
        edge,
        start_id: hellas_kernel::StartId::from_bytes(payload_at(height)),
        start_height: height,
        kind: hellas_kernel::StartKind::By(Side::A),
        claim: 0,
        lanes: [0, 0],
        spoke: [true, false],
        slashed: [false; 2],
        exit: [true, false],
    }
}

/// A sink that takes every transaction and keeps nothing.
pub struct NullSink;

impl crate::work_close::TxSink for NullSink {
    async fn submit(
        &self,
        _tx: hellas_kernel::Tx,
    ) -> Result<hellas_rpc::SubmitTxOutcome, crate::work_close::BlockSourceError> {
        Ok(hellas_rpc::SubmitTxOutcome::Enqueued)
    }
}

/// One fresh certified read of the live fixture channel at `height`,
/// applied through a service's driver.
pub async fn observe_service(
    service: &crate::work::WorkService,
    height: u64,
    record: Option<&hellas_kernel::ChannelRecord>,
) {
    let payment = payment_object();
    let observed = observed_at(height, &payment, record);
    if let Err(error) = service.advance_close(&observed, &NullSink).await {
        panic!("the fixture read applies: {error}");
    }
}

/// Renews both sides' admission with one fresh read at `height`, for a
/// test that runs longer than the certified-age bound.
pub async fn refresh(
    client: &crate::work::ClientService,
    service: &crate::work::WorkService,
    ready: &ReadyChannel,
    height: u64,
) {
    let payment = payment_object();
    let observed = observed_at(height, &payment, None);
    client
        .observer()
        .drive()
        .expect("the client's driver is free")
        .observe(&observed)
        .await
        .expect("the fixture read applies");
    client
        .observer()
        .observe_ready(ready.clone())
        .await
        .expect("a fresh read restores client admission");
    observe_service(service, height, None).await;
    service
        .observe_ready(ready.clone())
        .await
        .expect("a fresh read restores provider admission");
}

/// Moves the channel's cursor to `height` with one fresh certified read of
/// the live, uncontested fixture channel, through the production observer.
pub async fn advance(store: &mut crate::work_store::ChannelStore, height: u64) {
    if store.state().cursor().0 >= height {
        return;
    }
    let payment = payment_object();
    let observed = observed_at(height, &payment, None);
    if let Err(error) = crate::work_close::observe(
        store,
        &observed,
        &hellas_kernel::Secp256k1Verifier::new(),
        super::current(),
    )
    .await
    {
        panic!("the fixture read applies: {error}");
    }
}

pub fn channel_policy() -> PaidChannelPolicy {
    credit_policy(CREDIT_LIMIT, CREDIT_LIMIT)
}

pub const TEST_TIMING: ChannelTiming = ChannelTiming {
    admission: 40,
    dispatch: 48,
    delivery: 2,
    grace: 100,
    response: 8,
    filing: 1,
    evidence: 91,
};

/// A test source that either holds the anchor's certified block or another one.
pub fn certified(matches: bool) -> crate::work::AnchorCertification {
    if matches {
        crate::work::AnchorCertification::Certified
    } else {
        crate::work::AnchorCertification::NotCertified
    }
}

pub fn payment_terms() -> ChannelTerms {
    let side = [(CAP_A, DEPOSIT_A, 0, 0), (0, DEPOSIT_B, PRICE, 40)].map(
        |(cap, deposit, violation, job_price_max)| SideTerms {
            cap,
            deposit,
            penalty: Penalty {
                understate: 10,
                violation,
                miss: 2,
            },
            route: PenaltyRoute {
                award: deposit,
                remainder: None,
            },
            job_price_max,
        },
    );
    ChannelTerms {
        parties: Parties::new(
            PartyKeys::sole(client().party_key()),
            PartyKeys::sole(provider().party_key()),
        ),
        horizon: BlockHeight::new(HORIZON),
        timing: TEST_TIMING,
        side,
        fee_payer: Side::A,
        private_policy_commitment: private_policy_commitment(network(), &SALT, &channel_policy()),
    }
}

pub fn provider_policy() -> ProviderChannelPolicy {
    ProviderChannelPolicy {
        network: network(),
        policy_salt: SALT,
        channel_policy: channel_policy(),
        invocation_policy: work_policy(),
        fixed_price: PRICE,
        timing: TEST_TIMING,
    }
}

pub fn setup_offer() -> crate::model::bundle::ChannelSetup {
    use hellas_kernel::{CoinId, Funding, List, MAX_PARTY_INPUTS};
    let [a, b] =
        [1, 2].map(|byte| List::take([CoinId::from_bytes([byte; 32]); MAX_PARTY_INPUTS], 1));
    crate::model::bundle::ChannelSetup::offer(network(), Funding::new(a, b), payment_terms())
        .unwrap()
}

/// `proposal` as [`provider`] offers it.
pub fn signed_offer(
    proposal: crate::model::bundle::ChannelSetup,
    policy: crate::model::setup::ProviderChannelPolicy,
) -> crate::model::offer::SignedPaidOffer {
    let key = provider_producer();
    let offer = crate::model::offer::PaidOffer {
        provider: super::enrollment(&key, &key, [0x62; 32], [3; 32]),
        proposal,
        policy,
    };
    crate::model::offer::SignedPaidOffer::sign(offer, &provider()).unwrap()
}

/// The three signed stages of one funded channel handshake.
pub fn setup_revisions() -> [crate::model::bundle::ChannelSetup; 3] {
    let offer = setup_offer();
    let consent =
        |bundle: &crate::model::bundle::ChannelSetup, side: Side, signer: Secp256k1Signer| {
            hellas_kernel::PartyAuth::owner(
                signer.sign(bundle.consent(side, hellas_kernel::Authority::Owner)),
            )
        };
    let a = offer
        .clone()
        .sign(Side::A, consent(&offer, Side::A, client()))
        .unwrap();
    let b = a
        .clone()
        .sign(Side::B, consent(&a, Side::B, provider()))
        .unwrap();
    [offer, a, b]
}

pub fn origin() -> SetupOrigin {
    SetupOrigin {
        edge: edge(),
        height: 0,
        payload: payload_at(0),
    }
}

pub fn fixed_price() -> u64 {
    PRICE
}

pub fn environment() -> compute::Environment {
    compute::Environment {
        sources: vec![],
        model: Default::default(),
    }
}
/// The evaluator a HIP executor registers, so test jobs run on one.
pub fn evaluator() -> String {
    compute::evaluator("hip", "gfx1151")
}
pub fn manifest() -> ProgramManifest {
    environment().manifest(&evaluator()).unwrap()
}
pub fn plan() -> compute::Plan {
    compute::Plan {
        calls: vec![compute::Call {
            entry: "answer".into(),
            args: vec![],
            bind: vec![compute::Bind::Name("answer".into())],
        }],
        step: None,
        outputs: vec![compute::Declared {
            slot: "answer".into(),
            kind: compute::OutputKind::Buffer { max_bytes: 4096 },
        }],
    }
}
pub fn invocation_request(nonce: u8) -> InvocationRequest {
    bundle(nonce).request
}
pub fn bundle(nonce: u8) -> PreparedInvocation {
    bundle_for(&manifest(), &work_policy(), nonce)
}
pub fn bundle_for(
    manifest: &ProgramManifest,
    policy: &InvocationPolicy,
    nonce: u8,
) -> PreparedInvocation {
    let input = InvocationInput {
        artifacts: vec![],
        parameters: JsonBytes(plan().canonical_bytes().unwrap()),
    };
    PreparedInvocation::new(
        InvocationRequest {
            execution_environment: manifest.content_id(),
            input: input.content_id().unwrap(),
            runner_public_key: PublicKey::Secp256k1(provider().party_key().to_bytes()),
            nonce: [nonce; 32],
            assurance: Assurance::ProducerSigned,
            retain: true,
        },
        manifest,
        input,
        policy.canonical_bytes().unwrap(),
    )
    .unwrap()
}

pub fn anchor_at(height: u64) -> hellas_kernel::WorkAnchor {
    hellas_kernel::WorkAnchor {
        height: BlockHeight::new(height),
        payload: hellas_kernel::PayloadHash::from_bytes(payload_at(height)),
    }
}

pub const fn deadlines() -> hellas_kernel::WorkJobDeadlines {
    hellas_kernel::WorkJobDeadlines {
        acceptance: BlockHeight::new(50),
        dispatch: BlockHeight::new(98),
        terminal: BlockHeight::new(100),
        payment: BlockHeight::new(200),
    }
}

pub fn payment_object() -> Edge {
    payment_object_for(payment_terms())
}

/// The funded fixture edge at zero fees, with its parties and timeout from the supplied terms.
pub fn payment_object_for(terms: ChannelTerms) -> Edge {
    let value: u64 = terms.side.iter().map(|side| side.locked().unwrap()).sum();
    let mut bytes = vec![FORMAT_VERSION, TAG_EDGE];
    bytes.extend(value.to_be_bytes());
    bytes.extend(0_u64.to_be_bytes());
    bytes.extend(encode_kernel(&Fees::ZERO));
    bytes.extend(encode_kernel(&terms.rent_until().unwrap()));
    bytes.extend(encode_kernel(&terms.parties));
    bytes.extend(terms.hash().as_bytes());
    bytes.push(CHANNEL_CLOSES);
    Edge::decode_exact(&bytes).unwrap()
}

pub fn bundle_bytes(nonce: u8) -> Vec<u8> {
    match bundle(nonce).canonical_bytes() {
        Ok(bytes) => bytes,
        Err(error) => panic!("the fixture bundle encodes: {error}"),
    }
}

/// A fixture client resolves its locally held objects before exercising the
/// provider's upload and reference-only acceptance methods. Requests produced
/// by PaidEndpoint already name a reference; hand-authored fixture requests
/// still carry their local body here, before any provider call.
pub fn fixture_uploads(
    channel: &crate::model::work::PaidChannel,
    request: &hellas_rpc::pb::work::AcceptWorkRequest,
) -> (
    hellas_rpc::pb::work::AcceptWorkRequest,
    Vec<hellas_rpc::pb::content::UploadRequest>,
) {
    use hellas_rpc::protocol::content::decode_reference;
    let bytes = if let Some(reference) = decode_reference(&request.prepared_input) {
        let Some(bytes) = (0..=u8::MAX)
            .map(bundle_bytes)
            .find(|bytes| hellas_rpc::ContentRef::for_bytes(bytes) == reference)
        else {
            return (request.clone(), vec![]);
        };
        bytes
    } else {
        request.prepared_input.clone()
    };
    input_uploads(channel, request, &bytes)
}

pub fn input_uploads(
    _channel: &crate::model::work::PaidChannel,
    request: &hellas_rpc::pb::work::AcceptWorkRequest,
    bytes: &[u8],
) -> (
    hellas_rpc::pb::work::AcceptWorkRequest,
    Vec<hellas_rpc::pb::content::UploadRequest>,
) {
    let mut wire = request.clone();
    let Ok(input) =
        PreparedInvocation::from_canonical_bytes(bytes, crate::content::MAX_CONTENT_BYTES)
    else {
        return (wire, vec![]);
    };
    wire.prepared_input =
        hellas_rpc::protocol::content::encode_reference(hellas_rpc::ContentRef::for_bytes(bytes));
    let frames = super::upload_frames(
        &wire,
        input.manifest().canonical_bytes(),
        program_root(&input),
        bytes,
        |opening| {
            client()
                .sign(signing_hash(crate::job::opening_digest(opening, &[7; 32])))
                .as_bytes()
                .to_vec()
        },
    );
    (wire, frames)
}

pub async fn accept_uploaded_service(
    service: &crate::work::WorkService,
    request: &hellas_rpc::pb::work::AcceptWorkRequest,
) -> hellas_rpc::pb::work::AcceptWorkResponse {
    let Ok(channel) = service.with_state(|state| state.channel().clone()).await else {
        return service.accept(request, None).await.unwrap();
    };
    let (wire, frames) = fixture_uploads(&channel, request);
    send_frames(service, &wire, frames).await
}

async fn send_frames(
    service: &WorkService,
    wire: &hellas_rpc::pb::work::AcceptWorkRequest,
    frames: Vec<hellas_rpc::pb::content::UploadRequest>,
) -> hellas_rpc::pb::work::AcceptWorkResponse {
    // Direct-service fixtures run sequentially; concurrent callers use serve_work.
    assert_eq!(
        service.content_upload_count().await.unwrap(),
        0,
        "acceptance fixture needs its own upload carrier"
    );
    let connection = crate::work::admission::Cancellation::new();
    let _stop = crate::work::admission::CancelOnFailure(vec![connection.clone()]);
    if !frames.is_empty() {
        let stream = service
            .upload_stream(
                Box::pin(futures::stream::iter(frames.into_iter().map(Ok))),
                hellas_wire::TransportContext {
                    open_exporter: Some([7; 32]),
                    ..Default::default()
                },
                connection.clone(),
            )
            .await;
        // A durable acceptance, expiry or closed readiness can be answered even
        // when this connection cannot open a fresh upload scope.
        let _ = super::drive_upload(stream).await;
    }
    let response = service
        .accept_with_anchor(wire, None, |anchor| async move {
            certified(anchor == anchor_at(anchor.height.get()))
        })
        .await
        .unwrap();
    connection.cancel();
    async {
        while service.content_upload_count().await.unwrap() != 0 {
            tokio::task::yield_now().await;
        }
    }
    .await;
    response
}

pub async fn seed_content(
    store: &mut ChannelStore,
    authorization: WorkAuthorization,
    input: bytes::Bytes,
) {
    if crate::model::work::work_content(hellas_rpc::ContentRef::for_bytes(&input))
        != authorization.input_content
    {
        return;
    }
    let Ok(prepared) =
        PreparedInvocation::from_canonical_bytes(&input, crate::content::MAX_CONTENT_BYTES)
    else {
        return;
    };
    let root = program_root(&prepared);
    let policy =
        InvocationPolicy::from_canonical_bytes(prepared.application_policy.as_bytes()).unwrap();
    let Ok(closure) = crate::job::content_closure(
        &policy,
        prepared.manifest(),
        &root,
        crate::model::work::rpc_content(authorization.input_content),
    ) else {
        return;
    };
    let work = work_id(store.state().channel(), &authorization);
    if store.state().terminal_by_id(work).is_some() {
        return;
    }
    let Ok((content, scope)) = store
        .open_content(
            work,
            hellas_rpc::Retention::from(authorization.retention.should_retain()),
            closure,
            policy.limits.max_upload_bytes,
        )
        .await
    else {
        return;
    };
    if authorization.retention.should_retain() {
        let output = (store.state().side() == authorization.worker).then(|| {
            policy
                .classify_manifest(prepared.manifest())
                .unwrap()
                .max_spool_bytes
        });
        store.reserve_retained(work, output).await.unwrap();
    }
    for bytes in (!root.is_empty())
        .then_some(root.as_slice())
        .into_iter()
        .chain([input.as_ref()])
    {
        crate::content::upload_bytes(&content, &scope, bytes, None)
            .await
            .unwrap();
    }
}

pub async fn commit(store: &mut ChannelStore, record: ChannelRecord) {
    if let ChannelRecord::JobProposed {
        authorization,
        prepared_input,
        ..
    } = &record
    {
        seed_content(store, *authorization, prepared_input.clone()).await;
    }
    if let Err(error) = store.commit(record, &Secp256k1Verifier::new()).await {
        panic!("the fixture record commits: {error}");
    }
}

pub fn transcript_for(request: &InvocationRequest, answer: &[u32]) -> SignedOutput {
    transcript_chunks(
        request,
        &[answer],
        &provider_producer(),
        PROMPT_TOKENS,
        Digest::from_bytes([0x77; 32]),
    )
}

/// An endpoint whose readiness arrived now, as a fixture's certified reads do.
pub fn endpoint(
    ready: ReadyChannel,
    store: ChannelStore,
    signer: Secp256k1Signer,
) -> Result<PaidEndpoint, crate::work::EndpointError> {
    PaidEndpoint::new(ready, store, signer, super::current())
}

pub async fn propose_work(
    transport: MuxTransport,
    client: &mut crate::work::ClientService,
    proposal: &JobProposal,
    content: &(
        hellas_store::content::LocalStore,
        hellas_store::content::Scope,
    ),
) -> Result<Digest, crate::work::ProposeError> {
    client.propose(proposal, content).await?;
    let id = client
        .with_state(|state| state.job_book().pending_proposal().unwrap())
        .await?;
    crate::work::resume_work_proposal(transport, client, id, content, &Default::default()).await
}

/// Pays from a standalone client endpoint at the fixture's wall time: the
/// certificate is committed, sent, and its answer recorded.
pub async fn admit_payment<T>(
    wire: &hellas_rpc::services::work::WorkClientImpl<T>,
    client: &mut PaidEndpoint,
    work_id: Digest,
) -> Result<u64, crate::work::PaymentError>
where
    T: hellas_wire::StreamTransport + Clone + Send + Sync,
    T::Error: std::error::Error + Send + Sync + 'static,
    T::Stream: 'static,
{
    let request = client.pay(work_id, super::current()).await?;
    let response = wire.admit_certificate(request).await?;
    client.acknowledged(work_id, &response)
}

/// Observe the fixture's fixed finalized snapshot through the real shared client.
/// Expiry tests supply their own bounded observation instead.
pub async fn client_service(
    endpoint: crate::work::PaidEndpoint,
    ready: ReadyChannel,
) -> crate::work::ClientService {
    let service = crate::work::ClientService::new(super::context(), endpoint);
    service.observer().observe_ready(ready).await.unwrap();
    service
}

/// The host reopens every channel before calling finish_recovery.
pub async fn content_store(root: &std::path::Path) -> hellas_store::content::DiskStore {
    hellas_store::content::DiskStore::open(
        hellas_private::StoreLocation::for_test(root).child("content"),
        vec![],
        hellas_store::content::IndexMode::Resume,
        None,
        hellas_store::content::Reservations::ram(crate::content::DEFAULT_MAX_STAGING_BYTES),
        false,
    )
    .await
    .unwrap()
}

/// Opens a channel that has no opening of its own, in the home at `location`.
pub async fn open_channel(
    location: &StoreLocation,
    channel: crate::model::work::PaidChannel,
    side: Side,
    origin: SetupOrigin,
    content: hellas_store::content::DiskStore,
) -> Result<ChannelStore, crate::work_store::WorkStoreError> {
    let setups = Setups::new(HomeDatabase::at(location), SALT, side);
    let id = channel.edge().into();
    let (chain, side, setup) = setups.key(&id);
    let mut tx = setups.database().write().await?;
    sqlx::query_file!("queries/test_paid_setup.sql", chain, side, setup)
        .execute(tx.connection())
        .await?;
    tx.commit().await?;
    ChannelStore::open(&setups, channel, origin, content, &Secp256k1Verifier::new()).await
}

pub async fn store_at(
    root: &std::path::Path,
    ready: &ReadyChannel,
    side: Side,
    height: u64,
) -> ChannelStore {
    store_for_channel(root, ready.channel(), side, height).await
}

pub async fn store_for_channel(
    root: &std::path::Path,
    channel: &crate::model::work::PaidChannel,
    side: Side,
    height: u64,
) -> ChannelStore {
    let content = content_store(root).await;
    let location = StoreLocation::for_test(root);
    let mut store =
        match open_channel(&location, channel.clone(), side, origin(), content.clone()).await {
            Ok(store) => store,
            Err(error) => panic!("the fixture store opens: {error}"),
        };
    content.finish_recovery().await.unwrap();
    advance(&mut store, height).await;
    store
}

pub fn work_policy() -> InvocationPolicy {
    InvocationPolicy {
        admissions: vec![Admission::evaluator(evaluator())],
        limits: Limits {
            max_upload_bytes: 1 << 20,
            max_output_bytes: 1 << 20,
            max_steps: 128,
            execution_timeout_ms: 60_000,
        },
    }
}

/// The same scalar as the provider's channel party key.
pub fn provider_producer() -> ProducerSigningKey {
    match ProducerSigningKey::from_secret_bytes([0x22; 32]) {
        Ok(key) => key,
        Err(error) => panic!("a fixed scalar is a producer key: {error}"),
    }
}

pub fn descriptor() -> WorkChannelDescriptor {
    descriptor_with(work_policy())
}

pub fn descriptor_with(policy: InvocationPolicy) -> WorkChannelDescriptor {
    let policy = ProviderChannelPolicy {
        invocation_policy: policy,
        fixed_price: fixed_price(),
        ..provider_policy()
    };
    match policy.admit(edge(), payment_terms()) {
        Ok(descriptor) => descriptor,
        Err(error) => panic!("the fixture channel opens: {error}"),
    }
}

pub async fn accept_uploaded_client(
    service: &crate::work::WorkService,
    client: &crate::work::ClientService,
    request: &hellas_rpc::pb::work::AcceptWorkRequest,
) -> hellas_rpc::pb::work::AcceptWorkResponse {
    use crate::model::work::{WorkAuthorization, work_id};
    let Ok(a) = WorkAuthorization::decode_exact(&request.authorization) else {
        return service.accept(request, None).await.unwrap();
    };
    let frames = client
        .with_state(|state| {
            let id = work_id(state.channel(), &a);
            state
                .job_by_id(id)
                .map(|job| input_uploads(state.channel(), request, job.prepared_input()))
        })
        .await
        .unwrap();
    match frames {
        Some((wire, frames)) => send_frames(service, &wire, frames).await,
        None => service.accept(request, None).await.unwrap(),
    }
}

pub const NONCE: u8 = 1;

pub fn ready() -> ReadyChannel {
    ready_of(&descriptor(), CURSOR)
}

// ── The prepared inputs a job executes from ───────────────────────────

pub fn authorization() -> WorkAuthorization {
    match crate::job::propose(
        ready().channel(),
        Side::B,
        &work_policy(),
        fixed_price(),
        &bundle(NONCE),
        u64::from(NONCE),
        anchor_at(CURSOR),
    ) {
        Ok(authorization) => authorization,
        Err(error) => panic!("the fixture authorization builds: {error}"),
    }
}

/// Puts one accepted job in both stores, and returns its `work_id`.
///
/// The acceptance exchange has its own file; these tests are about what
/// happens after both signatures exist.
pub async fn accept(stores: &mut [&mut ChannelStore]) -> Digest {
    let authorization = authorization();
    let ready = ready();
    let id = work_id(ready.channel(), &authorization);
    let Ok(prepared_input) = bundle(NONCE).canonical_bytes() else {
        panic!("the fixture bundle encodes");
    };
    for store in stores {
        commit(
            store,
            ChannelRecord::JobProposed {
                authorization,
                client_signature: client().sign(ready.channel().job_consent(id, Side::A)),
                prepared_input: prepared_input.clone().into(),
            },
        )
        .await;
        commit(
            store,
            ChannelRecord::JobAccepted {
                work_id: id,
                provider_signature: provider().sign(ready.channel().job_consent(id, Side::B)),
            },
        )
        .await;
    }
    id
}

// ── Transcripts and the backend that produces them ────────────────────

pub const ANSWER: [u32; 5] = [101, 102, 103, 104, 105];

/// A backend that counts its calls and signs the fixture answer.
pub struct AnsweringBackend {
    pub calls: Arc<AtomicUsize>,
    transcript: fn(&InvocationRequest, &[u32]) -> SignedOutput,
}

impl AnsweringBackend {
    pub fn with_transcript(transcript: fn(&InvocationRequest, &[u32]) -> SignedOutput) -> Self {
        Self {
            transcript,
            ..Self::new()
        }
    }

    pub fn new() -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            transcript: transcript_for,
        }
    }
}

impl WorkBackend for AnsweringBackend {
    fn try_admit(
        &self,
        backend: &crate::work::admission::BackendKey,
        _caller: hellas_auth::PublicKey,
    ) -> Result<crate::work::admission::WorkPermit, BackendFault> {
        let domain = backend.domain();
        Err(crate::work::admission::AdmissionError::Unsupported(domain).into())
    }

    async fn execute(
        &self,
        prepared: crate::work::Admitted<PreparedInvocation>,
    ) -> Result<SignedOutput, BackendFault> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let produced = (self.transcript)(&prepared.invocation().request, &ANSWER);
        Ok(produced)
    }
}

/// Runs one accepted job to a signed, durable result.
pub async fn run_to_result(service: &WorkService, ready: &ReadyChannel, id: Digest) {
    let backend = AnsweringBackend::new();
    let outcome = run_accepted_work(service, ready, &backend, id, None).await;
    assert!(
        matches!(outcome, Ok(RunOutcome::Completed { .. })),
        "the fixture job completes: {outcome:?}",
    );
}

// ── Transport plumbing ────────────────────────────────────────────────

/// Stops one serving task and waits for it to be gone.
///
/// Awaited rather than merely cancelled: the task holds a handle to the
/// provider's endpoint, and a test that reopens that channel
/// needs the process to have actually let go of it.
pub async fn stop(serving: tokio::task::JoinHandle<()>) {
    serving.abort();
    let _ = serving.await;
}

pub fn serve_work(transport: MuxTransport, service: WorkService) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        use hellas_wire::MethodMarker;
        let connection = crate::work::admission::Cancellation::new();
        let _stop = crate::work::admission::CancelOnFailure(vec![connection.clone()]);
        let server = WorkServer(service);
        while let Ok(Some(inbound)) = transport.accept().await {
            if inbound.method_id == hellas_rpc::services::content::Upload::METHOD_ID {
                let context = inbound.context.clone();
                let (service, connection) = (server.0.clone(), connection.clone());
                let _ = hellas_rpc::call::dispatch_bidi_streaming::<
                    MuxTransport,
                    hellas_rpc::services::content::Upload,
                    _,
                    _,
                    _,
                >(inbound, |requests| async move {
                    service
                        .upload_stream(Box::pin(requests), context, connection)
                        .await
                })
                .await;
            } else {
                let _ = Dispatcher::<MuxTransport>::dispatch(&server, inbound).await;
            }
        }
    })
}

// ── Canonical chain objects, spelled out ──────────────────────────────

// ── The state this phase begins from ──────────────────────────────────

/// One job, accepted, computed, delivered and independently checked.
///
/// Everything before the payment, driven exactly as the earlier phases
/// drive it, because a payment for a job that reached this state any
/// other way would be a payment for something these tests invented.
pub struct Checked {
    pub client_root: tempfile::TempDir,
    pub provider_root: tempfile::TempDir,
    pub ready: ReadyChannel,
    pub service: WorkService,
    pub client: PaidEndpoint,
    pub id: Digest,
}

pub fn paid_terminal_result(
    channel: &PaidChannel,
    a: &WorkAuthorization,
    policy: &InvocationPolicy,
    input: &PreparedInvocation,
    events: &[OutputEventEnvelope],
) -> Result<WorkResult, PaidWorkError> {
    let facts = check_paid_input(channel, a, policy, input)?;
    let verified = input.verify_output(
        policy,
        &PublicKey::Secp256k1(channel.signer(a.worker.other()).to_bytes()),
        &PublicKey::Secp256k1(channel.signer(a.worker).to_bytes()),
        events,
    )?;
    paid_result(work_id(channel, a), policy, input, facts, &verified)
}

pub fn result_record(
    channel: &crate::model::work::PaidChannel,
    authorization: &WorkAuthorization,
    input: &PreparedInvocation,
    events: &[OutputEventEnvelope],
    result: crate::model::work::WorkResult,
    signer: &Secp256k1Signer,
) -> ChannelRecord {
    let (policy, facts) = crate::job::job_facts(channel, authorization, input).unwrap();
    let caller = PublicKey::Secp256k1(channel.signer(authorization.worker.other()).to_bytes());
    let provider = PublicKey::Secp256k1(channel.signer(authorization.worker).to_bytes());
    let verified = input
        .verify_output(&policy, &caller, &provider, events)
        .unwrap();
    let signature = signer.sign(signing_hash(crate::model::work::result_digest(
        channel, &result,
    )));
    let (checked, _) = crate::work::CheckedResult::received(
        channel,
        authorization,
        input,
        facts,
        &policy,
        verified,
        hellas_kernel::SignedWorkResult { result, signature },
    )
    .unwrap();
    ChannelRecord::JobResult(checked)
}

pub async fn checked_job() -> Checked {
    let client_root = tempfile::tempdir().expect("a temp dir");
    let provider_root = tempfile::tempdir().expect("a temp dir");
    let descriptor = descriptor();
    let mut client_store =
        store_for_channel(client_root.path(), descriptor.channel(), Side::A, CURSOR).await;
    let mut provider_store =
        store_for_channel(provider_root.path(), descriptor.channel(), Side::B, CURSOR).await;
    let id = accept(&mut [&mut client_store, &mut provider_store]).await;

    let ready = ready_of(&descriptor, CURSOR);
    let Ok(provider_endpoint) = endpoint(ready.clone(), provider_store, provider()) else {
        panic!("the provider endpoint binds");
    };
    let service = WorkService::new(super::context(), provider_endpoint);
    let Ok(mut client) = endpoint(ready.clone(), client_store, client()) else {
        panic!("the client endpoint binds");
    };
    run_to_result(&service, &ready, id).await;

    let (transport, server) = transport_pair();
    let serving = serve_work(server, service.clone());
    let delivered = fetch_result_stream(transport, &mut client, &ready, id, |_| Ok(())).await;
    stop(serving).await;
    if let Err(error) = delivered {
        panic!("the fixture delivery completes: {error}");
    }
    Checked {
        client_root,
        provider_root,
        ready,
        service,
        client,
        id,
    }
}

pub const fn credit_policy(compute: u64, delivery: u64) -> PaidChannelPolicy {
    PaidChannelPolicy::one_way(compute, delivery)
}

impl Default for AnsweringBackend {
    fn default() -> Self {
        Self::new()
    }
}

pub fn transcript_chunks(
    request: &InvocationRequest,
    chunks: &[&[u32]],
    key: &ProducerSigningKey,
    input_units: u64,
    text_artifact: Digest,
) -> SignedOutput {
    let _ = (input_units, text_artifact);
    let answer: Vec<u8> = chunks
        .iter()
        .flat_map(|chunk| chunk.iter().flat_map(|v| v.to_le_bytes()))
        .collect();
    output::InvocationOutput {
        outcome: output::Outcome::Succeeded,
        artifacts: vec![Artifact::new("answer", "catena.bytes.v1", answer)],
        metadata: JsonBytes(
            hellas_rpc::protocol::value::canonical_dag_cbor(&compute::RunMetadata {
                steps: 0,
                stop: None,
            })
            .unwrap(),
        ),
    }
    .sign(request, key, 1024)
    .unwrap()
}

pub fn ready_of(descriptor: &WorkChannelDescriptor, height: u64) -> ReadyChannel {
    let payment = payment_object();
    let observed = observed_at(height, &payment, None);
    match descriptor.check_ready(&observed) {
        Ok(ready) => ready,
        Err(error) => panic!("the fixture channel is ready: {error}"),
    }
}

/// The openings one side keeps in the home at `root`.
pub fn setups(root: &std::path::Path, side: Side) -> Setups {
    let home = HomeDatabase::at(&StoreLocation::for_test(root));
    Setups::new(home, SALT, side)
}

/// What the endpoint that signs with `signer` drives its openings with.
pub async fn setup_resources(root: &std::path::Path, signer: Secp256k1Signer) -> SetupResources {
    SetupResources {
        signer,
        content: content_store(root).await,
    }
}

/// Saves `bundle` as if the other side had just sent it.
pub async fn receive_setup(
    driver: &SetupDriver,
    bundle: crate::model::bundle::ChannelSetup,
) -> SetupState {
    let (state, ()) = driver.step(|state| state.extend(bundle)).await.unwrap();
    state
}

/// A Fetch invocation on the same financial channel, with ephemeral content.
pub fn fetch_policy() -> InvocationPolicy {
    use invocation::fetch::{FetchAdmission, FetchLimits, FetchRoutePolicy};
    InvocationPolicy {
        admissions: vec![Admission::Fetch {
            admission: FetchAdmission {
                resource: None,
                contract: hellas_rpc::FetchContract::http().unwrap(),
                route: FetchRoutePolicy::open_fetch(false, vec!["example.com".into()]),
                limits: FetchLimits {
                    max_request_body_bytes: 4096,
                    max_output_events: 64,
                    max_spool_bytes: 1 << 20,
                    max_encoded_result_frame: 262144,
                    max_encoded_prepared_input: 1 << 20,
                },
            },
        }],
        limits: work_policy().limits,
    }
}
pub fn fetch_bundle(nonce: u8) -> PreparedInvocation {
    let contract = hellas_rpc::FetchContract::http().unwrap();
    let body = serde_json::to_vec(&hellas_fetch::http::HttpFetchRequest {
        url: "https://example.com/private-input".into(),
        method: "GET".into(),
        headers: vec![],
        body_base64: String::new(),
        tls: Some(hellas_fetch::HttpTls {
            roots: hellas_fetch::HttpTrustRoots::WebPki,
            spki_sha256: vec![],
        }),
        max_response_bytes: 128,
    })
    .unwrap();
    let caller = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
    let events = hellas_rpc::fetch::build_input_events_with_retention(
        hellas_rpc::fetch::FetchTarget::Generic,
        "http",
        "fetch",
        &body,
        contract.manifest_id(),
        Assurance::ProducerSigned,
        &caller,
        hellas_rpc::Retention::Ephemeral,
    )
    .unwrap();
    invocation::fetch::prepare(
        &events,
        &contract,
        provider_producer().public_key(),
        fetch_policy().canonical_bytes().unwrap(),
        [nonce; 32],
    )
    .unwrap()
}
/// Upload and countersign a Fetch job with the supplied delivery limits.
pub async fn accept_fetch(
    root: &std::path::Path,
    policy: InvocationPolicy,
) -> (WorkService, ReadyChannel, Digest) {
    let mut input = fetch_bundle(1);
    input.application_policy = JsonBytes(policy.canonical_bytes().unwrap());
    let ready = ready_of(&descriptor_with(policy), CURSOR);
    let endpoint = async |side, signer, name: &str| {
        let store = store_at(&root.join(name), &ready, side, CURSOR).await;
        endpoint(ready.clone(), store, signer).unwrap()
    };
    let mut buyer = client_service(endpoint(Side::A, client(), "a").await, ready.clone()).await;
    let service = WorkService::new(super::context(), endpoint(Side::B, provider(), "b").await);
    let proposal = buyer
        .propose(
            &JobProposal {
                prepared_input: input,
            },
            &program_content().await,
        )
        .await
        .unwrap();
    let reply = accept_uploaded_client(&service, &buyer, &proposal).await;
    let id = buyer
        .client()
        .await
        .unwrap()
        .accepted(&reply)
        .await
        .unwrap();
    (service, ready, id)
}

pub fn fetch_transcript(input: &PreparedInvocation) -> SignedOutput {
    use hellas_fetch::http::HttpResponseEvent;
    use hellas_rpc::output::{AdaptorEvent, OutputEvent};
    let events = [
        OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Head {
            dropped_non_ascii: false,
            status: 200,
            headers: vec![],
        })),
        OutputEvent::Adaptor(AdaptorEvent::Http(HttpResponseEvent::Body {
            base64: "cHJpdmF0ZS1yZXN1bHQ=".into(),
        })),
    ]
    .iter()
    .map(|e| hellas_rpc::fetch::encode_fetch_event_payload(e).unwrap())
    .collect::<Vec<_>>();
    let terminal =
        hellas_rpc::fetch::encode_http_terminal(hellas_rpc::output::HttpFraming::Length).unwrap();
    invocation::fetch::output(&events, &terminal)
        .unwrap()
        .sign(&input.request, &provider_producer(), 1024)
        .unwrap()
}

pub fn program_root(input: &PreparedInvocation) -> Vec<u8> {
    if input.request.execution_environment == manifest().content_id() {
        environment().canonical_bytes().unwrap()
    } else {
        Vec::new()
    }
}
pub async fn program_content() -> (
    hellas_store::content::LocalStore,
    hellas_store::content::Scope,
) {
    use hellas_store::content::*;
    let store = MemoryStore::new(Reservations::ram(crate::content::DEFAULT_MAX_STAGING_BYTES));
    let bytes = environment().canonical_bytes().unwrap();
    let object = hellas_rpc::ContentRef::for_bytes(&bytes);
    crate::content::upload_bytes(
        &store,
        &Scope::Owner,
        &bytes,
        Some(crate::content::object_pin(object).unwrap()),
    )
    .await
    .unwrap();
    (LocalStore::Memory(store), Scope::Owner)
}
