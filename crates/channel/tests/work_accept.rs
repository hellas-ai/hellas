//! The bilateral acceptance exchange: what each side has on its disk
//! before it releases a signature, and what it answers when it will not.
//!
//! Replay reopens the actual journals after releasing their writers;
//! abrupt process-loss coverage is in the SDK lifecycle target. The happy
//! path runs over a real multiplexed
//! transport, so the request is framed, routed by method id, decoded,
//! and answered rather than handed to a function.

use hellas_private::StoreLocation;
use std::sync::Arc;
use support::temp;

use hellas_auth::Digest;
use hellas_auth::PublicKey;
use hellas_channel::job::{prepared_input_digest, propose as propose_authorization};
use hellas_channel::model::setup::{ReadyChannel, WorkChannelDescriptor};
use hellas_channel::model::work::{
    PaidChannel, PrivateRecord as _, WorkAnchor, WorkAuthorization, work_id,
};
use hellas_channel::test_support::channel::accept_uploaded_service;
use hellas_channel::test_support::channel::{
    CURSOR, PRICE, SALT, advance, bundle, bundle_bytes, channel_policy, client, deadlines,
    descriptor, descriptor_with as descriptor_with_policy, endpoint, fixed_price,
    invocation_request, manifest, network, origin, payload_at, payment_terms, provider, signer,
    work_policy,
};
use hellas_channel::test_support::context;
use hellas_channel::work::{
    ClientChannel as _, ClientService, CloseEndpoint, EndpointError, JobProposal, PaidEndpoint,
    ProposeError, WorkRefusal, WorkService, propose_work,
};
use hellas_channel::work_close::CloseChannel as _;
use hellas_channel::work_store::{
    Channel, ChannelRecord, ChannelStore, JobPhase, JobState, SetupOrigin, TerminalOutcome,
};
use hellas_kernel::{EdgeId, Secp256k1Signer, Secp256k1Verifier, Sig, SigVerifier as _};
use hellas_rpc::pb::work::{
    AcceptWorkRequest, AcceptWorkResponse, WorkAccepted, WorkRefusalCode, WorkRefused,
    accept_work_response::Outcome,
};
use hellas_rpc::protocol::invocation::{PreparedInvocation, compute};

use hellas_rpc::ContentId;
use hellas_rpc::services::work::Work;
use hellas_wire::mux::MuxTransport;
use hellas_wire::{ServiceMarker, StreamTransport};

mod support;

// ── Fixture ───────────────────────────────────────────────────────────

/// A third party with no role on this channel.
fn stranger() -> Secp256k1Signer {
    signer(0x23)
}

fn ready() -> ReadyChannel {
    ready_with_descriptor(descriptor())
}

fn ready_with_descriptor(descriptor: WorkChannelDescriptor) -> ReadyChannel {
    hellas_channel::test_support::channel::ready_of(&descriptor, CURSOR)
}

async fn store(root: &std::path::Path, role: hellas_kernel::Side) -> ChannelStore {
    let content = hellas_channel::test_support::channel::content_store(root).await;
    let location = StoreLocation::for_test(root);
    let store = match ChannelStore::open(
        &location,
        ready().channel().clone(),
        role,
        origin(),
        content.clone(),
        &Secp256k1Verifier::new(),
    )
    .await
    {
        Ok(store) => store,
        Err(error) => panic!("the fixture store opens: {error}"),
    };
    content.finish_recovery().await.unwrap();
    store
}

/// A store that has processed one finalized block, which is what lets
/// either endpoint measure a deadline.
async fn store_at_cursor(root: &std::path::Path, role: hellas_kernel::Side) -> ChannelStore {
    at_height(store(root, role).await, CURSOR).await
}

async fn at_height(mut store: ChannelStore, height: u64) -> ChannelStore {
    advance(&mut store, height).await;
    store
}

async fn raw_client_endpoint(root: &std::path::Path) -> PaidEndpoint {
    let store = store_at_cursor(root, hellas_kernel::Side::A).await;
    endpoint(ready(), store, client()).expect("the fixture client endpoint binds")
}

async fn client_endpoint(root: &std::path::Path) -> ClientService {
    hellas_channel::test_support::channel::client_service(raw_client_endpoint(root).await, ready())
        .await
}

async fn provider_service(root: &std::path::Path) -> WorkService {
    provider_from_store(store_at_cursor(root, hellas_kernel::Side::B).await)
}

fn provider_from_store(store: ChannelStore) -> WorkService {
    let endpoint =
        endpoint(ready(), store, provider()).expect("the fixture provider endpoint binds");
    WorkService::new(context(), endpoint)
}

// In-process replay must finish SQLite pool shutdown before opening another
// writer. This changes no journal records; process-loss tests use SIGKILL.
async fn close_client(endpoint: &mut impl hellas_channel::work::ClientChannel) {
    endpoint
        .client()
        .await
        .unwrap()
        .store()
        .await
        .unwrap()
        .content_store()
        .close()
        .await;
}
async fn close_provider(service: WorkService) {
    service
        .drive()
        .unwrap()
        .store()
        .await
        .unwrap()
        .content_store()
        .close()
        .await;
}

// Acceptance unit fixtures stage local content directly; upload protocol tests
// below retain accept_uploaded_service. Both use the same service acceptance.
async fn accept_seeded(service: &WorkService, request: &AcceptWorkRequest) -> AcceptWorkResponse {
    use hellas_channel::test_support::channel::{fixture_uploads, seed_content};
    use hellas_rpc::protocol::content::decode_reference;
    let channel = service
        .with_state(|state| state.channel().clone())
        .await
        .unwrap();
    let (wire, _) = fixture_uploads(&channel, request);
    let bytes = if decode_reference(&request.prepared_input).is_none() {
        Some(request.prepared_input.clone())
    } else {
        decode_reference(&wire.prepared_input).and_then(|reference| {
            (0..=u8::MAX)
                .map(bundle_bytes)
                .find(|bytes| hellas_rpc::ContentRef::for_bytes(bytes) == reference)
        })
    };
    if let Some(bytes) = bytes
        && let Ok(authorization) = WorkAuthorization::decode(&wire.authorization)
    {
        let mut driver = service.drive().unwrap();
        seed_content(
            &mut driver.store().await.unwrap(),
            authorization,
            bytes.into(),
        )
        .await;
    }
    service.accept(&wire, None).await.unwrap()
}

// ── The prepared inputs a job executes from ───────────────────────────

fn proposal(nonce: u8) -> JobProposal {
    JobProposal {
        prepared_input: bundle(nonce),
    }
}

/// The authorization the client would build for one proposal at one
/// nonce, computed here rather than taken from the endpoint.
fn authorization(nonce: u8, proposal_nonce: u64) -> WorkAuthorization {
    match propose_authorization(
        ready().channel(),
        hellas_kernel::Side::B,
        &work_policy(),
        fixed_price(),
        &bundle(nonce),
        proposal_nonce,
        hellas_channel::test_support::channel::anchor_at(CURSOR),
    ) {
        Ok(authorization) => authorization,
        Err(error) => panic!("the fixture authorization builds: {error}"),
    }
}

/// A request built by hand rather than by the client endpoint, so a
/// provider test can vary exactly one field of it.
fn request(authorization: &WorkAuthorization, signature: Sig, nonce: u8) -> AcceptWorkRequest {
    AcceptWorkRequest {
        route: Some(hellas_rpc::pb::work::WorkRoute::payment(
            authorization.channel_id,
        )),
        authorization: authorization.encode(),
        client_signature: signature.as_bytes().to_vec(),
        prepared_input: hellas_rpc::protocol::content::encode_reference(
            hellas_rpc::ContentRef::new(
                ContentId::hash(&bundle_bytes(nonce)),
                bundle_bytes(nonce).len() as u64,
            ),
        ),
    }
}

fn signed_request(nonce: u8, proposal_nonce: u64) -> AcceptWorkRequest {
    signed_request_with(
        nonce,
        proposal_nonce,
        hellas_channel::test_support::channel::anchor_at(CURSOR),
    )
}

fn signed_request_with(nonce: u8, proposal_nonce: u64, anchor: WorkAnchor) -> AcceptWorkRequest {
    let authorization = match propose_authorization(
        ready().channel(),
        hellas_kernel::Side::B,
        &work_policy(),
        fixed_price(),
        &bundle(nonce),
        proposal_nonce,
        anchor,
    ) {
        Ok(authorization) => authorization,
        Err(error) => panic!("the fixture authorization builds: {error}"),
    };
    let signature = client().sign(ready().channel().job_consent(
        work_id(ready().channel(), &authorization),
        hellas_kernel::Side::A,
    ));
    request(&authorization, signature, nonce)
}

// ── Canonical chain objects, spelled out ──────────────────────────────

// ── Reading answers ───────────────────────────────────────────────────

fn accepted_signature(response: &AcceptWorkResponse) -> Sig {
    match response.outcome.as_ref() {
        Some(Outcome::Accepted(accepted)) => {
            let Ok(bytes) = <[u8; Sig::LENGTH]>::try_from(&accepted.provider_signature[..]) else {
                panic!("an accepted signature is 64 bytes");
            };
            Sig::from_bytes(bytes)
        }
        other => panic!("expected an acceptance, got {other:?}"),
    }
}

fn refusal_code(response: &AcceptWorkResponse) -> WorkRefusalCode {
    match response.outcome.as_ref() {
        Some(Outcome::Refused(refused)) => match WorkRefusalCode::try_from(refused.code) {
            Ok(code) => code,
            Err(_) => panic!("a refusal names a defined code, got {}", refused.code),
        },
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn refusal_text(response: &AcceptWorkResponse) -> String {
    match response.outcome.as_ref() {
        Some(Outcome::Refused(refused)) => refused.reason.clone(),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// ── An in-memory pipe pair, so the wire is a real wire ────────────────

use hellas_channel::test_support::transport;
use transport::transport_pair;

/// Serves one provider endpoint over one transport until the caller
/// drops the returned handle.
fn serve(transport: MuxTransport, service: WorkService) -> tokio::task::JoinHandle<()> {
    hellas_channel::test_support::channel::serve_work(transport, service)
}

// ── The exchange, over a real transport ───────────────────────────────

/// Poll the decoded RPC inside the worker so the test can advance finality
/// only after this request has actually begun waiting on the stale observer.
async fn serve_waiting_accept(
    transport: MuxTransport,
    worker: WorkService,
    waiting: &tokio::sync::Barrier,
) {
    use hellas_rpc::services::work::AcceptWork;
    use hellas_wire::MethodMarker as _;
    let inbound = transport.accept().await.unwrap().unwrap();
    assert_eq!(inbound.method_id, AcceptWork::METHOD_ID);
    hellas_rpc::call::dispatch_unary::<MuxTransport, AcceptWork, _, _, _>(
        inbound,
        |request| async move {
            let accept = worker.accept_with_anchor(&request, None, |anchor| {
                std::future::ready(hellas_channel::test_support::channel::certified(
                    anchor == hellas_channel::test_support::channel::anchor_at(CURSOR),
                ))
            });
            tokio::pin!(accept);
            assert!(futures::poll!(&mut accept).is_pending());
            waiting.wait().await;
            accept.await
        },
    )
    .await
    .unwrap();
}

async fn send_accept(
    transport: MuxTransport,
    payer: &mut ClientService,
    request: AcceptWorkRequest,
) -> Digest {
    let rpc = hellas_rpc::services::work::WorkClientImpl::new(transport);
    let response = rpc.accept_work(request).await.unwrap();
    payer
        .client()
        .await
        .unwrap()
        .accepted(&response)
        .await
        .unwrap()
}

#[tokio::test]
async fn one_observer_per_endpoint_wakes_both_lanes_on_a_duplex_connection() {
    use hellas_channel::model::{setup::WorkChannelConfig, work::private_policy_commitment};
    use hellas_channel::test_support::channel as fixture;
    use hellas_kernel::Side;

    let mut policy = channel_policy();
    policy.b = policy.a;
    let mut terms = payment_terms();
    terms.private_policy_commitment = private_policy_commitment(network(), &SALT, &policy);
    terms.side[1].cap = 2 * PRICE;
    terms.side[0].job_price_max = 2 * PRICE;
    let descriptor = WorkChannelDescriptor::open(WorkChannelConfig {
        network: network(),
        edge: fixture::edge(),
        payment_terms: terms,
        policy_salt: SALT,
        channel_policy: policy,
        invocation_policy: work_policy(),
        fixed_price: PRICE,
    })
    .unwrap();
    let edge = fixture::payment_object_for(terms);
    let first = fixture::observed_at(CURSOR, &edge, None);
    let ready = descriptor.check_ready(&first).unwrap();
    let a_root = temp();
    let b_root = temp();
    let a = fixture::store_at(a_root.path(), &ready, Side::A, 0).await;
    let b = fixture::store_at(b_root.path(), &ready, Side::B, 0).await;
    let mut payer_a = ClientService::new(context(), endpoint(ready.clone(), a, client()).unwrap());
    let worker_a = payer_a.worker();
    let worker_b = WorkService::new(context(), endpoint(ready.clone(), b, provider()).unwrap());
    let mut payer_b = worker_b.payer();
    let observers = [payer_a.observer(), payer_b.observer()];
    let mut drivers = [observers[0].drive().unwrap(), observers[1].drive().unwrap()];
    for (driver, observer) in drivers.iter_mut().zip(&observers) {
        driver.observe(&first).await.unwrap();
        observer.observe_ready(ready.clone()).await.unwrap();
    }
    assert!(matches!(worker_a.drive(), Err(EndpointError::CatchingUp)));
    assert!(matches!(worker_b.drive(), Err(EndpointError::CatchingUp)));

    let forward = proposal(1);
    let mut reverse = proposal(1);
    reverse.prepared_input.request.runner_public_key =
        PublicKey::Secp256k1(client().party_key().to_bytes());
    let content = fixture::program_content().await;
    let from_a = payer_a.propose(&forward, &content, None).await.unwrap();
    let from_b = payer_b.propose(&reverse, &content, None).await.unwrap();
    for (driver, (request, input)) in drivers
        .iter_mut()
        .zip([(&from_b, &reverse), (&from_a, &forward)])
    {
        fixture::seed_content(
            &mut driver.store().await.unwrap(),
            WorkAuthorization::decode(&request.authorization).unwrap(),
            input.prepared_input.canonical_bytes().unwrap().into(),
        )
        .await;
    }
    for observer in &observers {
        observer.suspend().await.unwrap();
        assert!(matches!(
            observer.observe_ready(ready.clone()).await,
            Err(EndpointError::ObservationStale)
        ));
    }

    let (a, b) = transport_pair();
    let waiting = tokio::sync::Barrier::new(3);
    let advance = async {
        waiting.wait().await;
        let next = fixture::observed_at(CURSOR + 1, &edge, None);
        for (driver, observer) in drivers.iter_mut().zip(&observers) {
            driver.observe(&next).await.unwrap();
            observer
                .observe_ready(descriptor.check_ready(&next).unwrap())
                .await
                .unwrap();
        }
    };
    let (ab, ba, (), (), ()) = async {
        tokio::join!(
            send_accept(a.clone(), &mut payer_a, from_a),
            send_accept(b.clone(), &mut payer_b, from_b),
            serve_waiting_accept(a, worker_a, &waiting),
            serve_waiting_accept(b, worker_b, &waiting),
            advance
        )
    }
    .await;
    assert_ne!(ab, ba);
    for observer in &observers {
        observer
            .with_state(|channel| {
                for (id, worker) in [(ab, Side::B), (ba, Side::A)] {
                    let job = channel.job_by_id(id).unwrap();
                    assert_eq!(job.phase(), JobPhase::Accepted);
                    assert_eq!(job.authorization().worker, worker);
                    assert_eq!(job.authorization().proposal_nonce, 1);
                }
            })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn an_accepted_exchange_leaves_both_signatures_on_both_disks() {
    let client_root = temp();
    let provider_root = temp();
    // Open both journals before stamping the fixed observations.
    let provider_store = store_at_cursor(provider_root.path(), hellas_kernel::Side::B).await;
    let content = hellas_channel::test_support::channel::program_content().await;
    let mut endpoint = client_endpoint(client_root.path()).await;
    let service = provider_from_store(provider_store);
    let (client_transport, server_transport) = transport_pair();
    let serving = serve(server_transport, service.clone());

    let accepted = propose_work(
        client_transport,
        &mut endpoint,
        &proposal(1),
        &content,
        &Default::default(),
        None,
    )
    .await;
    let Ok(work_id) = accepted else {
        panic!("the fixture exchange completes: {accepted:?}");
    };

    // Both endpoints let go of their journals before anything reopens
    // them: the exclusive lock is the store's, and a live server still
    // holds one.
    close_client(&mut endpoint).await;
    drop(endpoint);
    serving.abort();
    let _ = serving.await;
    service
        .drive()
        .unwrap()
        .store()
        .await
        .unwrap()
        .content_store()
        .close()
        .await;
    drop(service);

    // Reopened from the files, not read from the objects that wrote
    // them: what is on the disk is the only thing a restart has.
    let client_store = store(client_root.path(), hellas_kernel::Side::A).await;
    let provider_store = store(provider_root.path(), hellas_kernel::Side::B).await;
    for (side, state) in [
        ("client", client_store.state()),
        ("provider", provider_store.state()),
    ] {
        let Some(job) = state.jobs().next() else {
            panic!("the {side} journal holds the accepted job");
        };
        assert_eq!(job.work_id(), work_id, "{side} names the same job");
        assert_eq!(job.phase(), JobPhase::Accepted, "{side} is accepted");
        assert!(
            job.provider_signature().is_some(),
            "{side} holds the co-signature",
        );
    }
}

/// A retained Compute proposal keeps the closure its upload needs, so a
/// restart can send the same signed proposal again; one that never
/// retained it is unresolved, not an empty program.
#[tokio::test]
async fn a_retained_compute_proposal_resumes_after_an_interrupted_preacceptance_rpc() {
    let client_root = temp();
    let provider_root = temp();
    let (client_transport, server_transport) = transport_pair();
    let entered = Arc::new(tokio::sync::Notify::new());
    let seen = entered.clone();
    let serving = tokio::spawn(async move {
        let _inbound = server_transport.accept().await.unwrap().unwrap();
        seen.notify_one();
        std::future::pending::<()>().await;
    });
    let mut endpoint = client_endpoint(client_root.path()).await;
    let content = hellas_channel::test_support::channel::program_content().await;
    let pending_proposal = proposal(1);
    {
        let hints = Default::default();
        let sending = propose_work(
            client_transport,
            &mut endpoint,
            &pending_proposal,
            &content,
            &hints,
            None,
        );
        tokio::pin!(sending);
        async {
            tokio::select! {
                result = &mut sending => panic!("request completed before interruption: {result:?}"),
                _ = entered.notified() => {},
            }
        }.await;
    }
    serving.abort();
    let _ = serving.await;
    let id = endpoint
        .client()
        .await
        .unwrap()
        .state()
        .jobs()
        .next()
        .unwrap()
        .work_id();
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .job_by_id(id)
            .unwrap()
            .phase(),
        JobPhase::HalfSigned,
    );
    close_client(&mut endpoint).await;
    drop(endpoint);

    // The reopened journal can rebuild the exact upload closure from its
    // own store, so the same signed proposal is retryable.
    let store = store_at_cursor(client_root.path(), hellas_kernel::Side::A).await;
    let content = store
        .recoverable_content(id)
        .expect("the retained closure reads")
        .expect("the upload retained its closure");
    assert!(matches!(
        content,
        (hellas_store::content::LocalStore::Disk(_), _)
    ));

    let (client_transport, server_transport) = transport_pair();
    let service = provider_service(provider_root.path()).await;
    let serving = serve(server_transport, service);
    let mut endpoint =
        hellas_channel::test_support::channel::endpoint(ready(), store, client()).unwrap();
    let resumed = hellas_channel::work::resume_work_proposal(
        client_transport,
        &mut endpoint,
        id,
        &content,
        &Default::default(),
    )
    .await;
    serving.abort();
    let _ = serving.await;
    assert_eq!(
        resumed.expect("the retained proposal is accepted"),
        id,
        "the provider holds the same signed job",
    );
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .job_by_id(id)
            .unwrap()
            .phase(),
        JobPhase::Accepted,
    );
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .job_book()
            .pending_proposal(),
        None
    );
}

#[tokio::test]
async fn a_missing_retained_proposal_root_blocks_recovery_and_collection() {
    use hellas_store::content::{ContentStore, Error, Scope};
    let root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let request = endpoint
        .propose(
            &proposal(2),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
        .unwrap();
    let authorization = WorkAuthorization::decode(&request.authorization).unwrap();
    let id = work_id(ready().channel(), &authorization);
    let missing = endpoint.client().await.unwrap().state().retained_roots()[&id];
    close_client(&mut endpoint).await;
    drop(endpoint);
    std::fs::remove_file(
        root.path()
            .join("content/objects")
            .join(missing.id().to_string()),
    )
    .unwrap();
    let content = hellas_channel::test_support::channel::content_store(root.path()).await;
    let recovered = ChannelStore::open(
        &hellas_private::StoreLocation::for_test(root.path()),
        ready().channel().clone(),
        hellas_kernel::Side::A,
        origin(),
        content.clone(),
        &Secp256k1Verifier::new(),
    )
    .await;
    assert!(matches!(
        recovered,
        Err(hellas_channel::work_store::WorkStoreError::Content(
            Error::Missing
        ))
    ));
    assert!(matches!(
        content.collect(&Scope::Owner).await,
        Err(Error::Denied)
    ));
}

/// A journaled proposal whose body did not survive replay must not occupy
/// the channel's one proposal slot forever.
///
/// Ephemeral input is never written to the journal, so metadata-only
/// recovery cannot rebuild the request. The job stays half-signed — a late
/// acceptance is still evidence — but the durable exchange marker is
/// released, and the next proposal takes a strictly higher nonce rather
/// than reusing the burned one.
#[tokio::test]
async fn an_unreconstructable_proposal_releases_the_channel_for_a_fresh_nonce() {
    let root = temp();
    let ready = ready_with_descriptor(descriptor_with_policy(
        hellas_channel::test_support::channel::fetch_policy(),
    ));
    let mut endpoint = hellas_channel::test_support::channel::client_service(
        endpoint(
            ready.clone(),
            hellas_channel::test_support::channel::store_at(
                root.path(),
                &ready,
                hellas_kernel::Side::A,
                CURSOR,
            )
            .await,
            client(),
        )
        .unwrap(),
        ready.clone(),
    )
    .await;
    let request = endpoint
        .propose(
            &JobProposal {
                prepared_input: hellas_channel::test_support::channel::fetch_bundle(1),
            },
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
        .unwrap();
    let authorization = WorkAuthorization::decode(&request.authorization).unwrap();
    let id = work_id(ready.channel(), &authorization);
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .job_book()
            .pending_proposal(),
        Some(id)
    );
    close_client(&mut endpoint).await;
    drop(endpoint);

    // Metadata-only replay: the authorization survives, the body does not.
    let store = hellas_channel::test_support::channel::store_at(
        root.path(),
        &ready,
        hellas_kernel::Side::A,
        CURSOR,
    )
    .await;
    assert_eq!(
        store.state().job_book().pending_proposal(),
        None,
        "the unreconstructable proposal no longer holds the slot",
    );
    assert_eq!(
        store
            .state()
            .proposal_nonce_high_water(hellas_kernel::Side::A),
        1
    );
    assert_eq!(
        store.state().job_by_id(id).map(JobState::phase),
        Some(JobPhase::HalfSigned),
        "the signed job is kept for a late acceptance",
    );

    let mut endpoint = hellas_channel::test_support::channel::client_service(
        hellas_channel::test_support::channel::endpoint(ready.clone(), store, client()).unwrap(),
        ready.clone(),
    )
    .await;
    let request = endpoint
        .propose(
            &JobProposal {
                prepared_input: hellas_channel::test_support::channel::fetch_bundle(2),
            },
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
        .expect("a fresh proposal is admitted after the release");
    let next = WorkAuthorization::decode(&request.authorization).unwrap();
    assert_eq!(next.proposal_nonce, 2, "the burned nonce is not reused");
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .job_book()
            .pending_proposal(),
        Some(work_id(ready.channel(), &next)),
    );
}

#[tokio::test]
async fn the_service_answers_a_refusal_over_the_same_wire() {
    let provider_root = temp();
    // A provider that has processed no block cannot measure a deadline.
    let endpoint = match endpoint(
        ready(),
        store(provider_root.path(), hellas_kernel::Side::B).await,
        provider(),
    ) {
        Ok(endpoint) => endpoint,
        Err(error) => panic!("the endpoint binds: {error}"),
    };
    let service = WorkService::new(context(), endpoint);
    let (client_transport, server_transport) = transport_pair();
    let serving = serve(server_transport, service);

    let client = hellas_rpc::services::work::WorkClientImpl::new(client_transport);
    let response = match client.accept_work(signed_request(1, 1)).await {
        Ok(response) => response,
        Err(status) => panic!("the call completes: {status}"),
    };
    serving.abort();
    assert_eq!(refusal_code(&response), WorkRefusalCode::NotReady);
}

/// One channel has one cursor driver, and naming a different job does
/// not buy a second one.
///
/// The authority is the channel's, not a digest's. A guard keyed on
/// what a caller says would hand the second call its own drive of the
/// same cursor, and the two would fetch every block twice and each treat
/// the other's apply as a redundant re-read of its own.
#[tokio::test]
async fn one_channel_has_one_cursor_driver_whatever_a_second_caller_names() {
    let root = temp();
    let service = provider_service(root.path()).await;
    let held = service.drive().expect("the first driver enters");
    assert!(
        matches!(service.drive(), Err(EndpointError::CatchingUp)),
        "a second driver of this channel is refused",
    );
    assert!(
        service.with_state(|state| state.cursor().0).await.is_ok(),
        "and the one driver does not strand brief journal work",
    );
    drop(held);
    assert!(
        service.drive().is_ok(),
        "the authority comes back when the driver goes",
    );
}

#[test]
fn the_service_catalogue_names_the_work_service() {
    let names: Vec<&str> = hellas_rpc::services::KNOWN_SERVICES
        .iter()
        .map(|service| service.name)
        .collect();
    assert!(
        names.contains(&"hellas.work.v1.Work"),
        "the work service is catalogued, got {names:?}",
    );
    assert_eq!(<Work as ServiceMarker>::ALPN, "/hellas.work.v1.Work/2.0");
}

// ── What the client puts on its disk, and when ────────────────────────

#[tokio::test]
async fn a_client_journals_its_signature_before_the_request_leaves() {
    let root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let Ok(request) = endpoint
        .propose(
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
    else {
        panic!("the fixture proposal is accepted by its own rules");
    };
    close_client(&mut endpoint).await;
    drop(endpoint);

    let reopened = store(root.path(), hellas_kernel::Side::A).await;
    let Some(job) = reopened.state().jobs().next() else {
        panic!("the journal holds the proposal the caller was handed");
    };
    assert_eq!(job.phase(), JobPhase::HalfSigned);
    assert_eq!(
        job.client_signature().as_bytes().to_vec(),
        request.client_signature,
        "the signature on the disk is the signature on the wire",
    );
    assert_eq!(job.authorization().encode(), request.authorization);
    assert!(
        job.prepared_input().is_empty(),
        "replay keeps only retained references until the body is used"
    );
    assert_eq!(
        hellas_rpc::protocol::content::encode_reference(hellas_channel::model::work::rpc_content(
            job.authorization().input_content
        )),
        request.prepared_input
    );
}

#[tokio::test]
async fn a_proposal_refused_before_signing_leaves_no_job() {
    let root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let unreachable = JobProposal {
        prepared_input: foreign_runner_bundle(),
    };
    let refused = endpoint
        .propose(
            &unreachable,
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await;
    assert!(
        matches!(refused, Err(ProposeError::Record(_))),
        "a proposal with the wrong runner is refused, got {refused:?}",
    );
    assert!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .jobs()
            .next()
            .is_none()
    );
    close_client(&mut endpoint).await;
    drop(endpoint);
    assert!(
        store(root.path(), hellas_kernel::Side::A)
            .await
            .state()
            .jobs()
            .next()
            .is_none()
    );
}

#[tokio::test]
async fn a_repeat_proposal_returns_the_retained_request() {
    let root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let Ok(first) = endpoint
        .propose(
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
    else {
        panic!("the first proposal is built");
    };
    let Ok(second) = endpoint
        .propose(
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
    else {
        panic!("the same proposal is retained, not rebuilt");
    };
    assert_eq!(first, second, "the retained bytes come back unchanged");
}

#[tokio::test]
async fn a_retained_proposal_survives_restart_expiry_and_policy_change() {
    let root = temp();
    let provider_root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let first = endpoint
        .propose(
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
        .unwrap();
    let work_id = endpoint
        .client()
        .await
        .unwrap()
        .state()
        .jobs()
        .next()
        .unwrap()
        .work_id();
    let provider_service = provider_service(provider_root.path()).await;
    let response = accept_seeded(&provider_service, &first).await;
    {
        let mut client = endpoint.client().await.unwrap();
        let mut journal = client.store().await.unwrap();
        let content = journal.content_store();
        let before = content.stats().unwrap();
        journal.close().await.unwrap();
        assert_eq!(
            content.stats().unwrap().outstanding,
            before.outstanding,
            "closing a client writer must retain its half-signed output obligation"
        );
    }
    close_client(&mut endpoint).await;
    drop(endpoint); // The provider response was lost before journaling.

    let mut policy = work_policy();
    policy.admissions[0] =
        hellas_rpc::protocol::invocation::Admission::evaluator("other/evaluator".into());
    let changed = ready_with_descriptor(descriptor_with_policy(policy));
    let reopened = at_height(
        store(root.path(), hellas_kernel::Side::A).await,
        deadlines().acceptance.get() + 1,
    )
    .await;
    let mut endpoint =
        hellas_channel::test_support::channel::endpoint(changed, reopened, client()).unwrap();
    let resumed = endpoint
        .client()
        .await
        .unwrap()
        .resume_proposal(work_id)
        .await
        .unwrap();
    assert_eq!(resumed, first);
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .proposal_nonce_high_water(hellas_kernel::Side::A),
        1
    );
    assert_eq!(accept_seeded(&provider_service, &resumed).await, response);
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .accepted(&response)
            .await
            .unwrap(),
        work_id
    );
}

#[tokio::test]
async fn a_different_proposal_waits_for_the_outstanding_reply() {
    let root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let first = endpoint
        .propose(
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        endpoint
            .propose(
                &proposal(2),
                &hellas_channel::test_support::channel::program_content().await,
                None
            )
            .await,
        Err(ProposeError::Conflict)
    ));
    assert_eq!(endpoint.client().await.unwrap().state().jobs().len(), 1);
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .proposal_nonce_high_water(hellas_kernel::Side::A),
        1
    );
    assert_eq!(
        endpoint
            .propose(
                &proposal(1),
                &hellas_channel::test_support::channel::program_content().await,
                None
            )
            .await
            .unwrap(),
        first
    );
    let provider_root = temp();
    let provider_service = provider_service(provider_root.path()).await;
    let response = accept_seeded(&provider_service, &first).await;
    endpoint
        .client()
        .await
        .unwrap()
        .accepted(&response)
        .await
        .unwrap();
    assert!(
        endpoint
            .propose(
                &proposal(2),
                &hellas_channel::test_support::channel::program_content().await,
                None
            )
            .await
            .is_ok()
    );
    assert_eq!(
        endpoint.client().await.unwrap().state().jobs().len(),
        2,
        "accepted executions still overlap"
    );
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .proposal_nonce_high_water(hellas_kernel::Side::A),
        2
    );
    let pending = endpoint
        .client()
        .await
        .unwrap()
        .state()
        .job_book()
        .pending_proposal();
    assert!(matches!(
        endpoint.client().await.unwrap().accepted(&response).await,
        Err(ProposeError::Conflict)
    ));
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .job_book()
            .pending_proposal(),
        pending,
        "a signed reply for another job cannot answer this exchange"
    );
}

#[tokio::test]
async fn a_known_refusal_releases_only_the_proposal_slot_durably() {
    let root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let first = endpoint
        .propose(
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
        .unwrap();
    let id = endpoint
        .client()
        .await
        .unwrap()
        .state()
        .job_book()
        .pending_proposal()
        .unwrap();
    let refused = AcceptWorkResponse {
        outcome: Some(Outcome::Refused(WorkRefused {
            grant: None,
            code: WorkRefusalCode::NotReady as i32,
            reason: String::new(),
        })),
    };
    assert!(matches!(
        endpoint.client().await.unwrap().accepted(&refused).await,
        Err(ProposeError::Refused { .. })
    ));
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .job_book()
            .pending_proposal(),
        None
    );
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .job_by_id(id)
            .unwrap()
            .phase(),
        JobPhase::HalfSigned
    );
    close_client(&mut endpoint).await;
    drop(endpoint);
    let mut reopened = client_endpoint(root.path()).await;
    assert_eq!(
        reopened
            .client()
            .await
            .unwrap()
            .state()
            .job_book()
            .pending_proposal(),
        None
    );
    assert_eq!(
        reopened
            .client()
            .await
            .unwrap()
            .resume_proposal(id)
            .await
            .unwrap(),
        first
    );
    assert_eq!(
        reopened
            .client()
            .await
            .unwrap()
            .state()
            .job_book()
            .pending_proposal(),
        Some(id)
    );
    assert!(matches!(
        reopened
            .propose(
                &proposal(2),
                &hellas_channel::test_support::channel::program_content().await,
                None
            )
            .await,
        Err(ProposeError::Conflict)
    ));
    reopened
        .client()
        .await
        .unwrap()
        .accepted(&refused)
        .await
        .unwrap_err();
    assert!(
        reopened
            .propose(
                &proposal(2),
                &hellas_channel::test_support::channel::program_content().await,
                None
            )
            .await
            .is_ok()
    );
    assert_eq!(reopened.client().await.unwrap().state().jobs().len(), 2);
}

#[tokio::test]
async fn a_lost_reply_blocks_new_nonces_across_restart_and_malformed_replies() {
    let root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let request = endpoint
        .propose(
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
        .unwrap();
    let id = endpoint
        .client()
        .await
        .unwrap()
        .state()
        .job_book()
        .pending_proposal()
        .unwrap();
    close_client(&mut endpoint).await;
    drop(endpoint);
    let mut reopened = client_endpoint(root.path()).await;
    // The retained share is journaled before the request can leave; replay
    // preserves the uncertain exchange until retry or a conclusive response.
    assert_eq!(
        reopened
            .client()
            .await
            .unwrap()
            .state()
            .job_book()
            .pending_proposal(),
        Some(id)
    );
    assert_eq!(
        reopened
            .client()
            .await
            .unwrap()
            .state()
            .proposal_nonce_high_water(hellas_kernel::Side::A),
        1
    );
    assert_eq!(
        reopened
            .client()
            .await
            .unwrap()
            .resume_proposal(id)
            .await
            .unwrap(),
        request
    );
    assert_eq!(
        reopened
            .client()
            .await
            .unwrap()
            .state()
            .job_book()
            .pending_proposal(),
        Some(id)
    );
    assert!(matches!(
        reopened
            .propose(
                &proposal(2),
                &hellas_channel::test_support::channel::program_content().await,
                None
            )
            .await,
        Err(ProposeError::Conflict)
    ));
    assert!(
        reopened
            .client()
            .await
            .unwrap()
            .accepted(&AcceptWorkResponse::default())
            .await
            .is_err()
    );
    assert_eq!(
        reopened
            .client()
            .await
            .unwrap()
            .state()
            .job_book()
            .pending_proposal(),
        Some(id)
    );
}

#[tokio::test]
async fn an_acceptance_with_no_proposal_has_nothing_to_answer() {
    let root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let authorization = authorization(1, 1);
    let signature = provider().sign(ready().channel().job_consent(
        work_id(ready().channel(), &authorization),
        hellas_kernel::Side::B,
    ));
    let response = accepted_response(signature);
    let refused = endpoint.client().await.unwrap().accepted(&response).await;
    assert!(
        matches!(refused, Err(ProposeError::NoOpenJob)),
        "an acceptance answers a proposal or nothing, got {refused:?}",
    );
}

#[tokio::test]
async fn a_co_signature_from_another_key_is_not_an_acceptance() {
    let root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let Ok(_) = endpoint
        .propose(
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
    else {
        panic!("the proposal is built");
    };
    let authorization = authorization(1, 1);
    let forged = stranger().sign(ready().channel().job_consent(
        work_id(ready().channel(), &authorization),
        hellas_kernel::Side::A,
    ));
    let refused = endpoint
        .client()
        .await
        .unwrap()
        .accepted(&accepted_response(forged))
        .await;
    assert!(
        matches!(refused, Err(ProposeError::Store(_))),
        "only the provider's key accepts, got {refused:?}",
    );
    assert_eq!(
        phase_of(endpoint.client().await.unwrap().state()),
        Some(JobPhase::HalfSigned),
        "a forged co-signature moves nothing",
    );
}

#[tokio::test]
async fn a_refusal_is_read_back_as_the_refusal_it_names() {
    let root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let Ok(_) = endpoint
        .propose(
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
    else {
        panic!("the proposal is built");
    };
    let response = AcceptWorkResponse {
        outcome: Some(Outcome::Refused(WorkRefused {
            grant: None,
            code: WorkRefusalCode::Declined as i32,
            reason: "no".into(),
        })),
    };
    let refused = endpoint.client().await.unwrap().accepted(&response).await;
    assert!(
        matches!(
            refused,
            Err(ProposeError::Refused {
                refusal: WorkRefusal::Declined,
                ..
            })
        ),
        "the client reads the code the provider sent, got {refused:?}",
    );
}

#[tokio::test]
async fn every_wire_code_reads_back_as_the_refusal_it_names() {
    // A known refusal releases the proposal slot, so each code is read
    // against its own fresh proposal.
    for (code, refusal) in [
        (WorkRefusalCode::NotReady, WorkRefusal::NotReady),
        (WorkRefusalCode::Expired, WorkRefusal::Expired),
        (WorkRefusalCode::Invalid, WorkRefusal::Invalid),
        (WorkRefusalCode::Conflict, WorkRefusal::Conflict),
        (WorkRefusalCode::Declined, WorkRefusal::Declined),
        (WorkRefusalCode::Unavailable, WorkRefusal::Unavailable),
    ] {
        let root = temp();
        let mut endpoint = client_endpoint(root.path()).await;
        let Ok(_) = endpoint
            .propose(
                &proposal(1),
                &hellas_channel::test_support::channel::program_content().await,
                None,
            )
            .await
        else {
            panic!("the proposal is built");
        };
        let response = AcceptWorkResponse {
            outcome: Some(Outcome::Refused(WorkRefused {
                grant: None,
                code: code as i32,
                reason: "no".into(),
            })),
        };
        let refused = endpoint.client().await.unwrap().accepted(&response).await;
        assert!(
            matches!(refused, Err(ProposeError::Refused { refusal: got, .. }) if got == refusal),
            "{code:?} reads back as {refusal:?}, got {refused:?}",
        );
    }
}

#[tokio::test]
async fn a_response_this_service_does_not_define_is_malformed() {
    let root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let Ok(_) = endpoint
        .propose(
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
    else {
        panic!("the proposal is built");
    };
    for (what, response) in [
        ("no outcome", AcceptWorkResponse { outcome: None }),
        (
            "unspecified refusal",
            AcceptWorkResponse {
                outcome: Some(Outcome::Refused(WorkRefused {
                    grant: None,
                    code: WorkRefusalCode::Unspecified as i32,
                    reason: String::new(),
                })),
            },
        ),
        (
            "unassigned refusal",
            AcceptWorkResponse {
                outcome: Some(Outcome::Refused(WorkRefused {
                    grant: None,
                    code: 99,
                    reason: String::new(),
                })),
            },
        ),
        (
            "short signature",
            AcceptWorkResponse {
                outcome: Some(Outcome::Accepted(WorkAccepted {
                    provider_signature: vec![0; Sig::LENGTH - 1],
                    work_id: vec![0; Digest::LEN],
                })),
            },
        ),
    ] {
        let refused = endpoint.client().await.unwrap().accepted(&response).await;
        assert!(
            matches!(refused, Err(ProposeError::Malformed(_))),
            "{what} is malformed, got {refused:?}",
        );
    }
}

fn accepted_response(signature: Sig) -> AcceptWorkResponse {
    let authorization = authorization(1, 1);
    AcceptWorkResponse {
        outcome: Some(Outcome::Accepted(WorkAccepted {
            provider_signature: signature.as_bytes().to_vec(),
            work_id: work_id(ready().channel(), &authorization)
                .as_bytes()
                .to_vec(),
        })),
    }
}

fn phase_of(state: &Channel) -> Option<JobPhase> {
    state.jobs().next().map(JobState::phase)
}

// ── What the provider puts on its disk, and when ──────────────────────

#[tokio::test]
async fn the_co_signature_is_on_the_disk_before_it_is_answered() {
    let root = temp();
    let endpoint = provider_service(root.path()).await;
    let response = accept_seeded(&endpoint, &signed_request(1, 1)).await;
    let signature = accepted_signature(&response);
    close_provider(endpoint).await;

    let reopened = store(root.path(), hellas_kernel::Side::B).await;
    let Some(job) = reopened.state().jobs().next() else {
        panic!("the journal holds the job it answered for");
    };
    assert_eq!(job.phase(), JobPhase::Accepted);
    assert_eq!(job.provider_signature(), Some(signature));
}

#[tokio::test]
async fn nothing_is_journaled_for_a_proposal_that_is_refused() {
    let root = temp();
    let endpoint = provider_service(root.path()).await;
    let before = endpoint
        .with_state(|state| state.jobs().next().is_none())
        .await
        .unwrap();
    // Another channel's authorization: the channel id is the first
    // thing `check_authorization` compares.
    let mut foreign = authorization(1, 1);
    foreign.channel_id = Digest::from_bytes([0x00; 32]);
    let signature = client().sign(
        ready()
            .channel()
            .job_consent(work_id(ready().channel(), &foreign), hellas_kernel::Side::A),
    );
    let response = accept_seeded(&endpoint, &request(&foreign, signature, 1)).await;

    assert_eq!(refusal_code(&response), WorkRefusalCode::Invalid);
    assert!(
        before
            && endpoint
                .with_state(|state| state.jobs().next().is_none())
                .await
                .unwrap()
    );
    close_provider(endpoint).await;
    assert!(
        store(root.path(), hellas_kernel::Side::B)
            .await
            .state()
            .jobs()
            .next()
            .is_none()
    );
}

/// A proposal the journal's own rules would take, refused by the rules
/// that run before it.
///
/// `apply_proposed` checks the channel, the bundle digest, the client
/// signature, and the nonce. It does not check the price, the policy
/// digest, or the deadline order, because nothing in a journal knows
/// what a policy fixed. So this is the case that separates the two: with
/// the acceptance checks removed, these bytes are journaled, credited,
/// and co-signed.
#[tokio::test]
async fn a_price_the_policy_does_not_fix_is_refused_before_anything_is_journaled() {
    let root = temp();
    let endpoint = provider_service(root.path()).await;
    let mut overpriced = authorization(1, 1);
    overpriced.price = PRICE + 1;
    let signature = client().sign(ready().channel().job_consent(
        work_id(ready().channel(), &overpriced),
        hellas_kernel::Side::A,
    ));
    let response = accept_seeded(&endpoint, &request(&overpriced, signature, 1)).await;

    assert_eq!(
        refusal_code(&response),
        WorkRefusalCode::Invalid,
        "{}",
        refusal_text(&response),
    );
    assert!(
        endpoint
            .with_state(|state| state.jobs().next().is_none())
            .await
            .unwrap()
    );
    close_provider(endpoint).await;
    assert!(
        store(root.path(), hellas_kernel::Side::B)
            .await
            .state()
            .jobs()
            .next()
            .is_none()
    );
}

#[tokio::test]
async fn a_retry_returns_the_retained_co_signature() {
    let root = temp();
    let endpoint = provider_service(root.path()).await;
    let first = accepted_signature(&accept_seeded(&endpoint, &signed_request(1, 1)).await);
    let second = accepted_signature(&accept_seeded(&endpoint, &signed_request(1, 1)).await);
    assert_eq!(first, second);
}

#[tokio::test]
async fn a_retry_after_the_deadline_still_returns_the_retained_signature() {
    let root = temp();
    let client_root = temp();
    let mut caller = client_endpoint(client_root.path()).await;
    let request = caller
        .propose(
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
        .expect("the client journals its proposal");
    let endpoint = provider_service(root.path()).await;
    let first = accepted_signature(&accept_seeded(&endpoint, &request).await);
    close_provider(endpoint).await;
    close_client(&mut caller).await;
    drop(caller); // The acceptance acknowledgement never reached the client.

    // Both sides restart. The provider is past acceptance and close-only,
    // while the client still has only its own signature.
    let late = at_height(
        store(root.path(), hellas_kernel::Side::B).await,
        deadlines().acceptance.get() + 1,
    )
    .await;
    let service = WorkService::close_only(context(), CloseEndpoint::new(late, provider()).unwrap());
    let checkpoint = service.with_state(Channel::checkpoint).await.unwrap();
    let mut caller = client_endpoint(client_root.path()).await;
    assert_eq!(
        phase_of(caller.client().await.unwrap().state()),
        Some(JobPhase::HalfSigned)
    );
    let id = work_id(ready().channel(), &authorization(1, 1));
    let resumed = caller
        .client()
        .await
        .unwrap()
        .resume_proposal(id)
        .await
        .unwrap();
    let mut forged = resumed.clone();
    forged.client_signature = stranger()
        .sign(hellas_channel::test_support::channel::job_consent(
            id,
            hellas_kernel::Side::A,
        ))
        .as_bytes()
        .to_vec();
    assert_eq!(
        refusal_code(&service.accept(&forged, None).await.unwrap()),
        WorkRefusalCode::Invalid,
        "a retained signature is returned only to an authenticated proposal",
    );
    let again = service.accept(&resumed, None).await.unwrap();
    assert_eq!(
        accepted_signature(&again),
        first,
        "an answer already given is not unsaid by a passing height",
    );
    assert_eq!(accept_uploaded_service(&service, &resumed).await, again);
    assert_eq!(
        service.with_state(Channel::checkpoint).await.unwrap(),
        checkpoint
    );
    assert_eq!(
        caller
            .client()
            .await
            .unwrap()
            .accepted(&again)
            .await
            .unwrap(),
        id
    );
    assert_eq!(
        phase_of(caller.client().await.unwrap().state()),
        Some(JobPhase::Accepted)
    );

    // A terminal is also an authenticated, permanent answer without readiness.
    service
        .drive()
        .unwrap()
        .store()
        .await
        .unwrap()
        .content_store()
        .close()
        .await;
    drop(service);
    let mut ended = store(root.path(), hellas_kernel::Side::B).await;
    ended
        .commit(
            ChannelRecord::JobTerminated {
                work_id: id,
                outcome: TerminalOutcome::Failed { code: 1 },
            },
            &Secp256k1Verifier::new(),
        )
        .await
        .unwrap();
    let service =
        WorkService::close_only(context(), CloseEndpoint::new(ended, provider()).unwrap());
    let checkpoint = service.with_state(Channel::checkpoint).await.unwrap();
    assert_eq!(
        refusal_code(&service.accept(&forged, None).await.unwrap()),
        WorkRefusalCode::Invalid
    );
    assert_eq!(
        refusal_code(&service.accept(&resumed, None).await.unwrap()),
        WorkRefusalCode::Conflict
    );
    assert_eq!(
        service.with_state(Channel::checkpoint).await.unwrap(),
        checkpoint
    );
}

#[tokio::test]
async fn a_crash_between_the_two_commits_co_signs_on_retry() {
    let root = temp();
    // A provider that journaled the proposal and died before signing.
    let mut store = store_at_cursor(root.path(), hellas_kernel::Side::B).await;
    let authorization = authorization(1, 1);
    let signature = client().sign(ready().channel().job_consent(
        work_id(ready().channel(), &authorization),
        hellas_kernel::Side::A,
    ));
    hellas_channel::test_support::channel::commit(
        &mut store,
        ChannelRecord::JobProposed {
            selection: None,
            authorization,
            client_signature: signature,
            prepared_input: bundle_bytes(1).into(),

            retained_tree: None,
        },
    )
    .await;
    store.content_store().close().await;
    drop(store);

    let endpoint = provider_service(root.path()).await;
    assert_eq!(
        endpoint.with_state(phase_of).await.unwrap(),
        Some(JobPhase::HalfSigned),
        "the reopened provider is half-signed",
    );
    let response = accept_seeded(&endpoint, &request(&authorization, signature, 1)).await;
    assert_eq!(
        endpoint.with_state(phase_of).await.unwrap(),
        Some(JobPhase::Accepted),
    );
    accepted_signature(&response);
}

// ── The six refusals, one at a time ───────────────────────────────────

#[tokio::test]
async fn a_provider_with_no_finalized_block_is_not_ready() {
    let root = temp();
    let Ok(endpoint) = endpoint(
        ready(),
        store(root.path(), hellas_kernel::Side::B).await,
        provider(),
    ) else {
        panic!("the endpoint binds");
    };
    let endpoint = WorkService::new(context(), endpoint);
    let response = accept_seeded(&endpoint, &signed_request(1, 1)).await;
    assert_eq!(refusal_code(&response), WorkRefusalCode::NotReady);
    assert!(WorkRefusal::NotReady.is_retryable());
}

#[tokio::test]
async fn expired_upload_returns_the_typed_refusal_and_preserves_the_signed_proposal() {
    use hellas_channel::work_close::CloseChannel as _;
    use hellas_store::content::{ContentStore as _, Cursor, Scope};
    let client_root = temp();
    let provider_root = temp();
    let late = at_height(
        store(provider_root.path(), hellas_kernel::Side::B).await,
        deadlines().acceptance.get() + 1,
    )
    .await;
    let service = WorkService::new(context(), endpoint(ready(), late, provider()).unwrap());
    let (client_transport, server_transport) = transport_pair();
    let serving = serve(server_transport, service.clone());
    let mut endpoint = client_endpoint(client_root.path()).await;
    let content = endpoint
        .client()
        .await
        .unwrap()
        .store()
        .await
        .unwrap()
        .content_store();
    let result = propose_work(
        client_transport,
        &mut endpoint,
        &proposal(1),
        &hellas_channel::test_support::channel::program_content().await,
        &Default::default(),
        None,
    )
    .await;
    assert!(matches!(
        result,
        Err(ProposeError::Refused {
            refusal: WorkRefusal::Expired,
            ..
        })
    ));
    assert_eq!(
        endpoint
            .client()
            .await
            .unwrap()
            .state()
            .job_book()
            .pending_proposal(),
        None
    );
    let job = endpoint
        .client()
        .await
        .unwrap()
        .state()
        .jobs()
        .next()
        .unwrap()
        .clone();
    let id = job.work_id();
    assert_eq!(job.phase(), JobPhase::HalfSigned);
    assert_eq!(
        job.authorization().retention,
        hellas_kernel::WorkRetention::Retain
    );
    let signed = endpoint
        .client()
        .await
        .unwrap()
        .resume_proposal(id)
        .await
        .unwrap();
    let pins = content
        .pins(&Scope::Owner, "channel/", Cursor::default())
        .await
        .unwrap();
    assert_eq!(
        pins.pins.len(),
        1,
        "the signed proposal still protects its exact share"
    );
    assert!(
        pins.pins[0]
            .0
            .as_str()
            .ends_with(&format!("/proposal/{id}"))
    );
    // Clear the resumed exchange through the same real expired provider, then
    // reopen the journal to prove the refusal was durable without abandonment.
    let response = service.accept(&signed, None).await.unwrap();
    assert!(matches!(
        endpoint.client().await.unwrap().accepted(&response).await,
        Err(ProposeError::Refused {
            refusal: WorkRefusal::Expired,
            ..
        })
    ));
    content.close().await;
    drop(endpoint);
    let mut reopened = client_endpoint(client_root.path()).await;
    assert_eq!(
        reopened
            .client()
            .await
            .unwrap()
            .state()
            .job_book()
            .pending_proposal(),
        None
    );
    assert_eq!(
        reopened
            .client()
            .await
            .unwrap()
            .state()
            .job_by_id(id)
            .unwrap()
            .phase(),
        JobPhase::HalfSigned
    );
    assert_eq!(
        reopened
            .client()
            .await
            .unwrap()
            .resume_proposal(id)
            .await
            .unwrap(),
        signed
    );
    serving.abort();
    let _ = serving.await;
}

#[tokio::test]
async fn an_authorization_past_its_acceptance_deadline_expires() {
    let root = temp();
    let late = at_height(
        store(root.path(), hellas_kernel::Side::B).await,
        deadlines().acceptance.get() + 1,
    )
    .await;
    let Ok(endpoint) = endpoint(ready(), late, provider()) else {
        panic!("the endpoint binds");
    };
    let endpoint = WorkService::new(context(), endpoint);
    let response = accept_seeded(&endpoint, &signed_request(1, 1)).await;
    assert_eq!(refusal_code(&response), WorkRefusalCode::Expired);
    assert!(!WorkRefusal::Expired.is_retryable());
    close_provider(endpoint).await;

    let service = WorkService::close_only(
        context(),
        CloseEndpoint::new(store(root.path(), hellas_kernel::Side::B).await, provider()).unwrap(),
    );
    let checkpoint = service.with_state(Channel::checkpoint).await.unwrap();
    let expired = signed_request(1, 1);
    assert_eq!(
        refusal_code(&service.accept(&expired, None).await.unwrap()),
        WorkRefusalCode::Expired,
        "the persisted cursor proves expiry without any new readiness",
    );
    assert_eq!(
        refusal_code(&accept_uploaded_service(&service, &expired).await),
        WorkRefusalCode::Expired
    );
    let mut forged = expired;
    forged.client_signature = stranger()
        .sign(ready().channel().job_consent(
            work_id(ready().channel(), &authorization(1, 1)),
            hellas_kernel::Side::A,
        ))
        .as_bytes()
        .to_vec();
    assert_eq!(
        refusal_code(&service.accept(&forged, None).await.unwrap()),
        WorkRefusalCode::Invalid
    );
    let fresh = signed_request_with(
        1,
        1,
        hellas_channel::test_support::channel::anchor_at(CURSOR + 1),
    );
    assert_eq!(
        refusal_code(&accept_uploaded_service(&service, &fresh).await),
        WorkRefusalCode::NotReady
    );
    assert_eq!(
        service.with_state(Channel::checkpoint).await.unwrap(),
        checkpoint
    );
}

#[tokio::test]
async fn a_bundle_that_is_not_the_committed_one_is_invalid() {
    let root = temp();
    let endpoint = provider_service(root.path()).await;
    // The authorization commits to bundle 1; the request carries 2.
    let authorization = authorization(1, 1);
    let signature = client().sign(ready().channel().job_consent(
        work_id(ready().channel(), &authorization),
        hellas_kernel::Side::A,
    ));
    let response = accept_seeded(&endpoint, &request(&authorization, signature, 2)).await;
    assert_eq!(refusal_code(&response), WorkRefusalCode::Invalid);
    assert!(
        endpoint
            .with_state(|state| state.jobs().next().is_none())
            .await
            .unwrap()
    );
}

/// A bundle that hashes to its own authorization and still breaks the
/// policy the channel signed.
///
/// The digest binding is not the same rule as the envelope: a client is
/// free to commit to whatever it likes, and what makes a proposal
/// runnable is that the committed graph fits inside the bounds both
/// parties fixed. Nothing in a journal can see that.
fn overlong_bundle() -> PreparedInvocation {
    let mut input = bundle(1);
    let mut plan = hellas_channel::test_support::channel::plan();
    plan.outputs[0].kind = compute::OutputKind::Buffer {
        max_bytes: work_policy().limits.max_output_bytes + 1,
    };
    input.input.parameters = hellas_rpc::JsonBytes(plan.canonical_bytes().unwrap());
    input.request.input = input.input.content_id().unwrap();
    input
}
fn foreign_runner_bundle() -> PreparedInvocation {
    let mut input = bundle(1);
    input.request.runner_public_key = PublicKey::Secp256k1(stranger().party_key().to_bytes());
    input
}

#[tokio::test]
async fn a_bundle_the_policy_does_not_allow_is_refused_though_its_digest_matches() {
    let root = temp();
    let endpoint = provider_service(root.path()).await;
    for (what, bundle) in [
        ("a generation policy over the envelope", overlong_bundle()),
        ("a runner that is not the client", foreign_runner_bundle()),
    ] {
        let mut authorization = authorization(1, 1);
        let channel = ready().channel().clone();
        let bytes = bundle.canonical_bytes().unwrap();
        authorization.input_content =
            hellas_channel::model::work::work_content(hellas_rpc::ContentRef::for_bytes(&bytes));
        authorization.prepared_input_digest = prepared_input_digest(&channel, &bundle).unwrap();
        authorization.request_commitment = bundle.request.commitment().unwrap().digest();
        let signature = client().sign(ready().channel().job_consent(
            work_id(ready().channel(), &authorization),
            hellas_kernel::Side::A,
        ));
        let Ok(bytes) = bundle.canonical_bytes() else {
            panic!("{what} encodes");
        };
        let response = accept_seeded(
            &endpoint,
            &AcceptWorkRequest {
                route: Some(hellas_rpc::pb::work::WorkRoute::payment(
                    authorization.channel_id,
                )),
                authorization: authorization.encode(),
                client_signature: signature.as_bytes().to_vec(),
                prepared_input: bytes,
            },
        )
        .await;

        assert_eq!(
            refusal_code(&response),
            WorkRefusalCode::Invalid,
            "{what}: {}",
            refusal_text(&response),
        );
        assert!(
            endpoint
                .with_state(|state| state.jobs().next().is_none())
                .await
                .unwrap(),
            "{what} reserved nothing"
        );
    }
}

#[tokio::test]
async fn a_forged_client_signature_is_invalid() {
    let root = temp();
    let endpoint = provider_service(root.path()).await;
    let authorization = authorization(1, 1);
    let forged = stranger().sign(ready().channel().job_consent(
        work_id(ready().channel(), &authorization),
        hellas_kernel::Side::A,
    ));
    let response = accept_seeded(&endpoint, &request(&authorization, forged, 1)).await;
    assert_eq!(refusal_code(&response), WorkRefusalCode::Invalid);
    assert!(
        endpoint
            .with_state(|state| state.jobs().next().is_none())
            .await
            .unwrap(),
        "a proposal nobody signed reserves nothing",
    );
}

/// A signature is exactly 64 bytes, and a longer field is not one.
///
/// The load-bearing case is the last: the real signature with a byte
/// after it. A field of the wrong length full of *garbage* is refused by
/// the verifier however the length is read, so on its own it proves
/// nothing about the length rule — it is here as the neighbour that a
/// reader who truncates would also refuse.
#[tokio::test]
async fn a_signature_of_any_other_length_is_not_a_signature() {
    let root = temp();
    let endpoint = provider_service(root.path()).await;
    let valid = signed_request(1, 1).client_signature;

    let mut cases: Vec<(String, Vec<u8>)> = [Sig::LENGTH - 1, Sig::LENGTH + 1, 0]
        .into_iter()
        .map(|length| (format!("{length} garbage bytes"), vec![0x11; length]))
        .collect();
    cases.push((
        "the signature with a byte after it".to_owned(),
        valid.iter().copied().chain([0x00]).collect(),
    ));
    cases.push((
        "the signature one byte short".to_owned(),
        valid[..Sig::LENGTH - 1].to_vec(),
    ));

    for (what, client_signature) in cases {
        let mut request = signed_request(1, 1);
        request.client_signature = client_signature;
        let response = accept_seeded(&endpoint, &request).await;
        assert_eq!(
            refusal_code(&response),
            WorkRefusalCode::Invalid,
            "{what} is refused",
        );
        assert!(
            endpoint
                .with_state(|state| state.jobs().next().is_none())
                .await
                .unwrap(),
            "{what} reserved nothing"
        );
    }
}

#[tokio::test]
async fn a_proposal_cannot_name_a_different_payload_at_the_current_height() {
    let root = temp();
    let endpoint = provider_service(root.path()).await;
    let mut anchor = hellas_channel::test_support::channel::anchor_at(CURSOR);
    anchor.payload = hellas_kernel::PayloadHash::from_bytes([0x55; 32]);
    let response = accept_seeded(&endpoint, &signed_request_with(1, 1, anchor)).await;
    assert_eq!(refusal_code(&response), WorkRefusalCode::Invalid);
    assert!(
        endpoint
            .with_state(|state| state.jobs().next().is_none())
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_recovered_worker_accepts_the_opening_anchor_and_refuses_the_preceding_block() {
    use hellas_channel::test_support::channel::{anchor_at, content_store};
    use hellas_kernel::Side;

    let root = temp();
    let location = StoreLocation::for_test(root.path());
    let opened = CURSOR - 1;
    let content = content_store(root.path()).await;
    let mut journal = ChannelStore::open(
        &location,
        ready().channel().clone(),
        Side::B,
        SetupOrigin {
            height: opened,
            payload: payload_at(opened),
            ..origin()
        },
        content.clone(),
        &Secp256k1Verifier::new(),
    )
    .await
    .unwrap();
    content.finish_recovery().await.unwrap();
    advance(&mut journal, CURSOR).await;
    journal.rotate().await.unwrap();
    journal.close().await.unwrap();
    content.close().await;
    drop(journal);

    let content = content_store(root.path()).await;
    let recovered = ChannelStore::recover(
        &location,
        ready().channel().clone(),
        Side::B,
        content.clone(),
        &Secp256k1Verifier::new(),
    )
    .await
    .unwrap()
    .unwrap();
    content.finish_recovery().await.unwrap();
    let worker = WorkService::new(context(), endpoint(ready(), recovered, provider()).unwrap());
    let before = signed_request_with(1, 1, anchor_at(opened - 1));
    let at_open = signed_request_with(1, 1, anchor_at(opened));
    let denied = accept_uploaded_service(&worker, &before).await;
    assert_eq!(refusal_code(&denied), WorkRefusalCode::Invalid);
    assert!(
        worker
            .with_state(|state| state.jobs().next().is_none())
            .await
            .unwrap()
    );
    let accepted = accept_uploaded_service(&worker, &at_open).await;
    assert!(matches!(accepted.outcome, Some(Outcome::Accepted(_))));
}

#[tokio::test]
async fn bytes_that_are_not_an_authorization_are_invalid() {
    let root = temp();
    let endpoint = provider_service(root.path()).await;
    let mut truncated = signed_request(1, 1);
    truncated.authorization.pop();
    assert_eq!(
        refusal_code(&accept_seeded(&endpoint, &truncated).await),
        WorkRefusalCode::Invalid,
    );

    let mut retagged = signed_request(1, 1);
    retagged.authorization[1] = 0xfe;
    assert_eq!(
        refusal_code(&accept_seeded(&endpoint, &retagged).await),
        WorkRefusalCode::Invalid,
    );
}

#[tokio::test]
async fn a_job_already_in_flight_does_not_block_the_next_one() {
    let root = temp();
    let endpoint = provider_service(root.path()).await;
    accepted_signature(&accept_seeded(&endpoint, &signed_request(1, 1)).await);
    let response = accept_seeded(&endpoint, &signed_request(2, 2)).await;
    accepted_signature(&response);
    assert_eq!(
        endpoint
            .with_state(|state| state.jobs().len())
            .await
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn a_poisoned_endpoint_is_unavailable() {
    let root = temp();
    let service = provider_service(root.path()).await;
    // The panic happens inside a service operation, which is the only
    // place the endpoint is borrowed from at all now.
    use futures::FutureExt as _;
    let panicked =
        std::panic::AssertUnwindSafe(service.with_state(|_| panic!("poison the endpoint")))
            .catch_unwind()
            .await;
    assert!(
        panicked.is_err(),
        "the service operation panicked on purpose"
    );
    assert!(matches!(
        service.with_state(|state| state.cursor()).await,
        Err(EndpointError::Poisoned)
    ));
    // And the refusal that answer becomes on the wire is unavailability,
    // not an accusation about the proposal.
    assert_eq!(
        refusal_code(&service.accept(&signed_request(1, 1), None).await.unwrap()),
        WorkRefusalCode::Unavailable,
    );
}

// ── Binding an endpoint to its own half of its own channel ────────────

#[tokio::test]
async fn an_endpoint_needs_its_own_store_settlement_role_and_key() {
    let root = temp();
    let wrong_role = endpoint(
        ready(),
        store(root.path(), hellas_kernel::Side::A).await,
        provider(),
    );
    assert!(
        matches!(wrong_role, Err(EndpointError::WrongKey { .. })),
        "a client journal is not a provider endpoint, got {wrong_role:?}",
    );

    let other = temp();
    let wrong_key = endpoint(
        ready(),
        store(other.path(), hellas_kernel::Side::B).await,
        client(),
    );
    assert!(
        matches!(wrong_key, Err(EndpointError::WrongKey { .. })),
        "the client's key does not co-sign as the provider, got {wrong_key:?}",
    );

    let fourth = temp();
    let Ok(elsewhere) = PaidChannel::new(
        network(),
        EdgeId::from_bytes([0x99; EdgeId::LENGTH]),
        payment_terms(),
        &SALT,
        channel_policy(),
    ) else {
        panic!("a second edge is a second channel");
    };
    let other_origin = SetupOrigin {
        edge: elsewhere.edge(),
        ..origin()
    };
    let location = StoreLocation::for_test(fourth.path());
    let Ok(other_store) = ChannelStore::open(
        &location,
        elsewhere,
        hellas_kernel::Side::B,
        other_origin,
        hellas_channel::test_support::channel::content_store(fourth.path()).await,
        &Secp256k1Verifier::new(),
    )
    .await
    else {
        panic!("the other channel's store opens");
    };
    let wrong_channel = endpoint(ready(), other_store, provider());
    assert!(
        matches!(wrong_channel, Err(EndpointError::WrongChannel)),
        "another channel's journal is not this channel's, got {wrong_channel:?}",
    );

    let fifth = temp();
    let ok = endpoint(
        ready(),
        store(fifth.path(), hellas_kernel::Side::A).await,
        client(),
    );
    assert!(ok.is_ok(), "the matching triple binds: {ok:?}");
}

// ── What the authorization derives ────────────────────────────────────

#[test]
fn the_authorization_derives_every_field_it_does_not_choose() {
    let channel = ready().channel().clone();
    let policy = work_policy();
    let built = authorization(7, 3);
    let request = invocation_request(7);

    // Each field against an independently computed value, not against
    // a second call to the same constructor: a swap of two fields of
    // the same width survives a round trip and does not survive this.
    assert_eq!(built.channel_id, channel.id());
    assert_eq!(built.retention, hellas_kernel::WorkRetention::Retain);
    assert_eq!(
        built.work_policy_digest,
        hellas_channel::job::policy_digest(channel.network(), channel.id(), &policy).unwrap(),
    );
    assert_eq!(
        built.prepared_input_digest,
        match prepared_input_digest(&channel, &bundle(7)) {
            Ok(digest) => digest,
            Err(error) => panic!("the bundle hashes: {error}"),
        },
    );
    assert_eq!(built.proposal_nonce, 3);
    assert_eq!(
        built.anchor,
        hellas_channel::test_support::channel::anchor_at(CURSOR)
    );
    assert_eq!(
        built.request_commitment,
        request.commitment().unwrap().digest()
    );
    assert_eq!(
        built.environment_commitment,
        manifest().content_id().digest()
    );
    assert_eq!(built.price, fixed_price());
}

#[tokio::test]
async fn the_wire_carries_the_authorization_the_signature_covers() {
    let root = temp();
    let mut endpoint = client_endpoint(root.path()).await;
    let Ok(request) = endpoint
        .propose(
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            None,
        )
        .await
    else {
        panic!("the proposal is built");
    };
    let authorization = authorization(1, 1);
    assert_eq!(
        request.authorization,
        authorization.encode(),
        "the wire field is the canonical record, not a re-spelling",
    );
    assert_eq!(
        request.authorization.get(..2),
        Some(&[1_u8, 33_u8][..]),
        "format version 1, shared authorization tag 33",
    );
    assert_eq!(
        request.prepared_input,
        hellas_rpc::protocol::content::encode_reference(hellas_rpc::ContentRef::new(
            ContentId::hash(&bundle_bytes(1)),
            bundle_bytes(1).len() as u64
        ))
    );

    let expected = client().sign(ready().channel().job_consent(
        work_id(ready().channel(), &authorization),
        hellas_kernel::Side::A,
    ));
    assert_eq!(request.client_signature, expected.as_bytes().to_vec());
    assert!(
        Secp256k1Verifier::new().verify_sig(
            expected,
            client().party_key(),
            ready().channel().job_consent(
                work_id(ready().channel(), &authorization),
                hellas_kernel::Side::A
            ),
        ),
        "the signature on the wire authorizes this work for side A",
    );
}

#[tokio::test]
async fn shared_client_can_follow_blocks_while_waiting_for_provider_acceptance() {
    use hellas_channel::work::ClientService;
    let client_root = temp();
    let provider_root = temp();
    let mut client = ClientService::new(context(), raw_client_endpoint(client_root.path()).await);
    client.observer().observe_ready(ready()).await.unwrap();
    let observer = client.observer();
    let (client_transport, server_transport) = transport_pair();
    let request = tokio::spawn(async move {
        propose_work(
            client_transport,
            &mut client,
            &proposal(1),
            &hellas_channel::test_support::channel::program_content().await,
            &Default::default(),
            None,
        )
        .await
    });
    // No server is running yet, so the request must wait for its response.
    async {
        while observer
            .with_state(|state| state.proposal_nonce_high_water(hellas_kernel::Side::A))
            .await
            .unwrap()
            == 0
        {
            tokio::task::yield_now().await;
        }
    }
    .await;
    let payment = hellas_channel::test_support::channel::payment_object();
    observer
        .drive()
        .unwrap()
        .observe(&hellas_channel::test_support::channel::observed_at(
            CURSOR + 1,
            &payment,
            None,
        ))
        .await
        .unwrap();
    let serving = serve(
        server_transport,
        provider_service(provider_root.path()).await,
    );
    request.await.unwrap().unwrap();
    assert_eq!(
        observer.with_state(|state| state.cursor().0).await.unwrap(),
        CURSOR + 1
    );
    serving.abort();
}

#[tokio::test]
async fn managed_observers_start_closed_and_repeated_tip_cannot_restore_suspended_admission() {
    let client_root = temp();
    let provider_root = temp();
    // The journals are caught up, but neither managed source has published readiness yet.
    let provider_store = store_at_cursor(provider_root.path(), hellas_kernel::Side::B).await;
    let mut client = ClientService::new(context(), raw_client_endpoint(client_root.path()).await);
    let provider = provider_from_store(provider_store);
    provider.require_observer().await.unwrap();
    assert!(matches!(
        client.readiness().await,
        Err(EndpointError::ObservationStale)
    ));
    let request = signed_request(1, 1);
    // A task, so a lock the endpoint hands it is always taken up; a future
    // polled once by hand would hold its place in the lock's queue.
    let acceptance = tokio::spawn({
        let provider = provider.clone();
        async move {
            provider
                .accept_with_anchor(&request, None, |anchor| async move {
                    hellas_channel::test_support::channel::certified(
                        anchor
                            == hellas_channel::test_support::channel::anchor_at(
                                anchor.height.get(),
                            ),
                    )
                })
                .await
                .unwrap()
        }
    });
    tokio::task::yield_now().await;
    assert!(!acceptance.is_finished());
    // Once the source is suspended, another read at the same height cannot renew admission.
    let payment = hellas_channel::test_support::channel::payment_object();
    let mut observed = hellas_channel::test_support::channel::observed_at(CURSOR, &payment, None);

    client
        .observer()
        .drive()
        .unwrap()
        .observe(&observed)
        .await
        .unwrap();
    provider
        .advance_close(&observed, &hellas_channel::test_support::channel::NullSink)
        .await
        .unwrap();
    client.observer().observe_ready(ready()).await.unwrap();
    provider.observe_ready(ready()).await.unwrap();
    client.observer().suspend().await.unwrap();
    provider.suspend().await.unwrap();
    client
        .observer()
        .drive()
        .unwrap()
        .observe(&observed)
        .await
        .unwrap();
    provider
        .advance_close(&observed, &hellas_channel::test_support::channel::NullSink)
        .await
        .unwrap();
    assert_eq!(
        client.observer().observe_ready(ready()).await,
        Err(EndpointError::ObservationStale)
    );
    assert_eq!(
        provider.observe_ready(ready()).await,
        Err(EndpointError::ObservationStale)
    );
    assert!(matches!(
        client
            .propose(
                &proposal(1),
                &hellas_channel::test_support::channel::program_content().await,
                None
            )
            .await,
        Err(ProposeError::Endpoint(EndpointError::ObservationStale))
    ));
    assert!(!acceptance.is_finished());
    // A fresh read restores admission.
    observed.height = CURSOR + 1;
    observed.payload = payload_at(CURSOR + 1);

    client
        .observer()
        .drive()
        .unwrap()
        .observe(&observed)
        .await
        .unwrap();
    let fresh = hellas_channel::test_support::channel::ready_of(&descriptor(), observed.height);
    client.observer().observe_ready(fresh).await.unwrap();
    assert!(client.readiness().await.is_ok());
    assert_eq!(
        client
            .with_state(|state| state.proposal_nonce_high_water(hellas_kernel::Side::A))
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        provider
            .with_state(|state| state.jobs().len())
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn an_older_readiness_decision_cannot_displace_the_current_height() {
    use hellas_channel::test_support::channel as f;
    use hellas_channel::work::{EndpointError, WorkService};
    let root = tempfile::tempdir().unwrap();
    let ready = f::ready();
    let store = f::store_at(root.path(), &ready, hellas_kernel::Side::B, f::CURSOR).await;
    let service = WorkService::new(
        context(),
        endpoint(ready.clone(), store, f::provider()).unwrap(),
    );
    service.require_observer().await.unwrap();
    let height = f::CURSOR + 1;
    f::observe_service(&service, height, None).await;
    assert_eq!(
        service.observe_ready(ready).await,
        Err(EndpointError::CatchingUp)
    );
    assert!(service.readiness().await.is_err());
    service
        .observe_ready(f::ready_of(&f::descriptor(), height))
        .await
        .unwrap();
    service.observe_unavailable(f::CURSOR).await.unwrap();
    assert_eq!(
        service.readiness().await.unwrap().finalized_height(),
        height
    );
}

#[tokio::test]
async fn a_refused_job_allows_a_different_upload_on_the_same_connection() {
    use futures::StreamExt as _;
    use hellas_channel::test_support::{
        channel::{anchor_at, fixture_uploads},
        drive_upload,
    };
    use hellas_channel::work::{
        AnchorCertification,
        admission::{AdmissionError, Cancellation},
    };

    let root = temp();
    let service = provider_service(root.path()).await;
    let connection = Cancellation::new();
    let upload = async |request: AcceptWorkRequest, carrier: &Cancellation| {
        let (wire, frames) = fixture_uploads(ready().channel(), &request);
        let stream = service
            .upload_stream(
                Box::pin(futures::stream::iter(frames.into_iter().map(Ok))),
                hellas_wire::TransportContext {
                    open_exporter: Some([7; 32]),
                    ..Default::default()
                },
                carrier.clone(),
            )
            .await;
        stream.map(|s| (wire, s))
    };
    let older = || signed_request_with(2, 2, anchor_at(CURSOR - 1));
    let (first, mut replies) = upload(signed_request(1, 1), &connection).await.unwrap();
    // Both the environment and input are readable before the stream ends.
    for _ in 0..2 {
        while !replies.next().await.unwrap().unwrap().complete {}
    }
    assert!(upload(older(), &connection).await.is_err());
    let decline = async |wire: &AcceptWorkRequest| {
        let response = service
            .accept(
                wire,
                Some(Box::new(|_, _, _| Err(AdmissionError::Capacity.into()))),
            )
            .await
            .unwrap();
        assert_eq!(refusal_code(&response), WorkRefusalCode::Declined);
    };
    decline(&first).await;
    assert!(upload(older(), &connection).await.is_err());
    drive_upload(Ok(replies)).await.unwrap();
    // An abandoned opening cannot evict the first job's retryable input;
    // the single decline above already freed it once the stream ended.
    let abandoned = Cancellation::new();
    abandoned.cancel();
    assert!(upload(older(), &abandoned).await.is_err());
    let (second, stream) = upload(older(), &connection).await.unwrap();
    drive_upload(Ok(stream)).await.unwrap();
    assert!(upload(signed_request(3, 3), &connection).await.is_err());
    // A lost reply is ambiguous. Only a definite refusal releases the slot.
    let lookup = async |answer| {
        service
            .accept_with_anchor(&second, None, |_| async { answer })
            .await
    };
    assert_eq!(
        lookup(AnchorCertification::TimedOut)
            .await
            .unwrap_err()
            .code(),
        hellas_wire::WireCode::DeadlineExceeded
    );
    assert!(upload(signed_request(3, 3), &connection).await.is_err());
    let refused = lookup(AnchorCertification::Unavailable).await.unwrap();
    assert_eq!(refusal_code(&refused), WorkRefusalCode::NotReady);
    assert_eq!(service.content_upload_count().await.unwrap(), 1);
    // Definite Invalid refusals (uncertified anchor, stale nonce) also release the slot.
    let third = upload_complete(
        &service,
        &signed_request_with(3, 3, anchor_at(CURSOR - 1)),
        &connection,
    )
    .await
    .unwrap();
    let uncertified = service
        .accept_with_anchor(&third, None, |_| async {
            AnchorCertification::NotCertified
        })
        .await
        .unwrap();
    assert_eq!(refusal_code(&uncertified), WorkRefusalCode::Invalid);
    let fourth = upload_complete(&service, &signed_request(4, 4), &connection)
        .await
        .unwrap();
    assert!(matches!(
        service.accept(&fourth, None).await.unwrap().outcome,
        Some(Outcome::Accepted(_))
    ));
    let stale = upload_complete(&service, &signed_request(1, 1), &connection)
        .await
        .unwrap();
    assert_eq!(
        refusal_code(&service.accept(&stale, None).await.unwrap()),
        WorkRefusalCode::Invalid
    );
    let fifth = upload_complete(&service, &signed_request(5, 5), &connection)
        .await
        .unwrap();
    assert!(matches!(
        service.accept(&fifth, None).await.unwrap().outcome,
        Some(Outcome::Accepted(_))
    ));
    connection.cancel();
}

async fn upload_complete(
    service: &WorkService,
    request: &AcceptWorkRequest,
    connection: &hellas_channel::work::admission::Cancellation,
) -> Result<AcceptWorkRequest, hellas_wire::WireStatus> {
    use futures::StreamExt as _;
    use hellas_channel::test_support::{channel::fixture_uploads, drive_upload};
    use hellas_rpc::pb::content::upload_request::Part;

    let (wire, frames) = fixture_uploads(ready().channel(), request);
    let (send, receive) = futures::channel::mpsc::unbounded();
    let mut frames = frames.into_iter();
    send.unbounded_send(Ok(frames.next().unwrap())).unwrap();
    let mut replies = service
        .upload_stream(
            Box::pin(receive),
            hellas_wire::TransportContext {
                open_exporter: Some([7; 32]),
                ..Default::default()
            },
            connection.clone(),
        )
        .await?;
    loop {
        let complete = replies.next().await.unwrap()?.complete;
        match frames.find(|f| !complete || matches!(f.part, Some(Part::Open(_)))) {
            Some(frame) => send.unbounded_send(Ok(frame)).unwrap(),
            None => break,
        }
    }
    drop(send);
    drive_upload(Ok(replies)).await.map(|()| wire)
}

#[tokio::test]
async fn a_late_anchor_failure_returns_the_signature_from_a_concurrent_retry() {
    use hellas_channel::test_support::channel::{anchor_at, fixture_uploads};
    use hellas_channel::work::AnchorCertification;
    for failure in [
        AnchorCertification::Unavailable,
        AnchorCertification::NotCertified,
    ] {
        let root = temp();
        let service = provider_service(root.path()).await;
        let request = signed_request_with(1, 1, anchor_at(CURSOR - 1));
        let (wire, _) = fixture_uploads(ready().channel(), &request);
        let response = service
            .accept_with_anchor(&wire, None, |_| async {
                let retry = accept_uploaded_service(&service, &request).await;
                accepted_signature(&retry);
                failure
            })
            .await
            .unwrap();
        accepted_signature(&response);
        assert_eq!(response, service.accept(&wire, None).await.unwrap());
    }
}

#[tokio::test]
async fn a_late_refusal_does_not_evict_a_replacement_upload() {
    use hellas_channel::test_support::channel::anchor_at;
    use hellas_channel::work::{AnchorCertification, admission::Cancellation};
    use std::sync::Arc;
    use tokio::sync::Notify;

    let root = temp();
    let service = provider_service(root.path()).await;
    let connection = Cancellation::new();
    let req = signed_request_with(1, 1, anchor_at(CURSOR - 1));

    let wire = upload_complete(&service, &req, &connection).await.unwrap();
    // Pause an acceptance during anchor verification, then reopen the same work
    // (reusing its scope with a new upload generation) and finish uploading.
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (entered_cb, release_cb) = (entered.clone(), release.clone());
    let svc = service.clone();
    let stale_accept = tokio::spawn(async move {
        svc.accept_with_anchor(&wire, None, move |_| {
            let (entered, release) = (entered_cb.clone(), release_cb.clone());
            async move {
                entered.notify_one();
                release.notified().await;
                AnchorCertification::NotCertified
            }
        })
        .await
        .unwrap()
    });
    entered.notified().await;
    let replacement = upload_complete(&service, &req, &connection).await.unwrap();
    release.notify_one();
    assert_eq!(
        refusal_code(&stale_accept.await.unwrap()),
        WorkRefusalCode::Invalid
    );

    // The completed replacement must not be evictable by a competing proposal.
    assert!(
        upload_complete(&service, &signed_request(2, 2), &connection)
            .await
            .is_err()
    );
    let accepted = service
        .accept_with_anchor(&replacement, None, |_| async {
            AnchorCertification::Certified
        })
        .await
        .unwrap();
    accepted_signature(&accepted);

    // A paused acceptance returning Certified while a fresh replacement upload
    // is still incomplete must not mark that replacement evictable either.
    let root = temp();
    let service = provider_service(root.path()).await;
    let first_conn = Cancellation::new();
    let req2 = signed_request_with(1, 1, anchor_at(CURSOR - 1));
    let wire2 = upload_complete(&service, &req2, &first_conn).await.unwrap();
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (entered_cb, release_cb) = (entered.clone(), release.clone());
    let svc = service.clone();
    let stale = tokio::spawn(async move {
        svc.accept_with_anchor(&wire2, None, move |_| {
            let (entered, release) = (entered_cb.clone(), release_cb.clone());
            async move {
                entered.notify_one();
                release.notified().await;
                AnchorCertification::Certified
            }
        })
        .await
        .unwrap()
    });
    entered.notified().await;
    first_conn.cancel();
    while service.content_upload_count().await.unwrap() > 0 {
        tokio::task::yield_now().await;
    }
    let second_conn = Cancellation::new();
    let (replacement2, frames) =
        hellas_channel::test_support::channel::fixture_uploads(ready().channel(), &req2);
    let (send, receive) = futures::channel::mpsc::unbounded();
    let mut frames = frames.into_iter();
    send.unbounded_send(Ok(frames.next().unwrap())).unwrap();
    let mut replies = service
        .upload_stream(
            Box::pin(receive),
            hellas_wire::TransportContext {
                open_exporter: Some([7; 32]),
                ..Default::default()
            },
            second_conn.clone(),
        )
        .await
        .unwrap();
    // Advance only the first object (program root), leaving prepared_input missing.
    use futures::StreamExt as _;
    use hellas_rpc::pb::content::upload_request::Part;
    let mut complete = replies.next().await.unwrap().unwrap().complete;
    while !complete {
        send.unbounded_send(Ok(frames.next().unwrap())).unwrap();
        complete = replies.next().await.unwrap().unwrap().complete;
    }
    release.notify_one();
    assert_eq!(
        refusal_code(&stale.await.unwrap()),
        WorkRefusalCode::Unavailable
    );
    // Finish the replacement upload; it must remain protected from competing proposals.
    while let Some(frame) = frames.find(|f| !complete || matches!(f.part, Some(Part::Open(_)))) {
        send.unbounded_send(Ok(frame)).unwrap();
        complete = replies.next().await.unwrap().unwrap().complete;
    }
    drop(send);
    hellas_channel::test_support::drive_upload(Ok(replies))
        .await
        .unwrap();
    assert!(
        upload_complete(&service, &signed_request(2, 2), &second_conn)
            .await
            .is_err()
    );
    accepted_signature(
        &service
            .accept_with_anchor(&replacement2, None, |_| async {
                AnchorCertification::Certified
            })
            .await
            .unwrap(),
    );
    second_conn.cancel();
    connection.cancel();
}
