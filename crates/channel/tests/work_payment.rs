//! Paying for one checked job: the amount each endpoint derives for
//! itself, what is on the disk before either of them speaks, and what a
//! certificate the ledger cannot explain does.
//!
//! One call, over a real multiplexed transport, so the request is
//! framed, routed by method id, decoded and answered rather than handed
//! to a function. Replay closes the in-process writers before reopening
//! their files; the SDK process tests separately exercise abrupt loss.
//!
//! What is not re-proved here. The transition rules themselves belong to
//! the journal and are pinned in `work_store_channel.rs` — that a
//! payment past its deadline is refused, that a paid job is not paid for
//! again after a restart. The record arithmetic belongs to
//! `paid_work_vectors.rs`. These tests are about the two endpoints and
//! the wire between them.

use hellas_channel::test_support::transport::transport_pair;
use support::temp;

use hellas_auth::Digest;
use hellas_channel::model::work::{
    PaymentBindingV1, PrivateRecord as _, payment_binding_digest, signing_hash,
};
use hellas_channel::test_support::channel::{CURSOR, PRICE, client, deadlines, provider, store_at};
use hellas_channel::work::{
    EndpointError, PaidEndpoint, PaymentError, RunError, WorkRefusal, WorkService, admit_payment,
};
use hellas_channel::work_store::{JobPhase, JobState};
use hellas_kernel::{Decode as _, EdgeId, Encode as _, LaneCert, Secp256k1Signer, TermsHash};
use hellas_rpc::pb::work::{
    AdmitCertificateRequest, AdmitCertificateResponse, WorkPaid, WorkRefusalCode,
    admit_certificate_response::Outcome as AdmitOutcome,
};
use hellas_rpc::services::work::{WorkClientImpl, WorkHandler};

mod support;

use hellas_channel::test_support::channel::{
    accept, checked_job, ready, serve_work as serve, stop,
};

async fn close_client_content(endpoint: &mut PaidEndpoint) {
    use hellas_channel::{work::ClientChannel as _, work_close::CloseChannel as _};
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
async fn close_provider_content(service: &WorkService) {
    use hellas_channel::work_close::CloseChannel as _;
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

// ── Driving the call ──────────────────────────────────────────────────

/// One `AdmitCertificate` over a live transport: signed, journaled,
/// sent, and acknowledged.
async fn pay_over_wire(
    service: &WorkService,
    client: &mut PaidEndpoint,
    id: Digest,
) -> Result<u64, PaymentError> {
    let (transport, server) = transport_pair();
    let serving = serve(server, service.clone());
    let outcome = admit_payment(&WorkClientImpl::new(transport), client, id).await;
    stop(serving).await;
    outcome
}

/// The provider's answer to one payment, whatever it is.
async fn admit_response(
    service: &WorkService,
    request: AdmitCertificateRequest,
) -> AdmitCertificateResponse {
    let (transport, server) = transport_pair();
    let serving = serve(server, service.clone());
    let response = WorkClientImpl::new(transport)
        .admit_certificate(request)
        .await;
    stop(serving).await;
    match response {
        Ok(response) => response,
        Err(status) => panic!("the call completes: {status}"),
    }
}

fn refusal_of(response: &AdmitCertificateResponse) -> WorkRefusalCode {
    match &response.outcome {
        Some(AdmitOutcome::Refused(refused)) => match WorkRefusalCode::try_from(refused.code) {
            Ok(code) => code,
            Err(error) => panic!("the refusal code is one of the six: {error}"),
        },
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// Poll the handler itself so tests can distinguish waiting for observation
// from waiting for transport dispatch.
async fn credit(
    service: &WorkService,
    request: AdmitCertificateRequest,
) -> AdmitCertificateResponse {
    hellas_rpc::call::with_trailer(service.admit_certificate(request, Default::default()))
        .await
        .unwrap()
        .response
}

fn signature_over(signer: &Secp256k1Signer, hash: hellas_kernel::PayloadHash) -> Vec<u8> {
    signer.sign(hash).as_bytes().to_vec()
}

fn certificate_bytes(certificate: &LaneCert) -> Vec<u8> {
    let mut buf = vec![0_u8; certificate.encoded_size()];
    let written = certificate.write_to(&mut buf);
    buf.truncate(written);
    buf
}

// ── One job, paid for ─────────────────────────────────────────────────

/// One checked answer becomes one certificate, and both endpoints end
/// at the same number.
///
/// The record counts at the end are what say nothing was written twice:
/// the call was made a second time, and the journals a process that saw
/// none of it reopens are the same length as before.
#[tokio::test]
async fn one_certificate_pays_for_one_job() {
    let mut fixture = checked_job().await;
    let id = fixture.id;

    let credited = match pay_over_wire(&fixture.service, &mut fixture.client, id).await {
        Ok(credited) => credited,
        Err(error) => panic!("the checked job is paid: {error}"),
    };
    assert_eq!(credited, PRICE);

    let state = fixture.client.state();
    assert!(state.jobs().next().is_none(), "the payment closes the job");
    assert_eq!(
        state.ledger(hellas_kernel::Side::A).credited_cumulative(),
        PRICE
    );
    let Some(payment) = state.last_payment(hellas_kernel::Side::A) else {
        panic!("the payment is retained for re-sending");
    };
    assert_eq!(payment.work_id, id);
    assert_eq!(payment.certificate.cumulative, PRICE);
    assert_eq!(
        payment.binding.work_id, id,
        "the binding names the job it paid for",
    );
    assert_eq!(
        payment.binding.certificate_digest,
        payment
            .certificate
            .digest(fixture.ready.channel().network()),
        "and the certificate it paid with",
    );

    {
        let state = fixture
            .service
            .with_state(|state| state.clone())
            .await
            .expect("the endpoint is reachable");
        assert!(state.jobs().next().is_none());
        assert_eq!(
            state.ledger(hellas_kernel::Side::A).credited_cumulative(),
            PRICE
        );
        assert_eq!(
            state.max_executable_certificate(hellas_kernel::Side::A),
            PRICE
        );
        assert!(
            state.terminals().next().is_some(),
            "the admitted certificate is this channel's one terminal",
        );
    }

    // The acknowledgement lost to a crash: the same bytes again, and
    // the same answer.
    match pay_over_wire(&fixture.service, &mut fixture.client, id).await {
        Ok(again) => assert_eq!(again, PRICE),
        Err(error) => panic!("a re-sent payment is acknowledged: {error}"),
    }

    // The retained payment answers for the job it paid for and no
    // other: a channel with a payment on its disk has not thereby paid
    // for everything.
    let elsewhere = fixture.client.pay(Digest::from_bytes([0xaa; 32])).await;
    assert!(
        matches!(elsewhere, Err(PaymentError::NoSuchJob)),
        "another job's payment is not this one's: {elsewhere:?}",
    );

    close_client_content(&mut fixture.client).await;
    drop(fixture.client);
    close_provider_content(&fixture.service).await;
    drop(fixture.service);
    let client_store = store_at(
        fixture.client_root.path(),
        &fixture.ready,
        hellas_kernel::Side::A,
        CURSOR,
    )
    .await;
    let provider_store = store_at(
        fixture.provider_root.path(),
        &fixture.ready,
        hellas_kernel::Side::B,
        CURSOR,
    )
    .await;
    // Retiring a job checkpoints its accounting and removes its payload frames.
    for (store, role) in [(&client_store, "client"), (&provider_store, "provider")] {
        assert_eq!(
            store.len(),
            0,
            "the {role} journal retired the paid job's records"
        );
        let state = store.state();
        assert!(state.jobs().next().is_none(), "the {role} job is closed");
        assert_eq!(
            state.ledger(hellas_kernel::Side::A).credited_cumulative(),
            PRICE
        );
        assert_eq!(
            state.max_executable_certificate(hellas_kernel::Side::A),
            PRICE
        );
    }
    assert_eq!(
        client_store
            .state()
            .last_payment(hellas_kernel::Side::A)
            .map(|p| p.work_id),
        Some(id)
    );
}

// ── What the provider will be paid ────────────────────────────────────

/// A provider credits the payment its own ledger arrives at, and no
/// other.
///
/// Each request below moves exactly one field of the honest payment and
/// is re-signed by the client, so what refuses it is the arithmetic and
/// not the signature — and the last two move no field and change only
/// the signer, so both signature rules are shown to be there too.
///
/// Nothing is banked on any of them. A certificate whose binding this
/// ledger cannot explain is not money that was earned and mis-labelled;
/// both halves of an honest payment come out of one derivation.
#[tokio::test]
async fn the_provider_prices_the_payment_itself() {
    let mut fixture = checked_job().await;
    let id = fixture.id;
    let channel = fixture.ready.channel().clone();
    let honest = match fixture.client.pay(id).await {
        Ok(request) => request,
        Err(error) => panic!("the client signs its payment: {error}"),
    };
    let Ok(binding) = PaymentBindingV1::decode(&honest.binding) else {
        panic!("the client's own binding decodes");
    };
    let Ok(certificate) = LaneCert::decode(&honest.certificate) else {
        panic!("the client's own certificate decodes");
    };
    let certificate = certificate.0;

    let elsewhere = Digest::from_bytes([0x5e; 32]);
    let bindings = [
        (
            "work_id",
            PaymentBindingV1 {
                work_id: elsewhere,
                ..binding
            },
        ),
        (
            "result_digest",
            PaymentBindingV1 {
                result_digest: elsewhere,
                ..binding
            },
        ),
        (
            "certificate_digest",
            PaymentBindingV1 {
                certificate_digest: hellas_kernel::PayloadHash::from_bytes([0x5e; 32]),
                ..binding
            },
        ),
    ];
    for (field, mutated) in bindings {
        assert_ne!(mutated, binding, "{field} is the one thing varied");
        let request = AdmitCertificateRequest {
            binding: mutated.encode(),
            binding_signature: signature_over(
                &client(),
                signing_hash(payment_binding_digest(&channel, &mutated)),
            ),
            ..honest.clone()
        };
        let response = admit_response(&fixture.service, request).await;
        assert_eq!(
            refusal_of(&response),
            WorkRefusalCode::Invalid,
            "a binding whose {field} this provider did not arrive at",
        );
        assert_nothing_credited(&fixture.service, field).await;
    }

    // The certificate's own three fields, each re-signed so the refusal
    // is the ledger's rather than a signature's.
    let other_edge = EdgeId::from_bytes([0x77; EdgeId::LENGTH]);
    let other_terms = TermsHash::from_bytes([0x88; 32]);
    let certificates = [
        (
            "earned_cumulative",
            LaneCert {
                cumulative: PRICE + 1,
                ..certificate
            },
        ),
        (
            "edge",
            LaneCert {
                edge: other_edge,
                ..certificate
            },
        ),
        (
            "payment_terms_hash",
            LaneCert {
                terms_hash: other_terms,
                ..certificate
            },
        ),
    ];
    for (field, mutated) in certificates {
        assert_ne!(mutated, certificate, "{field} is the one thing varied");
        // The binding is left alone, so the check in front of the
        // certificate passes and the certificate's own field is what
        // refuses each case.
        let request = AdmitCertificateRequest {
            certificate: certificate_bytes(&mutated),
            certificate_signature: signature_over(&client(), mutated.digest(channel.network())),
            ..honest.clone()
        };
        let response = admit_response(&fixture.service, request).await;
        assert_eq!(
            refusal_of(&response),
            WorkRefusalCode::Invalid,
            "a certificate whose {field} this provider did not arrive at",
        );
        assert_nothing_credited(&fixture.service, field).await;
    }

    // The honest bytes, signed by the wrong party — once for each
    // signature the record carries.
    for (slot, request) in [
        (
            "binding",
            AdmitCertificateRequest {
                binding_signature: signature_over(
                    &provider(),
                    signing_hash(payment_binding_digest(&channel, &binding)),
                ),
                ..honest.clone()
            },
        ),
        (
            "certificate",
            AdmitCertificateRequest {
                certificate_signature: signature_over(
                    &provider(),
                    certificate.digest(channel.network()),
                ),
                ..honest.clone()
            },
        ),
    ] {
        let response = admit_response(&fixture.service, request).await;
        assert_eq!(
            refusal_of(&response),
            WorkRefusalCode::Invalid,
            "a {slot} the client did not sign",
        );
        assert_nothing_credited(&fixture.service, slot).await;
    }

    // The control: the client's own bytes, credited.
    let response = admit_response(&fixture.service, honest).await;
    assert!(
        matches!(response.outcome, Some(AdmitOutcome::Paid(_))),
        "the client's own payment is credited: {response:?}",
    );
}

/// Asserts that a refused payment moved no money at all.
async fn assert_nothing_credited(service: &WorkService, what: &str) {
    let state = service
        .with_state(|state| state.clone())
        .await
        .expect("the endpoint is reachable");
    assert_eq!(
        state.ledger(hellas_kernel::Side::A).credited_cumulative(),
        0,
        "{what} credits nothing",
    );
    assert_eq!(
        state.max_executable_certificate(hellas_kernel::Side::A),
        0,
        "{what} is not banked either",
    );
    assert_eq!(
        state.jobs().next().map(JobState::phase),
        Some(JobPhase::Delivered),
        "{what} leaves the job unpaid",
    );
}

/// An acknowledgement is only this payment's if it names this
/// payment's amount.
///
/// The number is the one thing varied: the same durable certificate,
/// and three answers about what it bought.
#[tokio::test]
async fn an_acknowledgement_must_name_the_amount_that_was_signed() {
    let mut fixture = checked_job().await;
    let id = fixture.id;
    match pay_over_wire(&fixture.service, &mut fixture.client, id).await {
        Ok(credited) => assert_eq!(credited, PRICE),
        Err(error) => panic!("the checked job is paid: {error}"),
    }

    for credited_cumulative in [PRICE - 1, PRICE, PRICE + 1] {
        let response = AdmitCertificateResponse {
            outcome: Some(AdmitOutcome::Paid(WorkPaid {
                credited_cumulative,
            })),
        };
        let read = fixture.client.acknowledged(id, &response);
        if credited_cumulative == PRICE {
            assert_eq!(read.ok(), Some(PRICE), "the amount that was signed");
            continue;
        }
        let Err(PaymentError::Acknowledged { signed, credited }) = read else {
            panic!("an acknowledgement of {credited_cumulative}: {read:?}");
        };
        assert_eq!(signed, PRICE);
        assert_eq!(credited, credited_cumulative);
    }
}

/// A job with no result yet has nothing to pay for: the client signs
/// nothing, and the provider credits nothing.
///
/// The control is `one_certificate_pays_for_one_job`: the same call, on
/// the same channel, once a result has been computed and delivered.
#[tokio::test]
async fn an_uncomputed_job_is_not_paid_for() {
    let client_root = temp();
    let provider_root = temp();
    let ready = ready();
    let mut client_store =
        store_at(client_root.path(), &ready, hellas_kernel::Side::A, CURSOR).await;
    let mut provider_store =
        store_at(provider_root.path(), &ready, hellas_kernel::Side::B, CURSOR).await;
    let id = accept(&mut [&mut client_store, &mut provider_store]).await;
    let Ok(mut endpoint) = PaidEndpoint::new(ready.clone(), client_store, client()) else {
        panic!("the client endpoint binds");
    };
    let Ok(provider_endpoint) = PaidEndpoint::new(ready.clone(), provider_store, provider()) else {
        panic!("the provider endpoint binds");
    };
    let service = WorkService::new(provider_endpoint);

    let paid = endpoint.pay(id).await;
    let Err(PaymentError::NotPayable { phase }) = paid else {
        panic!("an accepted job with no result: {paid:?}");
    };
    assert_eq!(phase, JobPhase::Accepted);
    assert!(
        endpoint
            .state()
            .last_payment(hellas_kernel::Side::A)
            .is_none(),
        "and nothing was signed",
    );

    // And a well-formed, correctly signed payment for that same job is
    // refused by the provider, whose journal has no result to price
    // either.
    let channel = ready.channel();
    let certificate = LaneCert {
        edge: channel.edge(),
        terms_hash: channel.payment_terms_hash(),
        payer: hellas_kernel::Side::A,
        cumulative: PRICE,
    };
    let binding = PaymentBindingV1 {
        work_id: id,
        result_digest: Digest::from_bytes([0x22; 32]),
        certificate_digest: certificate.digest(channel.network()),
    };
    let response = admit_response(
        &service,
        AdmitCertificateRequest {
            route: Some(hellas_rpc::pb::work::WorkRoute::payment(channel.id())),
            certificate: certificate_bytes(&certificate),
            binding: binding.encode(),
            binding_signature: signature_over(
                &client(),
                signing_hash(payment_binding_digest(channel, &binding)),
            ),
            certificate_signature: signature_over(&client(), certificate.digest(channel.network())),
        },
    )
    .await;
    assert_eq!(refusal_of(&response), WorkRefusalCode::Declined);
    let state = service
        .with_state(|state| state.clone())
        .await
        .expect("the endpoint is reachable");
    assert_eq!(
        state.ledger(hellas_kernel::Side::A).credited_cumulative(),
        0
    );
    assert_eq!(state.max_executable_certificate(hellas_kernel::Side::A), 0);
    assert_eq!(
        state.jobs().next().map(JobState::phase),
        Some(JobPhase::Accepted),
        "and nothing moved",
    );
}

/// A payment is exactly the bytes the service defines, and no other
/// spelling of them.
///
/// Each request below is the honest one with one field mis-encoded, and
/// none of the three reaches a rule about money: nothing is credited,
/// and nothing is banked either.
#[tokio::test]
async fn a_payment_is_exactly_the_bytes_the_service_defines() {
    let mut fixture = checked_job().await;
    let id = fixture.id;
    let honest = match fixture.client.pay(id).await {
        Ok(request) => request,
        Err(error) => panic!("the client signs its payment: {error}"),
    };

    let mut trailing = honest.certificate.clone();
    trailing.push(0);
    let mut truncated = honest.binding.clone();
    truncated.pop();
    let mut short = honest.binding_signature.clone();
    short.pop();
    let mutations = [
        (
            "a trailing byte on the certificate",
            AdmitCertificateRequest {
                certificate: trailing,
                ..honest.clone()
            },
        ),
        (
            "a truncated binding",
            AdmitCertificateRequest {
                binding: truncated,
                ..honest.clone()
            },
        ),
        (
            "a 63-byte binding signature",
            AdmitCertificateRequest {
                binding_signature: short,
                ..honest.clone()
            },
        ),
    ];
    for (what, request) in mutations {
        let response = admit_response(&fixture.service, request).await;
        assert_eq!(refusal_of(&response), WorkRefusalCode::Invalid, "{what}");
        assert_nothing_credited(&fixture.service, what).await;
    }

    // The control: the same request, whole.
    let response = admit_response(&fixture.service, honest).await;
    assert!(
        matches!(response.outcome, Some(AdmitOutcome::Paid(_))),
        "the whole request is paid: {response:?}",
    );
}

// ── Payment against default ───────────────────────────────────────────

/// A payment deadline crossed in a gap of a whole response window proves
/// no default.
#[tokio::test]
async fn a_deadline_crossed_in_a_whole_window_gap_expires_the_job() {
    let fixture = checked_job().await;
    let payment = deadlines().payment.get();
    let window = hellas_channel::test_support::channel::TEST_TIMING.response;
    for height in [payment, payment + window] {
        hellas_channel::test_support::channel::observe_service(&fixture.service, height, None)
            .await;
    }
    let outcome = fixture
        .service
        .with_state(|state| state.terminals().next().map(|t| t.outcome.clone()))
        .await
        .expect("the endpoint is reachable");
    assert!(
        matches!(
            outcome,
            Some(hellas_channel::work_store::TerminalOutcome::Expired { .. })
        ),
        "{outcome:?}"
    );
}

/// Exactly one terminal accounts for a released job.
///
/// After the payable result was released, finalized progress beyond the
/// payment deadline records a local unpaid release. A later payment is refused. A
/// payment admitted first rests the job at a certified terminal.
#[tokio::test]
async fn a_job_charged_as_released_unpaid_is_not_paid_for_as_well() {
    let mut fixture = checked_job().await;
    let id = fixture.id;
    {
        let provider = &fixture.service;
        // The default is the watcher's, reached the only way it can
        // be: finalized blocks past the height this client signed to
        // pay by. No local call can ask for it.
        hellas_channel::test_support::channel::observe_service(
            provider,
            deadlines().payment.get(),
            None,
        )
        .await;
        hellas_channel::test_support::channel::observe_service(
            provider,
            deadlines().payment.get() + 1,
            None,
        )
        .await;
        let (open_job, defaulted) = provider
            .with_state(|state| {
                (
                    state.jobs().next().is_some(),
                    matches!(
                        state.terminals().next().map(|t| &t.outcome),
                        Some(hellas_channel::work_store::TerminalOutcome::ReleasedUnpaid { .. })
                    ),
                )
            })
            .await
            .expect("the endpoint is reachable");
        assert!(!open_job, "the released job is closed");
        assert!(defaulted, "and rests at a released-unpaid terminal");
    }

    let paid = pay_over_wire(&fixture.service, &mut fixture.client, id).await;
    let Err(PaymentError::Refused { refusal, .. }) = paid else {
        panic!("an unpaid terminal takes no payment: {paid:?}");
    };
    assert_eq!(refusal, WorkRefusal::Conflict);
    {
        let state = fixture
            .service
            .with_state(|state| state.clone())
            .await
            .expect("the endpoint is reachable");
        assert_eq!(
            state.ledger(hellas_kernel::Side::A).credited_cumulative(),
            0
        );
        assert_eq!(
            state.max_executable_certificate(hellas_kernel::Side::A),
            0,
            "a job already expired is not banked as well",
        );
    }
    assert_eq!(
        fixture
            .client
            .state()
            .ledger(hellas_kernel::Side::A)
            .credited_cumulative(),
        PRICE,
        "the client holds a payment no provider will take",
    );

    // The other order.
    let mut fixture = checked_job().await;
    let id = fixture.id;
    match pay_over_wire(&fixture.service, &mut fixture.client, id).await {
        Ok(credited) => assert_eq!(credited, PRICE),
        Err(error) => panic!("the checked job is paid: {error}"),
    }
    let provider = &fixture.service;
    let ended = provider.end_run(id).await;
    assert!(
        matches!(ended, Err(RunError::NoSuchJob)),
        "a paid job is closed: {ended:?}",
    );
    assert_eq!(
        provider
            .with_state(|state| state.ledger(hellas_kernel::Side::A).credited_cumulative())
            .await
            .expect("the endpoint is reachable"),
        PRICE,
    );
}

#[tokio::test]
async fn payment_waits_for_observation_before_signing_but_not_for_retransmission() {
    use hellas_channel::work::ClientService;
    let fixture = checked_job().await;
    let mut client = ClientService::new(fixture.client);
    let observer = client.observer();
    let (transport, server) = transport_pair();
    let serving = serve(server, fixture.service.clone());
    let wire = WorkClientImpl::new(transport);
    let mut payment = Box::pin(admit_payment(&wire, &mut client, fixture.id));
    assert!(
        futures::poll!(payment.as_mut()).is_pending(),
        "a stale observation must wait before signing or sending payment"
    );
    assert_eq!(
        observer
            .with_state(|state| state.ledger(hellas_kernel::Side::A).credited_cumulative())
            .await
            .unwrap(),
        0
    );
    assert_nothing_credited(&fixture.service, "waiting for the client's observer").await;
    observer.observe_ready(fixture.ready).await.unwrap();
    assert_eq!(payment.await.unwrap(), PRICE);
    observer.suspend().await.unwrap();
    assert_eq!(
        admit_payment(&wire, &mut client, fixture.id).await.unwrap(),
        PRICE,
        "retained certificates do not need another fresh observation"
    );
    assert_eq!(
        observer
            .with_state(|state| state.ledger(hellas_kernel::Side::A).credited_cumulative())
            .await
            .unwrap(),
        PRICE
    );
    assert_eq!(
        fixture
            .service
            .with_state(|state| state.ledger(hellas_kernel::Side::A).credited_cumulative())
            .await
            .unwrap(),
        PRICE
    );
    stop(serving).await;
}

#[tokio::test]
async fn stale_observation_blocks_new_money_but_preserves_retransmission() {
    use hellas_channel::work::{ClientChannel as _, ClientService};
    let fixture = checked_job().await;
    let mut client = ClientService::new(fixture.client);
    let id = fixture.id;
    assert!(matches!(
        client.client().await.unwrap().pay(id).await,
        Err(PaymentError::Endpoint(EndpointError::ObservationStale))
    ));
    assert_eq!(
        client
            .with_state(|state| state.ledger(hellas_kernel::Side::A).credited_cumulative())
            .await
            .unwrap(),
        0
    );
    client
        .observer()
        .observe_ready(fixture.ready.clone())
        .await
        .unwrap();
    let request = client.client().await.unwrap().pay(id).await.unwrap();
    client.observer().suspend().await.unwrap();
    assert_eq!(
        client.client().await.unwrap().pay(id).await.unwrap(),
        request
    );

    fixture.service.require_observer().await.unwrap();
    let mut forged = request.clone();
    forged.binding_signature = request.certificate_signature.clone();
    assert_eq!(
        refusal_of(&credit(&fixture.service, forged).await),
        WorkRefusalCode::Invalid
    );
    let service = fixture.service.clone();
    let receipt = request.clone();
    let paying = tokio::spawn(async move { credit(&service, receipt).await });
    fixture.service.defense_requested().await;
    assert_eq!(
        fixture
            .service
            .with_state(|s| (
                s.max_executable_certificate(hellas_kernel::Side::A),
                s.payment(id).is_some()
            ))
            .await
            .unwrap(),
        (0, true)
    );
    let payment = hellas_channel::test_support::channel::payment_object();
    let descriptor = hellas_channel::test_support::channel::descriptor();
    for height in [CURSOR + 1, CURSOR + 2] {
        let mut old = hellas_channel::test_support::channel::observed_at(height, &payment, None);
        old.certified_at_ms = 100_000 + height;
        fixture
            .service
            .advance_close(&old, &hellas_channel::test_support::channel::NullSink)
            .await
            .unwrap();
        assert_eq!(
            fixture
                .service
                .observe_ready(descriptor.check_ready(&old).unwrap())
                .await,
            Err(EndpointError::ObservationStale)
        );
        assert_eq!(
            fixture.service.readiness().await,
            Err(EndpointError::ObservationStale)
        );
        assert_eq!(
            fixture
                .service
                .with_state(|s| (
                    s.cursor().0,
                    s.max_executable_certificate(hellas_kernel::Side::A)
                ))
                .await
                .unwrap(),
            (height, 0)
        );
        assert!(!paying.is_finished());
    }
    let h = CURSOR + 3;
    hellas_channel::test_support::channel::observe_service(&fixture.service, h, None).await;
    fixture
        .service
        .observe_ready(hellas_channel::test_support::channel::ready_of(
            &hellas_channel::test_support::channel::descriptor(),
            h,
        ))
        .await
        .unwrap();
    let accepted = paying.await.unwrap();
    let replayed = credit(&fixture.service, request.clone()).await;
    assert_eq!(
        accepted.outcome,
        Some(AdmitOutcome::Paid(WorkPaid {
            credited_cumulative: PRICE
        }))
    );
    assert_eq!(replayed, accepted);
    fixture.service.suspend().await.unwrap();
    assert_eq!(admit_response(&fixture.service, request).await, accepted);
    assert_eq!(
        fixture
            .service
            .with_state(|state| state.ledger(hellas_kernel::Side::A).credited_cumulative())
            .await
            .unwrap(),
        PRICE
    );
}

#[tokio::test]
async fn a_retained_receipt_is_confirmed_by_an_open_channel_after_the_job_deadline() {
    use hellas_channel::test_support::channel::{descriptor, observe_service, ready_of};

    let mut fixture = checked_job().await;
    let request = fixture.client.pay(fixture.id).await.unwrap();
    fixture.service.require_observer().await.unwrap();
    let service = fixture.service.clone();
    let paying = tokio::spawn(async move { credit(&service, request).await });
    fixture.service.defense_requested().await;

    let expired_at = deadlines().payment.get() + 1;
    observe_service(&fixture.service, expired_at, None).await;
    fixture
        .service
        .observe_ready(ready_of(&descriptor(), expired_at))
        .await
        .unwrap();
    assert!(matches!(
        paying.await.unwrap().outcome,
        Some(AdmitOutcome::Paid(_))
    ));
    assert_eq!(
        fixture
            .service
            .with_state(|s| s.max_executable_certificate(hellas_kernel::Side::A))
            .await
            .unwrap(),
        PRICE
    );
}

#[tokio::test]
async fn stale_provider_payment_wait_has_one_deadline() {
    let mut fixture = checked_job().await;
    let request = fixture.client.pay(fixture.id).await.unwrap();
    fixture.service.require_observer().await.unwrap();
    let service = fixture.service.clone();
    let paying = tokio::spawn(async move { credit(&service, request).await });
    fixture.service.defense_requested().await;
    tokio::time::pause();
    tokio::time::advance(hellas_channel::work::OBSERVATION_MAX_AGE / 2).await;
    fixture.service.suspend().await.unwrap();
    tokio::time::advance(hellas_channel::work::OBSERVATION_MAX_AGE / 2).await;
    let response = paying.await.unwrap();
    assert_eq!(
        response.outcome,
        Some(AdmitOutcome::AwaitingConfirmation(PRICE))
    );
    assert_eq!(
        fixture
            .service
            .with_state(|s| s.max_executable_certificate(hellas_kernel::Side::A))
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn pending_provider_payment_wakes_on_shutdown() {
    for quiesce in [false, true] {
        let mut fixture = checked_job().await;
        let request = fixture.client.pay(fixture.id).await.unwrap();
        fixture.service.require_observer().await.unwrap();
        let service = fixture.service.clone();
        let paying = tokio::spawn(async move { credit(&service, request).await });
        fixture.service.defense_requested().await;
        if quiesce {
            fixture.service.quiesce().await.unwrap();
        } else {
            fixture.service.stop().await.unwrap();
        }
        let response = paying.await.unwrap();
        assert_eq!(
            response.outcome,
            Some(AdmitOutcome::AwaitingConfirmation(PRICE))
        );
        assert_eq!(
            fixture
                .service
                .with_state(|s| s.max_executable_certificate(hellas_kernel::Side::A))
                .await
                .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn stopped_observer_blocks_new_money_but_preserves_retransmission() {
    for paid in [false, true] {
        let mut fixture = checked_job().await;
        fixture
            .service
            .observe_ready(fixture.ready.clone())
            .await
            .unwrap();
        let request = fixture.client.pay(fixture.id).await.unwrap();
        let accepted = if paid {
            Some(admit_response(&fixture.service, request.clone()).await)
        } else {
            None
        };
        fixture.service.stop().await.unwrap();
        let response = admit_response(&fixture.service, request).await;
        if let Some(accepted) = accepted {
            assert!(matches!(accepted.outcome, Some(AdmitOutcome::Paid(_))));
            assert_eq!(response, accepted);
        } else {
            assert_eq!(
                response.outcome,
                Some(AdmitOutcome::AwaitingConfirmation(PRICE))
            );
            assert_eq!(
                fixture
                    .service
                    .with_state(|s| s.max_executable_certificate(hellas_kernel::Side::A))
                    .await
                    .unwrap(),
                0
            );
        }
    }
}

#[tokio::test]
async fn client_close_recovery_does_not_require_new_work_readiness() {
    let mut fixture = checked_job().await;
    fixture.client.pay(fixture.id).await.unwrap();
    let start = fixture.client.prepare_close().await.unwrap();
    close_client_content(&mut fixture.client).await;
    drop(fixture.client);
    let recovered_store = store_at(
        fixture.client_root.path(),
        &fixture.ready,
        hellas_kernel::Side::A,
        CURSOR,
    )
    .await;
    let mut recovered = PaidEndpoint::recover(recovered_store, client()).unwrap();
    assert!(recovered.state().is_closing());
    assert_eq!(recovered.prepare_close().await.unwrap(), start);
    assert_eq!(
        recovered
            .state()
            .max_executable_certificate(hellas_kernel::Side::A),
        PRICE
    );
}

#[tokio::test]
async fn observed_close_and_payment_have_one_journal_order() {
    use hellas_channel::work::{ClientChannel as _, ClientService};

    for payment_first in [false, true] {
        let fixture = checked_job().await;
        let mut client = ClientService::new(fixture.client);
        let observer = client.observer();
        observer.observe_ready(fixture.ready.clone()).await.unwrap();
        let record = hellas_channel::test_support::channel::contest_at(
            fixture.ready.channel().edge(),
            CURSOR + 1,
        );
        let payment = hellas_channel::test_support::channel::payment_object();
        let observed =
            hellas_channel::test_support::channel::observed_at(CURSOR + 1, &payment, Some(&record));
        if payment_first {
            let request = client
                .client()
                .await
                .unwrap()
                .pay(fixture.id)
                .await
                .unwrap();
            let credited = admit_response(&fixture.service, request).await;
            assert!(matches!(credited.outcome, Some(AdmitOutcome::Paid(_))));
        }
        observer.drive().unwrap().observe(&observed).await.unwrap();
        hellas_channel::test_support::channel::observe_service(
            &fixture.service,
            CURSOR + 1,
            Some(&record),
        )
        .await;
        assert!(
            observer
                .with_state(|state| state.is_closing())
                .await
                .unwrap()
        );
        let retried = client.client().await.unwrap().pay(fixture.id).await;
        if payment_first {
            // Retrying the durable certificate is allowed after close observation.
            let response = admit_response(&fixture.service, retried.unwrap()).await;
            assert!(matches!(response.outcome, Some(AdmitOutcome::Paid(_))));
        } else {
            assert!(matches!(
                retried,
                Err(PaymentError::Endpoint(
                    hellas_channel::work::EndpointError::NotAdmitting
                ))
            ));
        }
        let expected = if payment_first { PRICE } else { 0 };
        assert_eq!(
            client
                .with_state(|state| state.max_executable_certificate(hellas_kernel::Side::A))
                .await
                .unwrap(),
            expected
        );
        assert_eq!(
            fixture
                .service
                .with_state(|state| state.max_executable_certificate(hellas_kernel::Side::A))
                .await
                .unwrap(),
            expected
        );
    }
}
