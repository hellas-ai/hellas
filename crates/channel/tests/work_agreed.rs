//! The payer's drain survives journal rotation, including jobs retired without payment.
use hellas_channel::test_support::current;
use hellas_channel::{
    test_support::channel as fixture,
    work_close::{CloseError, agreed_close, prepare_agreed, prepare_start},
};
use hellas_kernel::{Side, Tx};

#[tokio::test]
async fn both_sides_sign_the_same_body_after_the_payers_last_deadline() {
    let ready = fixture::ready();
    let a_root = tempfile::tempdir().unwrap();
    let b_root = tempfile::tempdir().unwrap();
    let mut a = fixture::store_at(a_root.path(), &ready, Side::A, fixture::CURSOR).await;
    let mut b = fixture::store_at(b_root.path(), &ready, Side::B, fixture::CURSOR).await;
    assert!(matches!(
        prepare_start(&mut a, &fixture::provider()).await,
        Err(CloseError::UnauthorizedSigner)
    ));
    assert!(!a.state().is_closing());
    let id = fixture::accept(&mut [&mut a, &mut b]).await;
    let deadlines = ready
        .channel()
        .deadlines(&fixture::authorization())
        .unwrap();
    let peer = prepare_agreed(&mut b, &fixture::provider(), None)
        .await
        .unwrap();
    let mut swapped = peer.clone();
    swapped.side = Side::A;
    assert!(
        prepare_agreed(&mut a, &fixture::client(), Some(&swapped))
            .await
            .is_err()
    );
    assert!(!a.state().is_closing());
    assert!(matches!(
        prepare_agreed(&mut a, &fixture::client(), Some(&peer)).await,
        Err(CloseError::Draining)
    ));
    assert!(a.state().is_closing());
    fixture::advance(&mut a, deadlines.payment.get()).await;
    assert!(a.state().terminal_by_id(id).is_some());
    a.rotate().await.unwrap();
    a.content_store().close().await;
    drop(a);
    let mut a = fixture::store_at(a_root.path(), &ready, Side::A, deadlines.payment.get()).await;
    assert!(matches!(
        prepare_start(&mut a, &fixture::client()).await,
        Err(CloseError::Draining)
    ));
    let height = deadlines.payment.get() + 1;
    fixture::advance(&mut a, height).await;
    fixture::advance(&mut b, height).await;
    let peer = prepare_agreed(&mut b, &fixture::provider(), None)
        .await
        .unwrap();
    let signed = prepare_agreed(&mut a, &fixture::client(), Some(&peer))
        .await
        .unwrap();
    assert!(a.state().signatures_frozen());
    assert_eq!(
        signed,
        prepare_agreed(&mut a, &fixture::client(), Some(&peer))
            .await
            .unwrap()
    );
    let edge = fixture::payment_object();
    let read = fixture::observed_at(height, &edge, None);
    assert!(matches!(
        agreed_close(ready.channel(), &read, [signed.clone(), peer]).unwrap(),
        Tx::Close { .. }
    ));
    fixture::advance(&mut a, signed.validity.through + 1).await;
    assert!(!a.state().is_closing());
}

#[tokio::test]
async fn an_incoming_payment_after_signature_leaves_the_retained_start_unchanged() {
    use hellas_channel::test_support::channel::admit_payment;
    use hellas_channel::test_support::transport::transport_pair;
    use hellas_rpc::services::work::WorkClientImpl;
    let mut paid = fixture::checked_job().await;
    let held = paid.service.prepare_close().await.unwrap();
    let (client, server) = transport_pair();
    let serving = fixture::serve_work(server, paid.service.clone());
    let received = admit_payment(&WorkClientImpl::new(client), &mut paid.client, paid.id).await;
    fixture::stop(serving).await;
    assert!(matches!(
        received,
        Err(hellas_channel::work::PaymentError::AwaitingConfirmation {
            cumulative: fixture::PRICE
        })
    ));
    assert_eq!(paid.service.prepare_close().await.unwrap(), held);
    assert_eq!(
        paid.service
            .with_state(|s| (
                s.banked_cumulative(Side::A),
                s.payment(paid.id).unwrap().certificate.cumulative
            ))
            .await
            .unwrap(),
        (0, fixture::PRICE)
    );
}

#[tokio::test]
async fn a_late_signed_result_can_prove_a_precontest_job_after_restart() {
    use hellas_channel::{
        model::work::{result_digest, signing_hash},
        work_close::{CloseChannel, due_violation, observe},
        work_store::ChannelRecord,
    };
    use hellas_kernel::{Secp256k1Verifier, SignedWorkResult};
    let mut held = fixture::checked_job().await;
    let height = fixture::CURSOR + 1;
    let record = fixture::contest_at(fixture::edge(), height);
    let edge = fixture::payment_object();
    let read = fixture::observed_at(height, &edge, Some(&record));
    let (id, mut result) = {
        let job = held.client.state().job_by_id(held.id).unwrap();
        (held.id, job.result().unwrap().0)
    };
    result.transcript_content.bytes = fixture::authorization().max_transcript_bytes + 1;
    let signed = SignedWorkResult {
        result,
        signature: fixture::provider()
            .sign(signing_hash(result_digest(held.ready.channel(), &result))),
    };
    let mut store = held.client.store().await.unwrap();
    observe(&mut store, &read, &Secp256k1Verifier::new(), current())
        .await
        .unwrap();
    store.rotate().await.unwrap();
    store.content_store().close().await;
    drop(store);
    drop(held.client);
    let mut retained =
        fixture::store_at(held.client_root.path(), &held.ready, Side::A, height).await;
    assert!(retained.state().job_by_id(id).is_none());
    fixture::commit(&mut retained, ChannelRecord::ResultWitnessed { signed }).await;
    assert!(due_violation(retained.state(), &read, Side::B).is_some());
}

#[tokio::test]
async fn an_old_agreement_prevents_a_new_receipt_being_acknowledged_as_banked() {
    use hellas_channel::test_support::transport::transport_pair;
    use hellas_channel::work_close::CloseChannel as _;
    use hellas_channel::{test_support::channel::admit_payment, work::PaymentError};
    use hellas_rpc::services::work::WorkClientImpl;
    let mut job = fixture::checked_job().await;
    let old = {
        let mut driver = job.service.drive().unwrap();
        let mut store = driver.store().await.unwrap();
        prepare_agreed(&mut store, &fixture::provider(), None)
            .await
            .unwrap()
    };
    assert_eq!(old.lanes, [0, 0]);
    let (wire, server) = transport_pair();
    let serving = fixture::serve_work(server, job.service.clone());
    let wire = WorkClientImpl::new(wire);
    assert!(matches!(
        admit_payment(&wire, &mut job.client, job.id).await,
        Err(PaymentError::AwaitingConfirmation {
            cumulative: fixture::PRICE
        })
    ));
    fixture::observe_service(&job.service, old.validity.through, None).await;
    assert_eq!(
        job.service
            .with_state(|s| s.banked_cumulative(Side::A))
            .await
            .unwrap(),
        0
    );
    fixture::observe_service(&job.service, old.validity.through + 1, None).await;
    assert_eq!(
        admit_payment(&wire, &mut job.client, job.id).await.unwrap(),
        fixture::PRICE
    );
    fixture::stop(serving).await;
}

#[tokio::test]
async fn after_the_raise_window_a_reopened_journal_can_still_settle_the_receipt_by_agreement() {
    use hellas_channel::test_support::transport::transport_pair;
    use hellas_channel::work_close::CloseChannel as _;
    use hellas_channel::{test_support::channel::admit_payment, work::PaymentError};
    use hellas_rpc::services::work::WorkClientImpl;
    let mut job = fixture::checked_job().await;
    job.client.pay(job.id, current()).await.unwrap();
    let start = fixture::CURSOR + 1;
    let record = fixture::contest_at(fixture::edge(), start);
    let edge = fixture::payment_object();
    let height = start + fixture::TEST_TIMING.response;
    fixture::observe_service(&job.service, start, Some(&record)).await;
    fixture::observe_service(&job.service, height, Some(&record)).await;
    let (wire, server) = transport_pair();
    let serving = fixture::serve_work(server, job.service.clone());
    assert!(matches!(
        admit_payment(&WorkClientImpl::new(wire), &mut job.client, job.id).await,
        Err(PaymentError::CooperativeOnly {
            cumulative: fixture::PRICE
        })
    ));
    fixture::stop(serving).await;
    {
        let mut driver = job.service.drive().unwrap();
        let mut store = driver.store().await.unwrap();
        store.rotate().await.unwrap();
        let content = store.content_store();
        store.close().await.unwrap();
        content.close().await;
    }
    let mut worker = fixture::store_at(job.provider_root.path(), &job.ready, Side::B, height).await;
    assert_eq!(worker.state().banked_cumulative(Side::A), 0);
    let offer = prepare_agreed(&mut worker, &fixture::provider(), None)
        .await
        .unwrap();
    assert_eq!(offer.lanes, [fixture::PRICE, 0]);
    let read = fixture::observed_at(height, &edge, Some(&record));
    job.client.observe(&read, current()).await.unwrap();
    let assent = job.client.agree_close(Some(&offer)).await.unwrap();
    let Tx::Close { outputs, .. } =
        agreed_close(job.ready.channel(), &read, [assent, offer]).unwrap()
    else {
        panic!("signed settlement")
    };
    assert_eq!(
        outputs
            .iter()
            .find(|p| p.owner() == fixture::provider().party_key())
            .unwrap()
            .value(),
        fixture::DEPOSIT_B + fixture::PRICE - fixture::payment_terms().side[1].penalty.miss
    );
}
