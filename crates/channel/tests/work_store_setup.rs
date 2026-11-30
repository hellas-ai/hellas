//! Durable setup only submits after both consents and conclusive funding observations.
use hellas_channel::{
    test_support::channel as fixture,
    work_store::{
        ObservedSetup, SetupAbort, SetupDecision, SetupEnd, SetupFault, SetupRecord,
        SetupStateError,
    },
};
use hellas_kernel::{Secp256k1Verifier, Side};
use std::collections::BTreeSet;

#[tokio::test]
async fn the_armed_revision_is_atomic_and_replayable_before_and_after_submission() {
    let roots = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let stages = fixture::setup_revisions();
    let edge = stages[0].edge();
    let descriptor = fixture::provider_policy()
        .admit(edge, *stages[0].terms())
        .unwrap();
    for side in Side::ALL {
        let root = roots[side.index()].path();
        let mut store = fixture::open_setup_store(root, fixture::network(), edge, side).await;
        let verifier = Secp256k1Verifier::new();
        for stage in &stages {
            let bare = SetupRecord::Bundle {
                bundle: stage.encode(),
            };
            let authorized = usize::from(stage.revision()) == 2 + side.index();
            let record = if authorized {
                let before = store.len();
                assert!(store.commit(bare, &verifier).await.is_err());
                assert_eq!(store.len(), before);
                SetupRecord::ArmedBundle {
                    bundle: stage.encode(),
                    close_descriptor: Box::new(descriptor.clone()),
                }
            } else {
                bare
            };
            store.commit(record.clone(), &verifier).await.unwrap();
            let len = store.len();
            store.commit(record, &verifier).await.unwrap();
            assert_eq!(store.len(), len);
        }
        let funds = store.state().funding_coins();
        let read = ObservedSetup {
            height: 5,
            payment: None,
            live_funding: &funds,
        };
        assert_eq!(
            store.state().decide(&read),
            if side == Side::A {
                SetupDecision::AwaitingCounterparty
            } else {
                SetupDecision::SubmitPayment
            }
        );
        let spent = BTreeSet::new();
        assert_eq!(
            store.state().decide(&ObservedSetup {
                live_funding: &spent,
                ..read
            }),
            SetupDecision::Abort(SetupAbort::PaymentFundingSpent)
        );
        assert_eq!(
            store.state().decide(&ObservedSetup {
                height: fixture::HORIZON,
                ..read
            }),
            SetupDecision::Abort(SetupAbort::PaymentOpenExpired)
        );
        if side == Side::B {
            store
                .commit(SetupRecord::PaymentSubmitted, &verifier)
                .await
                .unwrap();
            assert_eq!(
                store.state().decide(&ObservedSetup {
                    live_funding: &spent,
                    ..read
                }),
                SetupDecision::AwaitingCounterparty
            );
        }
        let bytes = store.state().bundle_bytes().unwrap().to_vec();
        store.rotate().await.unwrap();
        store.close().await;
        drop(store);
        let recovered = fixture::open_setup_store(root, fixture::network(), edge, side).await;
        assert_eq!(recovered.state().bundle_bytes().unwrap(), bytes.as_slice());
        assert_eq!(recovered.state().close_descriptor(), Some(&descriptor));
        assert_eq!(recovered.state().payment_submitted(), side == Side::B);
    }
}

#[test]
fn settlement_independent_setup_outcomes_have_exact_canonical_codes() {
    for (code, outcome) in [
        (0, SetupEnd::Complete),
        (1, SetupEnd::Aborted(SetupAbort::PaymentOpenExpired)),
        (2, SetupEnd::Aborted(SetupAbort::PaymentFundingSpent)),
        (3, SetupEnd::Faulted(SetupFault::UnexplainedState)),
    ] {
        let record = SetupRecord::Ended { outcome };
        assert_eq!(record.encode().unwrap(), [3, code]);
        assert_eq!(SetupRecord::decode(&[3, code]), Ok(record));
    }
    assert_eq!(
        SetupRecord::decode(&[3, 4]),
        Err(SetupStateError::Malformed)
    );
}
