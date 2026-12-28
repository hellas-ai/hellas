//! Durable setup only submits after both consents and conclusive funding observations.
use hellas_channel::{
    test_support::channel as fixture,
    work_store::{ObservedSetup, SetupAbort, SetupDecision, SetupRecord},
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
                let before = store.revision();
                assert!(store.commit(bare, &verifier).await.is_err());
                assert_eq!(store.revision(), before);
                SetupRecord::ArmedBundle {
                    bundle: stage.encode(),
                    close_descriptor: Box::new(descriptor.clone()),
                }
            } else {
                bare
            };
            store.commit(record.clone(), &verifier).await.unwrap();
            let len = store.revision();
            store.commit(record, &verifier).await.unwrap();
            assert_eq!(store.revision(), len);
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
                SetupDecision::SubmitOpen
            }
        );
        let spent = BTreeSet::new();
        assert_eq!(
            store.state().decide(&ObservedSetup {
                live_funding: &spent,
                ..read
            }),
            SetupDecision::Abort(SetupAbort::FundingSpent)
        );
        assert_eq!(
            store.state().decide(&ObservedSetup {
                height: fixture::HORIZON,
                ..read
            }),
            SetupDecision::Abort(SetupAbort::OpenExpired)
        );
        if side == Side::B {
            store
                .commit(SetupRecord::OpenSubmissionStarted, &verifier)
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
        store.close().await;
        drop(store);
        let recovered = fixture::open_setup_store(root, fixture::network(), edge, side).await;
        assert_eq!(recovered.state().bundle_bytes().unwrap(), bytes.as_slice());
        assert_eq!(recovered.state().close_descriptor(), Some(&descriptor));
        assert_eq!(recovered.state().open_submission_pending(), side == Side::B);
    }
}
