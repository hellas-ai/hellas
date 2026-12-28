//! Stop a real writer while the transaction and its OS locks are still live.
use super::*;
use GrantOutcome::{Failed, Indeterminate, Released};
use hellas_channel::model::work::PrivateRecord;
use hellas_channel::test_support::crash::{arm, child, copy_tree, finish as kill, launch};
use hellas_channel::work_store::StorageError;
use std::fs;

const OBSERVED: Charge = Charge([1, 3, 2, 0, 0, 0, 0]);

#[tokio::test]
async fn grant_transaction_kill_points_preserve_holds_and_usage() {
    if let Some((root, step, cut)) = child() {
        let arm_at = |at: &str, store: &NodeStore| {
            if step == at {
                fs::write(root.join("revision"), store.commit_count().to_be_bytes()).unwrap();
                arm(cut.clone());
            }
        };
        let (mut store, caller) = setup(&root.join("node")).await;
        store
            .bump_generation(GrantId([1; 16]), UnixMillis(1000))
            .await
            .unwrap();
        let (first, first_sig, input) = proposal(&store, 1);
        accept(&mut store, &caller, (first, first_sig, &input), 1000)
            .await
            .unwrap();
        let (a, sig, input) = proposal(&store, 2);
        // The request commitment includes fresh randomness. Keep the exact
        // two signed proposals outside the store for replay by the parent.
        let proposals = [(first.encode(), first_sig), (a.encode(), sig)];
        fs::write(
            root.join("proposals"),
            serde_json::to_vec(&proposals).unwrap(),
        )
        .unwrap();
        let job = (a.channel_id, grant_work_id(network(), &a));
        arm_at("accept", &store);
        accept(&mut store, &caller, (a, sig, &input), 1000)
            .await
            .unwrap();
        // Neither existing hold would be allowed as a fresh reservation now.
        store
            .configure_machine(
                vec![Limit::new(Meter::Requests, Window::Total, 0)],
                1,
                UnixMillis(1000),
            )
            .await
            .unwrap();
        arm_at("dispatch", &store);
        dispatch(&mut store, &caller, job, 1001).await.unwrap();
        arm_at("terminal", &store);
        finish(
            &mut store,
            job,
            Failed,
            Usage::Observed(OBSERVED),
            false,
            1002,
        )
        .await
        .unwrap();
        panic!("missed {step} transaction");
    }

    // The first acceptance never dispatches. Each cut determines the second
    // job's durable phase, and therefore its only permissible recovery.
    for (step, cut, second) in [
        ("accept", "before-commit", None),
        ("accept", "after-commit", Some(Released)),
        ("dispatch", "before-commit", Some(Released)),
        ("dispatch", "after-commit", Some(Indeterminate)),
        ("terminal", "before-commit", Some(Indeterminate)),
        ("terminal", "after-commit", Some(Failed)),
    ] {
        let (root, child) = launch(
            "work_store::grant::tests::crash::grant_transaction_kill_points_preserve_holds_and_usage",
            step,
            cut,
        );
        let path = root.path().join("node");
        let contender =
            NodeStore::open_initialized(&StoreLocation::for_test(&path), network()).await;
        kill(child);
        assert!(matches!(
            contender,
            Err(NodeStoreError::Storage(StorageError::Locked { .. }))
        ));
        let revision = u64::from_be_bytes(
            fs::read(root.path().join("revision"))
                .unwrap()
                .try_into()
                .unwrap(),
        ) + u64::from(cut == "after-commit");
        let proposals: [(Vec<u8>, hellas_auth::Signature); 2] =
            serde_json::from_slice(&fs::read(root.path().join("proposals")).unwrap()).unwrap();
        let charge = match second {
            Some(Failed) => OBSERVED,
            Some(Indeterminate) => Charge([1, PROPOSAL_BODY.len() as u64, 8, 0, 0, 0, 0]),
            _ => Charge([0; 7]),
        };
        let copy = tempfile::tempdir().unwrap();
        copy_tree(&path, copy.path());
        let prior = NodeStore::inspect_facts(&StoreLocation::for_test(&path), network())
            .await
            .unwrap();
        let clock = match second {
            Some(Failed) => 1002,
            Some(Indeterminate) => 1001,
            _ => 1000,
        };
        assert_eq!(prior.now(), UnixMillis(clock));
        assert_eq!(prior.generation(GrantId([1; 16])), Some(1));
        let open = 1 + usize::from(matches!(second, Some(Released | Indeterminate)));
        assert_eq!(prior.ledger().holds().count(), open);
        let mut recovered = None;
        // Recover twice independently and then reopen the recovered store.
        for replay in [copy.path(), path.as_path(), path.as_path()] {
            let mut store = reopen(replay, 1003).await.unwrap();
            assert_eq!(store.state().now(), UnixMillis(1003));
            assert_eq!(store.commit_count(), revision + 1);
            assert_eq!(store.state().ledger().holds().count(), 0);
            for ((bytes, signature), expected) in proposals.iter().zip([Some(Released), second]) {
                let a = GrantJobAuthorizationV1::decode(bytes).unwrap();
                let state = store.state();
                assert_eq!(a.generation, 1);
                let id = grant_work_id(network(), &a);
                let book = state.channel(a.channel_id).unwrap().job_book();
                assert_eq!(
                    book.proposal_nonce_high_water(()),
                    1 + u64::from(second.is_some())
                );
                assert_eq!(book.terminal_by_id(id).map(|t| t.outcome.outcome), expected);
                let record = prior.admission(a.channel_id, id);
                assert_eq!(record, state.admission(a.channel_id, id));
                assert_eq!(
                    record.is_some_and(|a| a.dispatched().is_some()),
                    matches!(expected, Some(Failed | Indeterminate))
                );
                let hold = prior.ledger().hold(ledger::hold(id));
                assert_eq!(hold.is_some(), a.proposal_nonce <= open as u64);
                if let Some(hold) = hold {
                    assert_eq!(hold.scopes(), prior.ledger().path(budget().key()).unwrap());
                    let record = record.unwrap();
                    assert_eq!(hold.uniform_charge(), Some(record.reserved()));
                    if let Some(dispatch) = record.dispatched() {
                        assert_eq!(dispatch.lineage(), record.accepted().lineage());
                    }
                }
                let client = state.channel_binding(a.channel_id).unwrap().client;
                let provider = book
                    .terminal_by_id(id)
                    .map(|t| t.outcome.provider_signature);
                let duplicate = store
                    .precheck_acceptance(&a, client, signature, UnixMillis(1003))
                    .await
                    .unwrap();
                assert_eq!(duplicate, provider);
            }
            assert_eq!(store.commit_count(), revision + 1);
            let state = store.state();
            for node in ledger::path(state.ledger(), budget()).unwrap() {
                for meter in Meter::ALL {
                    assert_eq!(
                        used(&store, node, meter),
                        charge.get(meter),
                        "{step}/{cut} {node:?} {meter:?}"
                    );
                }
            }
            if let Some(previous) = recovered.replace(state.clone()) {
                assert_eq!(state, &previous, "second recovery changed {step}/{cut}");
            }
            store.close().await;
        }
    }
}

#[tokio::test]
async fn grant_client_kills_preserve_exact_exchange_and_clock() {
    use hellas_channel::work_store::JobPhase::{Accepted, HalfSigned};
    if let Some((root, step, cut)) = child() {
        let (mut provider, caller) = setup(&root.join("provider")).await;
        let offer = standing(&mut provider).await.offer;
        let (a, sig, input) = proposal(&provider, 1);
        let mut client = open_client(&root.join("client"), &a).await.unwrap();
        fs::write(root.join("authorization"), a.encode()).unwrap();
        if step == "proposal" {
            arm(cut.clone());
        }
        let proposed = client
            .propose(&offer, a, &input, &principal(1).1, UnixMillis(1001), None)
            .await
            .unwrap();
        assert_eq!(proposed, sig);
        let accepted = accept(&mut provider, &caller, (a, sig, &input), 1002)
            .await
            .unwrap();
        arm(cut);
        client
            .accepted(grant_work_id(network(), &a), accepted, UnixMillis(1003))
            .await
            .unwrap();
        panic!("missed {step} transaction");
    }
    for (step, cut, phase, clock, revision) in [
        ("proposal", "before-commit", None, 1000, 2),
        ("proposal", "after-commit", Some(HalfSigned), 1001, 3),
        ("acceptance", "before-commit", Some(HalfSigned), 1001, 3),
        ("acceptance", "after-commit", Some(Accepted), 1003, 4),
    ] {
        let (root, child) = launch(
            "work_store::grant::tests::crash::grant_client_kills_preserve_exact_exchange_and_clock",
            step,
            cut,
        );
        let a =
            GrantJobAuthorizationV1::decode(&fs::read(root.path().join("authorization")).unwrap())
                .unwrap();
        let path = root.path().join("client");
        let contender = open_client(&path, &a).await;
        kill(child);
        assert!(matches!(
            contender,
            Err(NodeStoreError::Storage(StorageError::Locked { .. }))
        ));
        let work = grant_work_id(network(), &a);
        for _ in 0..2 {
            let mut client = open_client(&path, &a).await.unwrap();
            assert_eq!(client.now(), UnixMillis(clock));
            assert_eq!(client.commit_count(), revision);
            assert_eq!(client.book().job_by_id(work).map(|j| j.phase()), phase);
            assert_eq!(
                client.book().proposal_nonce_high_water(()),
                u64::from(phase.is_some())
            );
            assert_eq!(
                client.book().pending_proposal(),
                (phase == Some(HalfSigned)).then_some(work)
            );
            if phase == Some(HalfSigned) {
                assert!(client.next_nonce().is_err());
            } else {
                assert_eq!(client.next_nonce().unwrap(), 1 + u64::from(phase.is_some()));
            }
            client.close().await;
        }
    }
}
