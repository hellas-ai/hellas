use super::*;
use crate::model::grant::budget::Usage;
use crate::test_support::{accept, dispatch, finish, lease, proposal, setup};
use crate::work_store::grant::tests::saved;
use hellas_channel::test_support::network;

/// A step writes only what it changed, and the rows must still make up the
/// state it left.
#[tokio::test]
async fn the_rows_make_up_the_state_after_every_step() {
    let directory = tempfile::tempdir().unwrap();
    let (mut store, caller) = setup(directory.path()).await;
    let check = async |store: &NodeStore| {
        assert_eq!(&saved(directory.path()).await, store.state());
    };
    let budget = store.state().grant(GrantId([1; 16])).unwrap().budget;
    for node in [BudgetNode::Machine, budget] {
        let mut definition = ledger::definition(store.state().ledger(), node).unwrap();
        definition.revision = definition.revision.next().unwrap();
        definition.limits.clear();
        definition.max_in_flight = std::num::NonZeroU16::new(3).unwrap();
        let step = |next: &mut State, _| next.set_budget(definition);
        store.commit(UnixMillis(1000), step).await.unwrap();
        check(&store).await;
    }
    let mut jobs = Vec::new();
    let mut delivered = UnixMillis(0);
    for nonce in 1..=3 {
        let (a, signature, input) = proposal(&store, nonce);
        jobs.push((a.channel_id, grant_work_id(network(), &a)));
        delivered = a.delivery_deadline_ms;
        accept(&mut store, &caller, (a, signature, &input), 1000)
            .await
            .unwrap();
        check(&store).await;
    }
    let observed = Usage::Observed(Charge([1, 0, 2, 0, 0, 0, 0]));
    for (job, outcome, usage) in [
        (jobs[0], GrantOutcome::Failed, observed),
        (jobs[1], GrantOutcome::Indeterminate, Usage::Unknown),
    ] {
        dispatch(&mut store, &caller, job, 1001).await.unwrap();
        check(&store).await;
        finish(&mut store, job, outcome, usage, 1002).await.unwrap();
        check(&store).await;
    }
    let (channel, work) = jobs[2];
    store
        .release(channel, work, UnixMillis(1003))
        .await
        .unwrap();
    check(&store).await;
    let book = store.state().channel(channel).unwrap().job_book();
    assert_eq!(book.terminals().count(), 3);
    store.tick(UnixMillis(delivered.0 + 1)).await.unwrap();
    check(&store).await;
    let book = store.state().channel(channel).unwrap().job_book();
    assert_eq!(book.terminals().count(), 0);
}

/// Cut off an acceptance while it is being saved and another job is running.
/// Nobody was told that the job was accepted, so nobody runs it: the same owner
/// releases it, and so does the next. The next one also charges the running job,
/// once.
#[tokio::test]
async fn an_acceptance_cut_off_while_saving_leaves_no_hold() {
    for carries_on in [true, false] {
        let directory = tempfile::tempdir().unwrap();
        let (mut store, caller) = setup(directory.path()).await;
        let (a, signature, input) = proposal(&store, 1);
        let running = grant_work_id(network(), &a);
        accept(&mut store, &caller, (a, signature, &input), 1000)
            .await
            .unwrap();
        dispatch(&mut store, &caller, (a.channel_id, running), 1000)
            .await
            .unwrap();
        let admission = store.state().admission(a.channel_id, running).unwrap();
        let reserved = admission.reserved();
        let before = store.state().clone();
        let (b, signature, input) = proposal(&store, 2);
        let interrupted = grant_work_id(network(), &b);
        let (started, release) = store.pause_next_commit().await.unwrap();
        {
            let mut accepting =
                std::pin::pin!(accept(&mut store, &caller, (b, signature, &input), 1000));
            tokio::select! {
                entered = started => entered.unwrap(),
                result = &mut accepting => panic!("accepted before the cut: {result:?}"),
            }
        }
        assert_eq!(store.state(), &before);
        drop(release);
        let outcome = |store: &NodeStore, work| {
            let channel = store.state().channel(a.channel_id).unwrap();
            let terminal = channel.job_book().terminal_by_id(work);
            terminal.map(|terminal| terminal.outcome.outcome)
        };
        if carries_on {
            store.settle(UnixMillis(1000)).await.unwrap();
            assert_eq!(outcome(&store, running), None);
            assert_eq!(outcome(&store, interrupted), Some(GrantOutcome::Released));
        }
        drop(store);

        let reopen = async || {
            let lease = lease(directory.path());
            NodeStore::open(lease, network(), None, UnixMillis(1001))
                .await
                .unwrap()
        };
        let store = reopen().await;
        let book = store.state().ledger();
        assert_eq!(book.holds().count(), 0);
        assert_eq!(
            book.node(hellas_admission::Key::Machine)
                .unwrap()
                .counter(Meter::Requests, Window::Total)
                .used,
            reserved.get(Meter::Requests),
            "the running job is charged once at its reservation"
        );
        assert_eq!(outcome(&store, running), Some(GrantOutcome::Indeterminate));
        assert_eq!(outcome(&store, interrupted), Some(GrantOutcome::Released));
        let recovered = store.state().clone();
        drop(store);
        assert_eq!(reopen().await.state(), &recovered);
    }
}
