//! Delay real commits before acknowledgement, on every host platform.
use super::*;
use hellas_authority::work_store::grant::CommitHook;
use hellas_channel::work_store::{JobBook, channel::funding::GrantFunding};
use std::sync::atomic::AtomicUsize;

#[tokio::test]
async fn a_durable_proposal_is_not_replaced_when_admission_expires() {
    let fixture = Fixture::builder().with_max_job_millis(10_000).build().await;
    let (hook, delayed) = delay_client(
        &fixture.host.root.path().join("client"),
        |book| book.pending_proposal().is_some(),
        Duration::from_millis(6_000),
    );
    assert!(matches!(
        fixture.result(None).await,
        Err(WorkGatewayError::Timeout(_))
    ));
    assert_eq!(delayed.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.host.backend.calls.load(Ordering::SeqCst), 0);
    let mut session = fixture.session().await;
    assert_eq!(session.store_mut().next_nonce().await.unwrap(), 2);
    drop(session);
    drop(hook);
    fixture.shutdown().await;
}

#[tokio::test]
async fn ambiguous_acceptance_recovers_original_work_without_replacement() {
    let fixture = Fixture::builder().with_max_job_millis(30_000).build().await;
    lose_acceptance(&fixture).await;
    // A failed session closes with the original proposal still saved.
    // Actual demand reopens and recovers it before signing the next request.
    assert!(fixture.gateway.backends()[0].down);
    let mut session = fixture.session().await;
    assert!(session.book().await.unwrap().pending_proposal().is_some());
    drop(session);
    fixture
        .backend()
        .channel
        .session
        .lock()
        .await
        .take()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
    let prior_calls = fixture.host.backend.calls.load(Ordering::SeqCst);
    fixture.result(None).await.unwrap();
    assert!(!fixture.gateway.backends()[0].down);
    let mut session = fixture.session().await;
    assert_eq!(session.store_mut().next_nonce().await.unwrap(), 3);
    drop(session);
    assert_eq!(
        fixture.host.backend.calls.load(Ordering::SeqCst),
        prior_calls + 1
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn store_open_time_counts_from_standing_response_arrival() {
    crate::grant_client::tests::delayed_open_keeps_response_arrival_clock(|home| {
        delay_client(home, |_| true, Duration::from_millis(600)).0
    })
    .await;
}

/// Hold back the first commit under `home` that leaves the friend's book `selected`.
fn delay_client(
    home: &std::path::Path,
    selected: impl Fn(&JobBook<GrantFunding>) -> bool + Send + Sync + 'static,
    delay: Duration,
) -> (CommitHook, Arc<AtomicUsize>) {
    let delayed = Arc::new(AtomicUsize::new(0));
    let first = first_only(delayed.clone(), delay);
    (
        CommitHook::new(home, move |book| first(selected(book))),
        delayed,
    )
}

/// Send a request whose acceptance the provider saves only after the control
/// timeout, while the client is asking it to cancel the job.
async fn lose_acceptance(fixture: &Fixture) {
    let node = fixture.host.world.service.node();
    let (saving, release) = hellas_authority::test_support::pause_next_commit(&node).await;
    let late = async move {
        saving.await.unwrap();
        let context = hellas_channel::test_support::context();
        commonware_runtime::Clock::sleep(&context, Duration::from_secs(6)).await;
        drop(release);
    };
    let (result, ()) = tokio::join!(fixture.result(None), late);
    assert!(matches!(result, Err(WorkGatewayError::Timeout(_))));
}

fn first_only(
    count: Arc<AtomicUsize>,
    delay: Duration,
) -> impl Fn(bool) -> futures::future::BoxFuture<'static, ()> {
    move |selected| {
        let first = selected
            && count
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok();
        Box::pin(async move {
            if first {
                commonware_runtime::Clock::sleep(&hellas_channel::test_support::context(), delay)
                    .await;
            }
        })
    }
}

#[tokio::test]
async fn expiry_during_nonce_advance_leaves_the_next_nonce_unused() {
    crate::grant_client::tests::expired_resend(|home| {
        let advanced = |book: &JobBook<GrantFunding>| book.proposal_nonce_high_water(()) == 7;
        delay_client(home, advanced, Duration::from_secs(6)).0
    })
    .await;
}

#[tokio::test]
async fn lost_acceptance_cancels_only_its_job_on_a_shared_connection() {
    let fixture = FixtureBuilder {
        capacity: 3,
        ..Fixture::builder()
            .with_budget(100)
            .with_max_job_millis(60_000)
            .max_in_flight(3)
            .stopping_on_cancel()
    }
    .build()
    .await;
    let http = fixture.http().await;
    let first = http.send().await;
    assert_eq!(first.status(), reqwest::StatusCode::OK);
    fixture.remote.endpoint.set_alpns(Vec::new());
    lose_acceptance(&fixture).await;
    let next = http.send().await;
    assert_eq!(next.status(), reqwest::StatusCode::OK);
    let calls = fixture.host.backend.calls.load(Ordering::SeqCst);
    if calls == 3 {
        tokio::select! {
            () = fixture.host.backend.cancelled.notified() => {}
            () = commonware_runtime::Clock::sleep(&hellas_channel::test_support::context(), Duration::from_secs(5)) => panic!("abandoned job is still running"),
        }
    }
    for _ in 0..calls {
        fixture.host.backend.finish.release();
    }
    for response in [first, next] {
        assert!(response.text().await.unwrap().contains("[DONE]"));
    }
    assert_eq!(
        fixture
            .session()
            .await
            .store_mut()
            .next_nonce()
            .await
            .unwrap(),
        4
    );
    http.server.shutdown().await.unwrap();
    fixture.shutdown().await;
}
