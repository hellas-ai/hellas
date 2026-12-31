//! Delay real commits before acknowledgement, on every host platform.
use super::*;
use hellas_authority::work_store::grant::CommitHook;
use hellas_channel::work_store::journal::test_support::AppendHook;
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
    // The actual Accepted INSERT commits, but its acknowledgement misses the
    // control timeout. The job may have started before cancellation.
    let (hook, delayed) = delay_provider(
        &fixture.host.root.path().join("provider"),
        "Accepted",
        Duration::from_secs(6),
    );
    assert!(matches!(
        fixture.result(None).await,
        Err(WorkGatewayError::Timeout(_))
    ));
    assert_eq!(delayed.load(Ordering::SeqCst), 1);
    // A failed session closes with the original proposal still journaled.
    // Actual demand reopens and recovers it before signing the next request.
    drop(hook);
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

/// Hold back the first append under `directory` that records a `kind` change.
fn delay_provider(
    directory: &std::path::Path,
    kind: &'static str,
    delay: Duration,
) -> (AppendHook, Arc<AtomicUsize>) {
    let delayed = Arc::new(AtomicUsize::new(0));
    let first = first_only(delayed.clone(), delay);
    (
        AppendHook::new(directory, move |payload| first(has_change(payload, kind))),
        delayed,
    )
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

// Read only the transition tags, ignoring signatures and record bodies.
fn has_change(payload: &[u8], kind: &str) -> bool {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Change {
        Unit(String),
        Record(std::collections::BTreeMap<String, serde::de::IgnoredAny>),
    }
    impl Change {
        fn is(&self, kind: &str) -> bool {
            match self {
                Self::Unit(name) => name == kind,
                Self::Record(fields) => fields.contains_key(kind),
            }
        }
    }
    #[derive(serde::Deserialize)]
    struct Frame {
        changes: Vec<Change>,
    }
    let frame: Frame = hellas_rpc::protocol::value::decode_dag_cbor(payload).unwrap();
    frame.changes.iter().any(|change| change.is(kind))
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
    let (hook, delayed) = delay_provider(
        &fixture.host.root.path().join("provider"),
        "Accepted",
        Duration::from_secs(6),
    );
    assert!(matches!(
        fixture.result(None).await,
        Err(WorkGatewayError::Timeout(_))
    ));
    drop(hook);
    assert_eq!(delayed.load(Ordering::SeqCst), 1);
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
