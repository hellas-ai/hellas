//! Delay real journal commits before acknowledgement, on every host platform.
use super::*;
use hellas_channel::work_store::journal::test_support::AppendHook;
use std::sync::atomic::AtomicUsize;

#[tokio::test]
async fn a_durable_proposal_is_not_replaced_when_admission_expires() {
    let fixture = Fixture::builder().with_max_job_millis(10_000).build().await;
    let (hook, delayed) = delay_transition(
        &fixture.host.root.path().join("client"),
        "Proposed",
        1,
        Duration::from_millis(6_000),
    );
    assert!(matches!(
        fixture.result(None).await,
        Err(WorkGatewayError::Timeout(_))
    ));
    assert_eq!(delayed.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.host.backend.calls.load(Ordering::SeqCst), 0);
    let session = fixture.session().await;
    assert_eq!(session.store().next_nonce().unwrap(), 2);
    assert!(session.store().book().pending_proposal().is_none());
    drop(session);
    drop(hook);
    fixture.shutdown().await;
}

#[tokio::test]
async fn ambiguous_acceptance_recovers_original_work_without_replacement() {
    let fixture = Fixture::builder().with_max_job_millis(30_000).build().await;
    // The actual Accepted INSERT commits, but its acknowledgement misses the
    // control timeout. The job may have started before cancellation.
    let (hook, delayed) = delay_transition(
        &fixture.host.root.path().join("provider"),
        "Accepted",
        1,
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
    let session = fixture.session().await;
    assert!(session.store().book().pending_proposal().is_some());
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
    let session = fixture.session().await;
    assert!(session.store().book().pending_proposal().is_none());
    assert_eq!(session.store().next_nonce().unwrap(), 3);
    drop(session);
    assert_eq!(
        fixture.host.backend.calls.load(Ordering::SeqCst),
        prior_calls + 1
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn journal_open_time_counts_from_standing_response_arrival() {
    crate::grant_client::tests::delayed_open_keeps_response_arrival_clock(|path| {
        delay_transition(path, "Clock", 1, Duration::from_millis(600)).0
    })
    .await;
}

fn delay_transition(
    directory: &std::path::Path,
    kind: &'static str,
    limit: usize,
    delay: Duration,
) -> (AppendHook, Arc<AtomicUsize>) {
    let delayed = Arc::new(AtomicUsize::new(0));
    let count = delayed.clone();
    let hook = AppendHook::new(directory, move |payload| {
        let selected = has_change(payload, kind)
            && count
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    (n < limit).then_some(n + 1)
                })
                .is_ok();
        Box::pin(async move {
            if selected {
                commonware_runtime::Clock::sleep(&hellas_channel::test_support::context(), delay)
                    .await;
            }
        })
    });
    (hook, delayed)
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
        change: Option<Change>,
        #[serde(default)]
        changes: Vec<Change>,
    }
    let frame: Frame = hellas_rpc::protocol::value::decode_dag_cbor(payload).unwrap();
    frame
        .change
        .iter()
        .chain(&frame.changes)
        .any(|change| change.is(kind))
}

#[tokio::test]
async fn expiry_during_nonce_advance_leaves_the_next_nonce_unused() {
    crate::grant_client::tests::expired_resend(|path| {
        delay_transition(path, "NonceAdvanced", 1, Duration::from_secs(6)).0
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
    let (hook, delayed) = delay_transition(
        &fixture.host.root.path().join("provider"),
        "Accepted",
        1,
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
    assert_eq!(fixture.session().await.store().next_nonce().unwrap(), 4);
    http.server.shutdown().await.unwrap();
    fixture.shutdown().await;
}
