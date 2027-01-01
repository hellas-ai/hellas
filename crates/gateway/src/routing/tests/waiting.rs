//! Requests that find every backend full.
use super::*;
use futures::{future::BoxFuture, poll};

type Routed = BoxFuture<'static, Result<Selection, Unavailable>>;

/// A request that has joined the line.
async fn waiting(routing: &Arc<Routing>, session: Option<&'static str>) -> Routed {
    let routing = routing.clone();
    let mut routed =
        async move { select(&routing, None, session, crate::test_support::job()).await }.boxed();
    assert!(poll!(&mut routed).is_pending());
    routed
}
fn free(held: &mut OwnedSemaphorePermit) {
    drop(held.split(1).expect("a held slot"));
}
fn routing(work: &Arc<Fake>, backends: &[&str]) -> Arc<Routing> {
    Routing::new(vec![row(backends, None)], work.clone(), Default::default()).unwrap()
}

#[tokio::test]
async fn a_full_backend_starts_waiting_requests_in_arrival_order() {
    let work = Fake::new();
    let routing = routing(&work, &["a"]);
    let mut held = work.fill("a", 0);
    let first = waiting(&routing, None).await;
    let left = waiting(&routing, None).await;
    let mut third = waiting(&routing, None).await;
    let fourth = waiting(&routing, None).await;
    drop(left);

    free(&mut held);
    assert!(waits(&routing, None), "a new request overtook the line");
    assert!(poll!(&mut third).is_pending());
    let running = first.await.unwrap();

    // The slot is already handed to the third request when its client leaves.
    free(&mut held);
    drop(third);
    let last = fourth.await.unwrap();
    assert!(waits(&routing, None));
    drop((running, last));
    assert!(!waits(&routing, None));
}

#[tokio::test]
async fn a_waiting_request_takes_the_first_slot_any_of_its_backends_frees() {
    let work = Fake::new();
    let routing = routing(&work, &["a", "b"]);
    let _a = work.fill("a", 0);
    // The backend with room goes first, and nothing waits.
    let mut selection = choose(&routing, None, None).unwrap();
    assert_eq!(next(&mut selection).as_deref(), Some("b"));

    let mut b = work.fill("b", 0);
    let waiting = waiting(&routing, None).await;
    free(&mut b);
    let mut selection = waiting.await.unwrap();
    assert_eq!(next(&mut selection).as_deref(), Some("b"));
    // It left the other backend's line.
    drop((_a, b));
    assert_eq!(work.slots("a").available_permits(), 4);
}

#[tokio::test]
async fn turns_of_one_session_wait_unbound_and_then_share_its_backend() {
    let work = Fake::new();
    let routing = routing(&work, &["a", "b"]);
    let (mut a, mut b) = (work.fill("a", 0), work.fill("b", 0));
    let first = waiting(&routing, Some("session")).await;
    let mut second = waiting(&routing, Some("session")).await;
    assert!(routing.memory.state.lock().unwrap().bindings.is_empty());
    free(&mut b);
    let mut first = first.await.unwrap();
    assert_eq!(next(&mut first).as_deref(), Some("b"));
    // The second turn gives this slot back until the first has settled.
    free(&mut a);
    assert!(poll!(&mut second).is_pending());
    assert_eq!(work.slots("a").available_permits(), 1);
    first.accept("b");
    assert!(poll!(&mut second).is_pending(), "its backend is still full");
    free(&mut b);
    assert_eq!(order_of(second.await.unwrap()), ["b"]);
}

#[tokio::test]
async fn cancelling_a_request_or_replacing_its_backend_ends_the_wait() {
    let work = Fake::new();
    let routing = routing(&work, &["a"]);
    let held = choose(&routing, None, None).unwrap();
    let _full = work.fill("a", 0);
    let job = crate::test_support::job();
    let mut cancelled = Box::pin(select(&routing, None, None, job.clone()));
    assert!(poll!(&mut cancelled).is_pending());
    let replaced = waiting(&routing, None).await;
    job.cancellation().cancel();
    assert!(cancelled.await.is_err());
    work.slots("a").close();
    let refused = replaced.await.err().unwrap();
    assert_eq!(
        (refused.status, refused.retry),
        (StatusCode::SERVICE_UNAVAILABLE, Some(1))
    );
    // A request that already had its slot cannot start there either.
    assert!(held.job.take_slot().is_none());
}

#[tokio::test]
async fn a_paused_backend_is_not_waited_for_but_a_full_one_beside_it_is() {
    let work = Fake::new();
    let routing = routing(&work, &["a", "b"]);
    let mut selection = choose(&routing, None, None).unwrap();
    next(&mut selection);
    let (mut a, mut b) = (work.fill("a", 0), work.fill("b", 0));
    let mut waiting = waiting(&routing, None).await;
    verified_status(&selection, 429, &HeaderMap::new());
    // Its slot frees after the pause began, so the request gives it back.
    free(&mut a);
    assert!(poll!(&mut waiting).is_pending());
    assert_eq!(work.slots("a").available_permits(), 1);
    free(&mut b);
    let mut selection = waiting.await.unwrap();
    assert_eq!(next(&mut selection).as_deref(), Some("b"));
    verified_status(&selection, 429, &HeaderMap::new());
    assert_eq!(
        choose(&routing, None, None).err().unwrap().status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn failover_waits_for_the_full_backend_that_is_left() {
    let work = Fake::new();
    let route = row(&["a", "b"], None);
    let routing = routing(&work, &["a", "b"]);
    let execution = crate::test_support::execution(work.clone(), route.presentation).await;
    let held = work.fill("b", 0);
    let request = |_: &str| {
        Ok(WorkFetchRequest {
            service: "test".into(),
            method: "responses".into(),
            body: vec![],
        })
    };
    let mut selection = choose(&routing, None, None).unwrap();
    let job = selection.job.clone();
    let mut cancelled = Box::pin(execution.fetch(&mut selection, request));
    assert!(poll!(&mut cancelled).is_pending());
    job.cancellation().cancel();
    assert!(matches!(cancelled.await, Err(WorkGatewayError::Busy(_))));
    work.calls.lock().unwrap().clear();

    let mut selection = choose(&routing, None, None).unwrap();
    let mut running = Box::pin(execution.fetch(&mut selection, request));
    assert!(poll!(&mut running).is_pending());
    assert_eq!(*work.calls.lock().unwrap(), ["a"]);
    assert_eq!(work.slots("a").available_permits(), 4);
    drop(held);
    assert!(running.await.is_ok());
    assert_eq!(*work.calls.lock().unwrap(), ["a", "b"]);

    // It is not tried when it was paused during the wait.
    let held = work.fill("b", 0);
    let mut paused = choose(&routing, None, None).unwrap();
    assert_eq!(next(&mut paused).as_deref(), Some("a"));
    let mut waiting = Box::pin(paused.next());
    assert!(poll!(&mut waiting).is_pending());
    verified_status(&selection, 429, &HeaderMap::new());
    drop(held);
    assert!(waiting.await.unwrap().is_none());
}
