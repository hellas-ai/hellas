use super::*;

/// Authority that expires while delivery waits: the monitor wakes on its own
/// timer, with no further notification, refuses the rest of the output,
/// cancels the backend and releases the reservation.
#[tokio::test]
async fn authority_expiry_wakes_delivery_and_rejects_buffered_output() {
    let dir = tempfile::tempdir().unwrap();
    let (store, secret) = setup_with_credential(dir.path()).await;
    let backend = Backend::default();
    let (service, work, _) = service(dir.path(), store, backend.clone(), &secret).await;
    let (request, auth) = request(&service, 1).await;
    let id = accepted_id(
        crate::test_support::accept_grant(
            &work,
            &request,
            &hellas_channel::test_support::principal(1).1,
        )
        .await,
    );
    backend.started.notified().await;
    let mut stream = work.stream(delivery::delivery_request(&auth, id));
    assert!(matches!(
        stream.next().await.unwrap().unwrap().outcome,
        Some(work_stream_event::Outcome::Prefix(_))
    ));
    // The revision leaves the job live; only the monitor's timer ends it.
    let node = service.node();
    let admin = crate::test_support::session(&node, &secret).await;
    let mut scope = snapshot(&service)
        .await
        .authority()
        .grant(common_node::EXECUTION_AUTHORIZATION)
        .unwrap()
        .spec()
        .clone();
    scope.expires = UnixMillis::from(
        hellas_channel::test_support::current() + std::time::Duration::from_millis(500),
    );
    node.grant(
        &admin,
        hellas_auth::authority::GrantCommand::Revise {
            authorization: GrantId([0; 16]),
            id: common_node::EXECUTION_AUTHORIZATION,
            expected: execution_revision(&service).await,
            spec: scope,
        },
    )
    .await
    .unwrap();
    let Some(work_stream_event::Outcome::Refused(refusal)) =
        stream.next().await.unwrap().unwrap().outcome
    else {
        panic!("expired delivery must refuse buffered output and terminal");
    };
    assert_eq!(
        refusal.grant.unwrap().code,
        GrantRefusalCode::Expired as i32
    );
    assert!(stream.next().await.is_none());
    backend.cancelled.notified().await;
    backend.finish.release();
    service.drain().await.unwrap();
    assert_eq!(
        snapshot(&service)
            .await
            .ledger()
            .reserved(BudgetNode::Machine.key(), Meter::Requests),
        0
    );
}

#[tokio::test]
async fn grant_waiting_on_writer_cancels_and_releases_slot() {
    use crate::test_support::{accept_grant, hold_writer, session};
    use commonware_runtime::Clock as _;
    use hellas_channel::test_support::{context, current};
    let (dir, g) = (tempfile::tempdir().unwrap(), Arc::new(Notify::new()));
    let (store, secret) = setup_with_credential(dir.path()).await;
    let s = Arc::new(tokio::sync::Semaphore::new(1));
    let mut be = Backend::default();
    (be.slots, be.queued) = (s.clone(), Some(g.clone()));
    let (svc, work, _) = service(dir.path(), store, be.clone(), &secret).await;
    let (req, auth) = request(&svc, 1).await;
    let id = accepted_id(accept_grant(&work, &req, &principal(1).1).await);
    let (node, gid) = (svc.node(), common_node::EXECUTION_AUTHORIZATION);
    let s0 = snapshot(&svc).await;
    let mut spec = s0.authority().grant(gid).unwrap().spec().clone();
    spec.expires = UnixMillis::from(current() + std::time::Duration::from_millis(200));
    let expected = execution_revision(&svc).await;
    let adm = session(&node, &secret).await;
    let cmd = hellas_auth::authority::GrantCommand::Revise {
        authorization: GrantId([0; 16]),
        id: gid,
        expected,
        spec,
    };
    node.grant(&adm, cmd).await.unwrap();
    let writer = hold_writer(&node).await;
    g.notify_one();
    let dl = context().sleep(std::time::Duration::from_secs(10));
    let slot = tokio::select! { biased; p = s.acquire_owned() => p.unwrap(), () = dl => panic!() };
    drop((slot, writer));
    svc.drain().await.unwrap();
    let st = snapshot(&svc).await;
    let book = st.channel(auth.channel_id).unwrap().job_book();
    let out = book.terminal_by_id(id).unwrap().outcome.outcome;
    assert_eq!(
        (be.calls.load(Ordering::SeqCst), out),
        (0, GrantOutcome::Released)
    );
    let key = BudgetNode::Machine.key();
    assert_eq!(st.ledger().reserved(key, Meter::Requests), 0);
}
