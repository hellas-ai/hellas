use super::*;

/// Authority that expires while delivery waits: the monitor wakes on its own
/// timer, with no further notification, refuses the rest of the output,
/// cancels the backend and releases the reservation.
#[tokio::test]
async fn authority_expiry_wakes_delivery_and_rejects_buffered_output() {
    let dir = tempfile::tempdir().unwrap();
    let (store, secret) = setup_with_credential(dir.path()).await;
    let request = request(&store, 1);
    let auth = GrantJobAuthorizationV1::decode(&request.authorization).unwrap();
    let backend = Backend::default();
    let (service, work, _) = service(dir.path(), store, backend.clone(), &secret).await;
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
