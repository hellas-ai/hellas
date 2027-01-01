use super::*;

fn cancel_request(a: &GrantJobAuthorizationV1, id: Digest) -> CancelWorkRequest {
    CancelWorkRequest {
        client_signature: Vec::new(),
        route: Some(WorkRoute::grant(a.channel_id.0)),
        work_id: id.as_bytes().to_vec(),
    }
}

fn refused_code(response: CancelWorkResponse) -> GrantRefusalCode {
    let Some(cancel_work_response::Outcome::Refused(refused)) = response.outcome else {
        panic!("expected a refusal, got {response:?}");
    };
    GrantRefusalCode::try_from(refused.grant.unwrap().code).unwrap()
}

fn terminal(state: &State, a: &GrantJobAuthorizationV1, id: Digest) -> GrantOutcome {
    state
        .channel(a.channel_id)
        .unwrap()
        .job_book()
        .terminal_by_id(id)
        .unwrap()
        .outcome
        .outcome
}

/// The channel's owner cancels running work: the execution stops as on
/// revocation and the job ends Failed, charged its reservation as a cancelled
/// job is. Another caller who knows the work id cannot, and cancelling again
/// once the job has ended changes nothing.
#[tokio::test]
async fn the_owner_cancels_running_work_and_it_settles_as_its_terminal_says() {
    let dir = tempfile::tempdir().unwrap();
    let (store, secret) = setup_with_credential(dir.path()).await;
    let backend = Backend {
        stop_on_cancel: true,
        ..Backend::default()
    };
    let (service, work, _credential) = service(dir.path(), store, backend.clone(), &secret).await;
    let (request, a) = request(&service, 1).await;
    let id = accepted_id(
        crate::test_support::accept_grant(
            &work,
            &request,
            &hellas_channel::test_support::principal(1).1,
        )
        .await,
    );
    backend.started.notified().await;
    let reserved = snapshot(&service)
        .await
        .admission(a.channel_id, id)
        .unwrap()
        .reserved();

    let wrong = service.for_caller(
        crate::test_support::session(&service.node(), &secret).await,
        common_node::EXECUTION_AUTHORIZATION,
    );
    assert_eq!(
        refused_code(wrong.cancel(&cancel_request(&a, id)).await),
        GrantRefusalCode::Unauthorized
    );
    assert!(!cache::cached(&service, id).cancellation().is_cancelled());

    let cancel = cancel_request(&a, id);
    let mut cancelling = std::pin::pin!(work.cancel(&cancel));
    tokio::select! {
        response = &mut cancelling => panic!("answered before the execution stopped: {response:?}"),
        () = backend.cancelled.notified() => {}
    }
    assert!(futures::poll!(&mut cancelling).is_pending());
    assert_eq!(backend.slots.available_permits(), 0);
    backend.finish.release();
    let response = cancelling.await;
    assert!(
        matches!(
            response.outcome,
            Some(cancel_work_response::Outcome::Cancelled(_))
        ),
        "{response:?}"
    );
    // The answer says that the job's room is free again.
    assert_eq!(backend.slots.available_permits(), 1);

    let state = snapshot(&service).await;
    assert_eq!(terminal(&state, &a, id), GrantOutcome::Failed);
    assert_eq!(
        state
            .ledger()
            .reserved(BudgetNode::Machine.key(), Meter::Requests),
        0
    );
    let mut charged = reserved;
    charged.set(Meter::InputTokens, 68);
    charged.set(Meter::CachedInputTokens, 0);
    charged.set(Meter::CacheWriteTokens, 0);
    for meter in Meter::ALL {
        assert_eq!(
            state
                .ledger()
                .node(budget().key())
                .unwrap()
                .counter(meter, Window::Total)
                .used,
            charged.get(meter),
            "{meter:?}"
        );
    }

    let response = work.cancel(&cancel_request(&a, id)).await;
    assert!(
        matches!(
            response.outcome,
            Some(cancel_work_response::Outcome::Ended(_))
        ),
        "{response:?}"
    );
    assert_eq!(
        terminal(&snapshot(&service).await, &a, id),
        GrantOutcome::Failed
    );
}

/// Cancelling a job that already finished is a no-op: its terminal and
/// charge stand. An unknown job is refused.
#[tokio::test]
async fn cancelling_finished_work_changes_nothing_and_unknown_work_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (store, secret) = setup_with_credential(dir.path()).await;
    let backend = Backend::default();
    let (service, work, _credential) = service(dir.path(), store, backend.clone(), &secret).await;
    let (request, a) = request(&service, 1).await;
    let id = accepted_id(
        crate::test_support::accept_grant(
            &work,
            &request,
            &hellas_channel::test_support::principal(1).1,
        )
        .await,
    );
    backend.started.notified().await;
    backend.finish.release();
    service.drain().await.unwrap();
    let before = snapshot(&service).await;
    assert_eq!(terminal(&before, &a, id), GrantOutcome::Finished);

    let response = work.cancel(&cancel_request(&a, id)).await;
    assert!(
        matches!(
            response.outcome,
            Some(cancel_work_response::Outcome::Ended(_))
        ),
        "{response:?}"
    );
    let after = snapshot(&service).await;
    assert_eq!(terminal(&after, &a, id), GrantOutcome::Finished);
    for meter in Meter::ALL {
        let used = |state: &State| {
            state
                .ledger()
                .node(budget().key())
                .unwrap()
                .counter(meter, Window::Total)
                .used
        };
        assert_eq!(used(&after), used(&before), "{meter:?}");
    }
    assert!(!cache::cached(&service, id).cancellation().is_cancelled());

    // A work id that names no job on the caller's channel is refused, as a
    // delivery request for it would be.
    assert_eq!(
        refused_code(
            work.cancel(&cancel_request(&a, Digest::from_bytes([9; 32])))
                .await
        ),
        GrantRefusalCode::OutputUnavailable
    );
}
