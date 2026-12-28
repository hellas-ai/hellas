use super::*;

fn cancel_request(a: &GrantJobAuthorizationV1, id: Digest) -> CancelWorkRequest {
    CancelWorkRequest {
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
    let (a, id) = start_job(&service, &work, &backend).await;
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

    let response = work.cancel(&cancel_request(&a, id)).await;
    assert!(
        matches!(
            response.outcome,
            Some(cancel_work_response::Outcome::Cancelled(_))
        ),
        "{response:?}"
    );
    backend.cancelled.notified().await;
    backend.finish.release();
    service.drain().await.unwrap();

    let state = snapshot(&service).await;
    assert_eq!(
        state.terminal(a.channel_id, id).outcome,
        GrantOutcome::Failed
    );
    assert_eq!(state.reserved(BudgetNode::Machine, Meter::Requests), 0);
    let mut charged = reserved;
    charged.set(Meter::InputTokens, 68);
    charged.set(Meter::CachedInputTokens, 0);
    charged.set(Meter::CacheWriteTokens, 0);
    for meter in Meter::ALL {
        assert_eq!(state.used(budget(), meter), charged.get(meter), "{meter:?}");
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
        snapshot(&service).await.terminal(a.channel_id, id).outcome,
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
    let (a, id) = start_job(&service, &work, &backend).await;
    backend.finish.release();
    service.drain().await.unwrap();
    let before = snapshot(&service).await;
    assert_eq!(
        before.terminal(a.channel_id, id).outcome,
        GrantOutcome::Finished
    );

    let response = work.cancel(&cancel_request(&a, id)).await;
    assert!(
        matches!(
            response.outcome,
            Some(cancel_work_response::Outcome::Ended(_))
        ),
        "{response:?}"
    );
    let after = snapshot(&service).await;
    assert_eq!(
        after.terminal(a.channel_id, id).outcome,
        GrantOutcome::Finished
    );
    for meter in Meter::ALL {
        assert_eq!(
            after.used(budget(), meter),
            before.used(budget(), meter),
            "{meter:?}"
        );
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
