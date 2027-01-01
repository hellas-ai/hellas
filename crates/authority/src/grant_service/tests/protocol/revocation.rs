use super::*;

#[tokio::test]
async fn revoked_queued_grant_never_dispatches_and_wrong_application_never_reserves() {
    for target in [AccessTarget::Credential, AccessTarget::Grant] {
        let dir = tempfile::tempdir().unwrap();
        let (store, secret) = setup_with_credential(dir.path()).await;
        let backend = Backend {
            queued: Some(Arc::new(Notify::new())),
            ..Backend::default()
        };
        let (service, work_service, _credential) =
            service(dir.path(), store, backend.clone(), &secret).await;
        let wrong = service.for_caller(
            crate::test_support::session(&service.node(), &secret).await,
            common_node::EXECUTION_AUTHORIZATION,
        );
        let (request, _) = request(&service, 1).await;
        assert_eq!(
            refusal(
                crate::test_support::accept_grant(
                    &wrong,
                    &request,
                    &hellas_channel::test_support::principal(1).1
                )
                .await
            ),
            GrantRefusalCode::Unauthorized
        );
        accepted_id(
            crate::test_support::accept_grant(
                &work_service,
                &request,
                &hellas_channel::test_support::principal(1).1,
            )
            .await,
        );
        revoke_access(&service, &secret, &_credential, target).await;
        backend.queued.as_ref().unwrap().notify_one();
        service.drain().await.unwrap();
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.slots.available_permits(), 1);
        let state = snapshot(&service).await;
        assert_eq!(
            state
                .ledger()
                .node(BudgetNode::Machine.key())
                .unwrap()
                .counter(Meter::Requests, Window::Total)
                .used,
            0
        );
    }
}

#[tokio::test]
async fn committed_revocation_cancels_execution_but_retains_physical_ownership_and_charge() {
    for target in [AccessTarget::Credential, AccessTarget::Grant] {
        let dir = tempfile::tempdir().unwrap();
        let (store, secret) = setup_with_credential(dir.path()).await;
        let backend = Backend {
            stop_on_cancel: true,
            ..Backend::default()
        };
        let (service, work, credential) =
            service(dir.path(), store, backend.clone(), &secret).await;
        let (request, authorization) = request(&service, 1).await;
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
            .admission(authorization.channel_id, id)
            .unwrap()
            .reserved();
        if target == AccessTarget::Grant {
            let node = service.node();
            let admin = crate::test_support::session(&node, &secret).await;
            let mut scope = snapshot(&service)
                .await
                .authority()
                .grant(common_node::EXECUTION_AUTHORIZATION)
                .unwrap()
                .spec()
                .clone();
            scope.expires.0 -= 1;
            let stale = execution_revision(&service).await;
            node.grant(
                &admin,
                hellas_auth::authority::GrantCommand::Revise {
                    authorization: GrantId([0; 16]),
                    id: common_node::EXECUTION_AUTHORIZATION,
                    expected: stale,
                    spec: scope,
                },
            )
            .await
            .unwrap();
            assert_err!(
                node.grant(
                    &admin,
                    hellas_auth::authority::GrantCommand::Revoke {
                        authorization: GrantId([0; 16]),
                        id: common_node::EXECUTION_AUTHORIZATION,
                        expected: stale,
                    }
                )
                .await,
                NodeStoreError::Authority(hellas_auth::authority::AuthorityError::Revision)
            );
            service
                .administer(async |store, now| {
                    assert!(
                        store.refresh_execution(id, now).is_some(),
                        "retained rights and a rejected mutation do not cancel work"
                    );
                    Ok(())
                })
                .await
                .unwrap();
            node.grant(
                &admin,
                hellas_auth::authority::GrantCommand::Revoke {
                    authorization: GrantId([0; 16]),
                    id: common_node::EXECUTION_AUTHORIZATION,
                    expected: execution_revision(&service).await,
                },
            )
            .await
            .unwrap();
        } else {
            revoke_access(&service, &secret, &credential, target).await;
        }
        backend.cancelled.notified().await;
        assert_eq!(backend.slots.available_permits(), 0);
        let state = snapshot(&service).await;
        assert_eq!(
            state
                .ledger()
                .reserved(BudgetNode::Machine.key(), Meter::Requests),
            1
        );
        assert_eq!(
            state
                .channel(authorization.channel_id)
                .unwrap()
                .job_book()
                .job_by_id(id)
                .unwrap()
                .phase(),
            hellas_channel::work_store::JobPhase::Running
        );
        let mut drain = Box::pin(service.drain());
        assert!(futures::poll!(&mut drain).is_pending());
        backend.finish.release();
        drain.await.unwrap();
        assert_eq!(backend.slots.available_permits(), 1);
        let state = snapshot(&service).await;
        assert_eq!(
            state
                .ledger()
                .reserved(BudgetNode::Machine.key(), Meter::Requests),
            0
        );
        assert_eq!(
            state
                .channel(authorization.channel_id)
                .unwrap()
                .job_book()
                .terminal_by_id(id)
                .unwrap()
                .outcome
                .outcome,
            GrantOutcome::Failed
        );
        // Cancelled work may have had its input processed: it is charged its
        // reservation with the input raised to the signed request's 68 bytes,
        // all of it uncached.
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
                charged.get(meter)
            );
        }
    }
}

#[tokio::test]
async fn a_revocation_cancelled_while_saving_still_stops_the_execution() {
    let dir = tempfile::tempdir().unwrap();
    let (store, secret) = setup_with_credential(dir.path()).await;
    let backend = Backend {
        stop_on_cancel: true,
        ..Backend::default()
    };
    let (service, work, credential) = service(dir.path(), store, backend.clone(), &secret).await;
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
    let cache = cache::cached(&service, id);
    let node = service.node();
    let delivery = service
        .bind_delivery(&work.access, &delivery::delivery_request(&a, id))
        .await
        .unwrap();
    let admin = crate::test_support::session(&node, &secret).await;
    let (started, release) = crate::test_support::pause_next_commit(&node).await;
    tokio::select! {
        entered = started => entered.unwrap(),
        result = node.revoke_credential(&admin, GrantId([0; 16]), credential.id(), Revision(1)) => {
            panic!("revoked before it was cancelled: {result:?}")
        }
    }
    drop(release);
    backend.cancelled.notified().await;
    cache::discarded(&cache);
    assert!(delivery.cancellation().is_cancelled());
    backend.finish.release();
    service.drain().await.unwrap();
}

#[tokio::test]
async fn auth_revocation_stops_open_result_delivery_without_dropping_running_accounting() {
    for (target, prefixes) in [(AccessTarget::Credential, 2), (AccessTarget::Grant, 1)] {
        let dir = tempfile::tempdir().unwrap();
        let (store, secret) = setup_with_credential(dir.path()).await;
        let backend = Backend {
            reply: Reply::text("private-grant-result", prefixes),
            ..Backend::default()
        };
        let (service, work_service, _credential) =
            service(dir.path(), store, backend.clone(), &secret).await;
        let (request, auth) = request(&service, 1).await;
        let id = accepted_id(
            crate::test_support::accept_grant(
                &work_service,
                &request,
                &hellas_channel::test_support::principal(1).1,
            )
            .await,
        );
        backend.started.notified().await;
        let mut stream = work_service.stream(delivery::delivery_request(&auth, id));
        assert!(matches!(
            stream.next().await.unwrap().unwrap().outcome,
            Some(work_stream_event::Outcome::Prefix(_))
        ));
        let next = stream.next();
        tokio::pin!(next);
        if prefixes == 1 {
            assert!(futures::poll!(&mut next).is_pending());
        }
        revoke_access(&service, &secret, &_credential, target).await;
        let Some(work_stream_event::Outcome::Refused(refusal)) =
            next.await.unwrap().unwrap().outcome
        else {
            panic!("revoked stream must refuse");
        };
        assert_eq!(
            refusal.grant.unwrap().code,
            if target == AccessTarget::Credential {
                GrantRefusalCode::Unauthorized
            } else {
                GrantRefusalCode::Revoked
            } as i32
        );
        assert!(stream.next().await.is_none());
        assert!(matches!(
            crate::test_support::accept_grant(
                &work_service,
                &request,
                &hellas_channel::test_support::principal(1).1
            )
            .await
            .outcome,
            Some(accept_work_response::Outcome::Refused(_))
        ));
        backend.finish.release();
        service.drain().await.unwrap();
        let state = snapshot(&service).await;
        assert_eq!(
            state
                .ledger()
                .reserved(BudgetNode::Machine.key(), Meter::Requests),
            0
        );
        assert_eq!(
            state
                .ledger()
                .node(budget().key())
                .unwrap()
                .counter(Meter::Requests, Window::Total)
                .used,
            1
        );
    }
}
