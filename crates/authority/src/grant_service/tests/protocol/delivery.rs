use super::*;
use crate::grant_service::{Access, Delivery};
use hellas_auth::authority::{AdministrationCommand, GrantCommand};
use hellas_channel::test_support::transport::{CarrierGate, transport_pair_with_server_gate};
use hellas_private::StoreLocation;
use std::{future::Future, io, task::Poll};

pub(super) fn delivery_request(a: &GrantJobAuthorizationV1, id: Digest) -> StreamResultRequest {
    StreamResultRequest {
        route: Some(WorkRoute::grant(a.channel_id.0)),
        work_id: id.as_bytes().to_vec(),
        client_signature: Vec::new(),
    }
}

async fn revise_and_restore(
    service: &GrantService,
    secret: &hellas_auth::authority::CredentialSecret,
    remove_right: bool,
) {
    use hellas_auth::authority::{OperationId, Permission};
    let admin = crate::test_support::session(&service.node(), secret).await;
    // Keep the writer across both distinct commits. Delivery can never observe
    // the intermediate state by polling; the writer must invalidate it itself.
    service
        .administer(async |store, now| {
            let grant = store
                .state()
                .authority()
                .grant(common_node::EXECUTION_AUTHORIZATION)
                .unwrap();
            let original = grant.spec().clone();
            let mut interim = original.clone();
            if remove_right {
                interim.permissions = [Permission {
                    operation: OperationId::new(hellas_authority::node::HOST_STATUS).unwrap(),
                    resource: hellas_authority::node::host_resource(interim.authority),
                }]
                .into();
            } else {
                interim.expires.0 -= 1;
            }
            for spec in [interim, original] {
                store
                    .administer_authority(
                        &admin,
                        AdministrationCommand::Grant(GrantCommand::Revise {
                            authorization: GrantId([0; 16]),
                            id: common_node::EXECUTION_AUTHORIZATION,
                            expected: store
                                .state()
                                .authority()
                                .grant(common_node::EXECUTION_AUTHORIZATION)
                                .unwrap()
                                .revision(),
                            spec,
                        }),
                        now,
                    )
                    .await?;
            }
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn revoked_generation_cannot_emit_a_buffered_event() {
    use work_stream_event::Outcome;
    for refusal in [
        None,
        Some(GrantRefusalCode::Revoked),
        Some(GrantRefusalCode::StaleGeneration),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, secret) = setup_with_credential(dir.path()).await;
        let generation = store
            .bump_generation(GrantId([1; 16]), UnixMillis(1000))
            .await
            .unwrap();
        let backend = Backend {
            reply: Reply::text("private second prefix", 2),
            ..Backend::default()
        };
        let (service, work, credential) =
            service(dir.path(), store, backend.clone(), &secret).await;
        let (request, auth) = request(&service, 1).await;
        assert_eq!(auth.generation, generation);
        let id = accepted_id(accept_grant(&work, &request, &principal(1).1).await);
        backend.started.notified().await;
        backend.finish.release();
        service.drain().await.unwrap();

        let mut stream = work.stream(delivery_request(&auth, id));
        assert!(matches!(
            stream.next().await.unwrap().unwrap().outcome,
            Some(Outcome::Prefix(_))
        ));
        let cache = cache::cached(&service, id);
        assert_eq!(
            cache.lock().unwrap().events.len(),
            3,
            "both prefixes and terminal already buffered"
        );
        if let Some(expected) = refusal {
            if expected == GrantRefusalCode::StaleGeneration {
                service
                    .administer(async |store, now| store.bump_generation(auth.grant_id, now).await)
                    .await
                    .unwrap();
            } else {
                revoke_access(&service, &secret, &credential, AccessTarget::Grant).await;
            }
            let Some(Outcome::Refused(refusal)) = stream.next().await.unwrap().unwrap().outcome
            else {
                panic!("revoked delivery leaked a buffered event")
            };
            assert_eq!(refusal.grant.unwrap().code, expected as i32);
            cache::discarded(&cache);
        } else {
            assert!(matches!(
                stream.next().await.unwrap().unwrap().outcome,
                Some(Outcome::Prefix(_))
            ));
            assert!(matches!(
                stream.next().await.unwrap().unwrap().outcome,
                Some(Outcome::Terminal(_))
            ));
        }
        assert!(stream.next().await.is_none());
        assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn committed_loss_cannot_revive_a_native_stream_or_an_unpolled_carrier_binding() {
    for remove_right in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (store, secret) = setup_with_credential(dir.path()).await;
        let backend = Backend {
            reply: Reply::text("private-grant-result", 2),
            ..Backend::default()
        };
        let (service, work, _) = service(dir.path(), store, backend.clone(), &secret).await;
        let (a, id) = start_job(&service, &work, &backend).await;
        backend.finish.release();
        service.drain().await.unwrap();
        let request = delivery_request(&a, id);
        let mut stream = work.stream(request.clone());
        assert!(matches!(
            stream.next().await.unwrap().unwrap().outcome,
            Some(work_stream_event::Outcome::Prefix(_))
        ));
        let binding = service.bind_delivery(&work.access, &request).await.unwrap();
        let writer = service.delivery_authority(binding.clone());
        revise_and_restore(&service, &secret, remove_right).await;
        service
            .administer(async |store, now| {
                work.access.authorize(store, a.grant_id, now).unwrap();
                assert_eq!(binding.cancellation().is_cancelled(), remove_right);
                Ok(())
            })
            .await
            .unwrap();
        let mut handed_off = false;
        let result = futures::future::poll_fn(|cx| {
            writer.poll_write(cx, &mut |_| {
                handed_off = true;
                Poll::Ready(Ok(7))
            })
        })
        .await;
        assert_eq!(handed_off, !remove_right);
        let event = stream.next().await.unwrap().unwrap();
        if remove_right {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            let Some(work_stream_event::Outcome::Refused(refusal)) = event.outcome else {
                panic!("stale generation delivered");
            };
            assert_eq!(
                refusal.grant.unwrap().code,
                GrantRefusalCode::Revoked as i32
            );
            assert!(stream.next().await.is_none());
        } else {
            assert_eq!(result.unwrap(), 7);
            assert!(matches!(
                event.outcome,
                Some(work_stream_event::Outcome::Prefix(_))
            ));
        }
    }
}

/// One accepted job in a store at 1000 whose delivery access expires at 1100,
/// by its credential or by its grant; the second access never expires.
async fn expiring_access(
    path: &std::path::Path,
    target: AccessTarget,
) -> (
    NodeStore,
    hellas_auth::authority::AuthenticatedCaller,
    Access,
    Access,
    StreamResultRequest,
) {
    let now = UnixMillis(1000);
    let (mut store, secret) = setup_with_credential(path).await;
    let admin = passkey_caller(store.state().authority(), &secret, now);
    let lasting = execution_credential(&mut store, &secret, GrantId([0; 16])).await;
    let grant = store
        .state()
        .authority()
        .grant(JOURNAL_AUTHORIZATION)
        .unwrap()
        .clone();
    let mut scope = grant.spec().clone();
    scope.expires = UnixMillis(1100);
    let expiring = match target {
        AccessTarget::Credential => {
            let [credential] = credentials::issue(
                credentials::Issuer::Store(&mut store, now),
                &admin,
                GrantId([0; 16]),
                None,
                scope,
            )
            .await;
            credential
        }
        AccessTarget::Grant => {
            store
                .administer_authority(
                    &admin,
                    AdministrationCommand::Grant(GrantCommand::Revise {
                        authorization: GrantId([0; 16]),
                        id: JOURNAL_AUTHORIZATION,
                        expected: grant.revision(),
                        spec: scope,
                    }),
                    now,
                )
                .await
                .unwrap();
            hellas_auth::authority::CredentialSecret::from_parts(
                lasting.id(),
                *lasting.expose_secret(),
            )
        }
    };
    let caller =
        |credential| signed_caller(store.state().authority(), credential, &principal(1).1, now);
    let (expiring, lasting) = (caller(&expiring), caller(&lasting));
    let (a, signature, input) = proposal(&store, 1);
    accept(&mut store, &lasting, (a, signature, &input), now.0)
        .await
        .unwrap();
    let request = delivery_request(&a, grant_work_id(network(), &a));
    (
        store,
        admin,
        Access::for_caller(expiring, JOURNAL_AUTHORIZATION),
        Access::for_caller(lasting, JOURNAL_AUTHORIZATION),
        request,
    )
}

#[tokio::test]
async fn response_registry_is_bounded_and_does_not_retain_abandoned_responses() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _, expiring, lasting, request) =
        expiring_access(dir.path(), AccessTarget::Credential).await;
    let bind = |store: &mut NodeStore, access: &Access, now| {
        let delivery = Arc::new(Delivery::verify(store, access, &request, now)?);
        let subject = access.caller(store, now)?.subject();
        store.register_delivery(
            subject,
            crate::work_store::grant::delivery::DeliveryEntry::Work(Arc::downgrade(&delivery)),
            now,
        )?;
        Ok::<_, WorkRefused>(delivery)
    };
    let now = UnixMillis(1000);
    let responses: Vec<_> = (0..usize::from(crate::work_store::grant::ledger::MAX_CONCURRENT))
        .map(|_| bind(&mut store, &expiring, now).unwrap())
        .collect();
    let Err(refused) = bind(&mut store, &lasting, now) else {
        panic!("response registry exceeded its bound")
    };
    assert_eq!(
        refused.grant.unwrap().code,
        GrantRefusalCode::StateCapacity as i32
    );
    // Without a poll or an authority mutation, admitting a fresh request after
    // these credentials expire must reclaim their registry slots.
    let replacement = bind(&mut store, &lasting, UnixMillis(1100)).unwrap();
    assert!(
        responses
            .iter()
            .all(|response| response.cancellation().is_cancelled())
    );
    drop(replacement);
    let abandoned = Arc::downgrade(responses.last().unwrap());
    drop(responses);
    assert!(abandoned.upgrade().is_none());
    bind(&mut store, &lasting, UnixMillis(1100)).unwrap();
}

#[tokio::test]
async fn extending_expired_authority_does_not_revive_an_unpolled_response() {
    for target in [AccessTarget::Credential, AccessTarget::Grant] {
        let dir = tempfile::tempdir().unwrap();
        let (mut store, admin, expiring, _, request) = expiring_access(dir.path(), target).await;
        let delivery = Delivery::verify(&store, &expiring, &request, UnixMillis(1000)).unwrap();
        assert_eq!(
            delivery.refresh(&store, UnixMillis(1099)).unwrap(),
            UnixMillis(1100)
        );
        let refused = delivery.refresh(&store, UnixMillis(1100)).unwrap_err();
        assert_eq!(
            refused.grant.unwrap().code,
            match target {
                AccessTarget::Credential => GrantRefusalCode::Unauthorized,
                AccessTarget::Grant => GrantRefusalCode::Expired,
            } as i32,
            "{target:?}"
        );
        assert!(delivery.cancellation().is_cancelled(), "{target:?}");
        if target == AccessTarget::Grant {
            let grant = store
                .state()
                .authority()
                .grant(JOURNAL_AUTHORIZATION)
                .unwrap()
                .clone();
            let mut spec = grant.spec().clone();
            spec.expires = UnixMillis(2200);
            store
                .administer_authority(
                    &admin,
                    AdministrationCommand::Grant(GrantCommand::Revise {
                        authorization: GrantId([0; 16]),
                        id: JOURNAL_AUTHORIZATION,
                        expected: grant.revision(),
                        spec,
                    }),
                    UnixMillis(1100),
                )
                .await
                .unwrap();
            assert!(delivery.refresh(&store, UnixMillis(1100)).is_err());
            Delivery::verify(&store, &expiring, &request, UnixMillis(1100)).unwrap();
        }
    }
}

#[tokio::test]
async fn delivery_write_rechecks_under_writer_and_releases_it_on_backpressure() {
    for target in [AccessTarget::Credential, AccessTarget::Grant] {
        let dir = tempfile::tempdir().unwrap();
        let (store, secret) = setup_with_credential(dir.path()).await;
        let backend = Backend::default();
        let (service, work, credential) =
            service(dir.path(), store, backend.clone(), &secret).await;
        let (a, id) = start_job(&service, &work, &backend).await;
        let delivery = service
            .bind_delivery(&work.access, &delivery_request(&a, id))
            .await
            .unwrap();
        let authority = service.delivery_authority(delivery);
        let attempted = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let waiting = tokio::spawn({
            let service = service.clone();
            let authority = authority.clone();
            let attempted = attempted.clone();
            let calls = calls.clone();
            async move {
                futures::future::poll_fn(|cx| {
                    authority.poll_write(cx, &mut |cx| {
                        let mut writer = Box::pin(service.node.store.lock());
                        assert!(
                            writer.as_mut().poll(cx).is_pending(),
                            "handoff owns the policy writer"
                        );
                        calls.fetch_add(1, Ordering::SeqCst);
                        attempted.notify_one();
                        Poll::Pending
                    })
                })
                .await
            }
        });
        attempted.notified().await;
        // This must commit while the carrier is blocked, and wake that carrier
        // without another producer event or transport-ready notification.
        revoke_access(&service, &secret, &credential, target).await;
        let count = calls.load(Ordering::SeqCst);
        let error = waiting.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(calls.load(Ordering::SeqCst), count);
        let error = futures::future::poll_fn(|cx| {
            authority.poll_write(cx, &mut |_| panic!("denied response cannot revive"))
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        backend.finish.release();
        service.drain().await.unwrap();
    }
}

#[tokio::test]
async fn rpc_revocation_blocks_stream_body_and_end_at_the_carrier() {
    use hellas_rpc::services::work::{WorkClientImpl, WorkServer};
    for target in [AccessTarget::Credential, AccessTarget::Grant] {
        for (allowed, recovered) in [(0, false), (1, false), (0, true)] {
            async {
                let dir = tempfile::tempdir().unwrap();
                let (store, secret) = setup_with_credential(dir.path()).await;
                let backend = Backend::default();
                let (service, work, credential) =
                    service(dir.path(), store, backend.clone(), &secret).await;
                let (a, id) = start_job(&service, &work, &backend).await;
                backend.finish.release();
                service.drain().await.unwrap();
                let (service, work) = if recovered {
                    service.content.close().await;
                    drop(work);
                    drop(service);
                    let location = StoreLocation::for_test(dir.path());
                    let store = NodeStore::open(
                        &location,
                        network(),
                        Some(hellas_channel::test_support::software_enrollment(
                            2, [2; 32],
                        )),
                        UnixMillis(1000),
                    )
                    .await
                    .unwrap();
                    let service = GrantService::new(
                        store,
                        Arc::new(principal(2).1),
                        backend.clone(),
                        vec![],
                        hellas_channel::test_support::context(),
                        crate::test_support::content_store(dir.path()).await,
                    )
                    .unwrap();
                    let caller = service
                        .node()
                        .authenticate_session(
                            &credential,
                            crate::node::SessionKey::Node(&principal(1).1),
                        )
                        .await
                        .unwrap();
                    let work = service.for_caller(caller, common_node::EXECUTION_AUTHORIZATION);
                    let mut stream = work.stream(delivery_request(&a, id));
                    let Some(work_stream_event::Outcome::Refused(refusal)) =
                        stream.next().await.unwrap().unwrap().outcome
                    else {
                        panic!("recovered results have durable metadata but no RAM body");
                    };
                    assert!(refusal.grant.unwrap().terminal.is_some());
                    (service, work)
                } else {
                    (service, work)
                };
                let gate = Arc::new(CarrierGate {
                    remaining: AtomicUsize::new(allowed),
                    sent: AtomicUsize::new(0),
                    blocked: Notify::new(),
                    ready: Default::default(),
                });
                let (client, server) = transport_pair_with_server_gate(context(), gate.clone());
                let serving = tokio::spawn(async move {
                    let inbound = server.accept().await.unwrap().unwrap();
                    Dispatcher::<MuxTransport>::dispatch(&WorkServer(work), inbound).await
                });
                let reading = tokio::spawn(async move {
                    let rpc = WorkClientImpl::new(client);
                    let request = delivery_request(&a, id);
                    let mut stream = rpc.stream_result(request).await?;
                    while let Some(event) = stream.next().await {
                        event?;
                    }
                    stream.finish().map(|_| ())
                });
                gate.blocked.notified().await;
                assert_eq!(gate.sent.load(Ordering::SeqCst), allowed);
                revoke_access(&service, &secret, &credential, target).await;
                assert_err!(reading.await.unwrap(),
                    error if error.code == hellas_wire::WireCode::Internal);
                let _ = serving.await.unwrap();
                assert_eq!(
                    gate.sent.load(Ordering::SeqCst),
                    allowed,
                    "revocation cannot release another frame"
                );
            }
            .await;
        }
    }
}

#[tokio::test]
async fn sec_pay_sec_03_delivery_reservation_protects_light_tenants() {
    use crate::work_store::grant::delivery::DeliveryEntry::Work;
    let dir = tempfile::tempdir().unwrap();
    let (mut st, _, _, lasting, req) = expiring_access(dir.path(), AccessTarget::Credential).await;
    let now = UnixMillis(1000);
    let mut open = |s, lim| -> Vec<_> {
        let sub = hellas_channel::test_support::principal(s).0;
        let f = |_| {
            let d = Arc::new(Delivery::verify(&st, &lasting, &req, now).unwrap());
            st.register_delivery(sub, Work(Arc::downgrade(&d)), now)
                .ok()
                .map(|()| d)
        };
        (0..lim).map_while(f).collect()
    };
    let mut heavy: Vec<_> = (1..=3).map(|s| open(s, 300)).collect();
    let light: Vec<_> = (4..=34).map(|s| open(s, 300)).collect();
    assert!(heavy.iter().all(|h| h.len() == 256) && open(1, 1).is_empty());
    assert!(light.iter().all(|l| l.len() == 8));
    let (_n, _l) = (open(35, 1), open(36, 300));
    assert_eq!((_n.len(), _l.len(), open(37, 1).len()), (1, 7, 0));
    heavy.pop();
    assert_eq!(open(37, 300).len(), 8);
}
