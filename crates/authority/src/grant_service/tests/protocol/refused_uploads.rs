use super::*;
use hellas_auth::authority::{CredentialSecret, SessionProof};

struct Fixture {
    service: GrantService,
    work: crate::grant_service::GrantWork,
    request: AcceptWorkRequest,
    chunks: Vec<hellas_rpc::pb::content::UploadRequest>,
    secret: CredentialSecret,
    credential: CredentialSecret,
    backend: Backend,
    _connection: hellas_channel::work::admission::CancelOnFailure,
}
impl Fixture {
    async fn new(path: &std::path::Path) -> Self {
        let (store, secret) = setup_with_credential(path).await;
        let backend = Backend::default();
        let (service, _, credential) = service(path, store, backend.clone(), &secret).await;
        let work = Self::session(&service, &credential, Digest::hash(b"binding")).await;
        let (request, _) = request(&service, 1).await;
        let (request, chunks) =
            grant_upload_requests(&request, &principal(1).1, network(), [7; 32]);
        let connection = hellas_channel::work::admission::Cancellation::new();
        upload_grant_frames(&work, chunks.clone(), context(), connection.clone())
            .await
            .unwrap();
        Self {
            service,
            work,
            request,
            chunks,
            secret,
            credential,
            backend,
            _connection: hellas_channel::work::admission::CancelOnFailure(vec![connection]),
        }
    }
    async fn session(
        service: &GrantService,
        credential: &CredentialSecret,
        binding: Digest,
    ) -> crate::grant_service::GrantWork {
        let node = service.node();
        let store = node.writer().await.unwrap();
        let authority = store.state().authority();
        let original = Digest::hash(b"binding");
        let now = hellas_channel::test_support::now();
        let pending = authority.begin_authentication(original, now).unwrap();
        let proof: SessionProof = pending
            .challenge()
            .sign_daily(
                authority.authority(),
                original,
                credential.id(),
                &principal(1).1,
            )
            .unwrap();
        let session = pending
            .complete(authority, original, credential, &proof, now)
            .unwrap();
        service.for_session(session, binding, common_node::EXECUTION_AUTHORIZATION)
    }
    fn staged(&self) -> bool {
        let a = GrantJobAuthorizationV1::decode(&self.request.authorization).unwrap();
        self.service
            .inner
            .lock()
            .unwrap()
            .contents
            .get(&a.channel_id.0)
            .is_some_and(|(job, _, _)| matches!(job.scope().kind,
                hellas_store::content::ScopeKind::Work { job, .. } if job.id == grant_work_id(network(), &a)))
    }
}

#[derive(Clone, Copy, Debug)]
enum Denial {
    Policy,
    Paused,
    Generation,
    Grant,
    Credential,
    Malformed,
}

#[tokio::test]
async fn conclusive_accept_and_upload_refusals_release_the_authenticated_stage() {
    for upload in [false, true] {
        for denial in [
            Denial::Policy,
            Denial::Paused,
            Denial::Generation,
            Denial::Grant,
            Denial::Credential,
            Denial::Malformed,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut f = Fixture::new(dir.path()).await;
            assert!(f.staged());
            let expected = match denial {
                Denial::Policy | Denial::Paused => {
                    let node = f.service.node();
                    let mut store = node.writer().await.unwrap();
                    let mut def = store.state().grant(GrantId([1; 16])).unwrap().clone();
                    def.revision.0 += 1;
                    if matches!(denial, Denial::Policy) {
                        def.policies[0].revision.0 += 1;
                        store
                            .configure_resource(def.policies[0].clone(), UnixMillis(1000))
                            .await
                            .unwrap();
                    } else {
                        def.enabled = false;
                    }
                    store.define(def, UnixMillis(1000)).await.unwrap();
                    if matches!(denial, Denial::Policy) {
                        GrantRefusalCode::StaleRevision
                    } else {
                        GrantRefusalCode::Paused
                    }
                }
                Denial::Generation => {
                    f.service
                        .node()
                        .writer()
                        .await
                        .unwrap()
                        .bump_generation(GrantId([1; 16]), UnixMillis(1000))
                        .await
                        .unwrap();
                    GrantRefusalCode::StaleGeneration
                }
                Denial::Grant | Denial::Credential => {
                    revoke_access(
                        &f.service,
                        &f.secret,
                        &f.credential,
                        if matches!(denial, Denial::Grant) {
                            AccessTarget::Grant
                        } else {
                            AccessTarget::Credential
                        },
                    )
                    .await;
                    if matches!(denial, Denial::Grant) {
                        GrantRefusalCode::Revoked
                    } else {
                        GrantRefusalCode::Unauthorized
                    }
                }
                Denial::Malformed => {
                    if upload {
                        let Some(hellas_rpc::pb::content::upload_request::Part::Open(open)) =
                            &mut f.chunks[0].part
                        else {
                            unreachable!()
                        };
                        let opening = open.work.as_mut().unwrap();
                        opening.manifest = vec![0];
                        opening.binding_signature = principal(1)
                            .1
                            .sign_digest(hellas_channel::job::opening_digest(opening, &[7; 32]))
                            .unwrap()
                            .bytes()
                            .to_vec();
                    } else {
                        f.request.prepared_input = vec![0];
                    }
                    GrantRefusalCode::Malformed
                }
            };
            if upload {
                assert!(
                    upload_grant_frames(
                        &f.work,
                        f.chunks.clone(),
                        context(),
                        hellas_channel::work::admission::Cancellation::new(),
                    )
                    .await
                    .is_err(),
                    "{denial:?}"
                );
                async {
                    while f.staged() {
                        tokio::task::yield_now().await;
                    }
                }
                .await;
            }
            let response = f.work.accept(&f.request).await;
            let Some(accept_work_response::Outcome::Refused(refused)) = response.outcome else {
                panic!("{denial:?}");
            };
            assert_eq!(
                GrantRefusalCode::try_from(refused.grant.unwrap().code).unwrap(),
                expected,
                "{denial:?}, upload={upload}"
            );
            assert!(
                !f.staged(),
                "{denial:?}, upload={upload}: refused proposal kept its stage"
            );
            f.service.drain().await.unwrap();
        }
    }
}

#[tokio::test]
async fn quota_refusal_releases_staging_for_the_next_proposal_without_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let f = Fixture::new(dir.path()).await;
    f.service
        .node()
        .writer()
        .await
        .unwrap()
        .configure_machine(
            vec![Limit::new(Meter::Requests, Window::Total, 0)],
            4,
            UnixMillis(1000),
        )
        .await
        .unwrap();
    assert_eq!(
        refusal(f.work.accept(&f.request).await),
        GrantRefusalCode::Budget
    );
    assert!(!f.staged());
    {
        let node = f.service.node();
        let mut store = node.writer().await.unwrap();
        store
            .configure_machine(vec![], 4, UnixMillis(1000))
            .await
            .unwrap();
    }
    let (next, _) = request(&f.service, 2).await;
    accepted_id(accept_grant(&f.work, &next, &principal(1).1).await);
    f.backend.started.notified().await;
    assert_eq!(f.backend.calls.load(Ordering::SeqCst), 1);
    f.backend.finish.release();
    f.service.drain().await.unwrap();
}

#[tokio::test]
async fn unowned_refusals_preserve_the_original_stage() {
    let dir = tempfile::tempdir().unwrap();
    let f = Fixture::new(dir.path()).await;
    let mut bad = f.request.clone();
    bad.client_signature = principal(2)
        .1
        .sign_digest(Digest::hash(b"forged"))
        .unwrap()
        .bytes()
        .to_vec();
    assert_eq!(
        refusal(f.work.accept(&bad).await),
        GrantRefusalCode::Unauthorized
    );
    assert!(f.staged());
    let wrong = f.service.for_caller(
        crate::test_support::session(&f.service.node(), &f.secret).await,
        common_node::EXECUTION_AUTHORIZATION,
    );
    assert_eq!(
        refusal(wrong.accept(&f.request).await),
        GrantRefusalCode::Unauthorized
    );
    assert!(f.staged());
    let wrong_binding = Fixture::session(
        &f.service,
        &f.credential,
        Digest::hash(b"different transport"),
    )
    .await;
    assert_eq!(
        refusal(wrong_binding.accept(&f.request).await),
        GrantRefusalCode::Unauthorized
    );
    assert!(f.staged());
    let mut forged = f.chunks.clone();
    let Some(hellas_rpc::pb::content::upload_request::Part::Open(open)) = &mut forged[0].part
    else {
        unreachable!()
    };
    open.work.as_mut().unwrap().binding_signature = bad.client_signature.clone();
    assert!(
        upload_grant_frames(
            &f.work,
            forged,
            context(),
            hellas_channel::work::admission::Cancellation::new(),
        )
        .await
        .is_err()
    );
    assert!(
        f.staged(),
        "a forged opening cannot clear another authenticated proposal"
    );
    assert!(
        upload_grant_frames(
            &f.work,
            f.chunks.clone(),
            TransportContext {
                open_exporter: Some([8; 32]),
                ..context()
            },
            hellas_channel::work::admission::Cancellation::new(),
        )
        .await
        .is_err()
    );
    assert!(f.staged());
    let (other, _) = request(&f.service, 2).await;
    let (wire, chunks) = grant_upload_requests(&other, &principal(1).1, network(), [7; 32]);
    assert!(
        upload_grant_frames(
            &f.work,
            chunks,
            context(),
            hellas_channel::work::admission::Cancellation::new(),
        )
        .await
        .is_err()
    );
    assert!(
        f.staged(),
        "a different signed work ID cannot discard the original"
    );
    assert_eq!(
        refusal(f.work.accept(&wire).await),
        GrantRefusalCode::Malformed
    );
    assert!(f.staged());
    // A durable failure leaves the store unable to answer authority checks.
    f.service.node().close().await;
    f.service.inner.lock().unwrap().status =
        crate::grant_service::ServiceStatus::Failed(Arc::new(NodeStoreError::WriterPoisoned));
    assert_eq!(
        refusal(f.work.accept(&f.request).await),
        GrantRefusalCode::StorageUnavailable
    );
    assert!(f.staged(), "uncertain acceptance remains recoverable");
}

async fn pending_snapshot(f: &Fixture) -> (u64, bytes::Bytes, u64) {
    let a = GrantJobAuthorizationV1::decode(&f.request.authorization).unwrap();
    let job = f.service.inner.lock().unwrap().contents[&a.channel_id.0]
        .0
        .clone();
    let scope = job.scope().clone();
    let held = f.service.content.ram_pool().held();
    let bytes = hellas_channel::content::read(
        &hellas_store::content::LocalStore::Job(job),
        &scope,
        a.input_content,
        hellas_channel::content::MAX_CONTENT_BYTES as u64,
    )
    .await
    .unwrap();
    let hellas_store::content::ScopeKind::Work { reservation, .. } = scope.kind else {
        unreachable!()
    };
    (reservation, bytes, held)
}

#[tokio::test]
async fn a_failed_precheck_commit_preserves_the_completed_stage_and_its_reservation() {
    check_failed_precheck(true).await;
    check_failed_precheck(false).await;
}

async fn check_failed_precheck(upload: bool) {
    use hellas_channel::work_store::StorageError;
    let dir = tempfile::tempdir().unwrap();
    let f = Fixture::new(dir.path()).await;
    let before = pending_snapshot(&f).await;
    let node = f.service.node();
    let (rows, stored_time) = {
        let store = node.writer().await.unwrap();
        (store.commit_count(), store.state().now())
    };
    node.writer().await.unwrap().refuse_writes().await;
    // The precheck commits the clock only when wall time advances.
    commonware_runtime::Clock::sleep_until(
        &hellas_channel::test_support::context(),
        std::time::SystemTime::from(stored_time) + std::time::Duration::from_millis(1),
    )
    .await;
    if upload {
        assert!(
            upload_grant_frames(
                &f.work,
                f.chunks.clone(),
                context(),
                hellas_channel::work::admission::Cancellation::new(),
            )
            .await
            .is_err()
        );
    } else {
        assert_eq!(
            refusal(f.work.accept(&f.request).await),
            GrantRefusalCode::StorageUnavailable
        );
    }
    // Neither the same proposal nor a new admission may reuse this writer.
    assert_eq!(
        refusal(f.work.accept(&f.request).await),
        GrantRefusalCode::StorageUnavailable
    );
    let first = f.service.administer(async |_, _| Ok(())).await.unwrap_err();
    let NodeStoreError::Completion(first) = first else {
        panic!("lost the failed write");
    };
    assert!(matches!(
        *first,
        NodeStoreError::Storage(StorageError::Sqlx(_))
    ));
    assert_eq!(pending_snapshot(&f).await, before);
    drop(before);
    {
        let store = node.store.lock().await.unwrap();
        assert_eq!(store.commit_count(), rows);
        assert!(matches!(
            store.check_authority(),
            Err(NodeStoreError::Storage(StorageError::Poisoned))
        ));
    }
    assert!(matches!(
        f.service.drain().await,
        Err(NodeStoreError::Completion(error)) if Arc::ptr_eq(&first, &error)
    ));
    assert!(!f.staged());
    assert_eq!(f.service.content.ram_pool().held(), 0);
}

#[tokio::test]
async fn a_valid_foreign_carrier_cannot_discard_a_completed_stage_with_a_malformed_opening() {
    let dir = tempfile::tempdir().unwrap();
    let f = Fixture::new(dir.path()).await;
    let before = pending_snapshot(&f).await;
    let mut frames = f.chunks.clone();
    let Some(hellas_rpc::pb::content::upload_request::Part::Open(open)) = &mut frames[0].part
    else {
        unreachable!()
    };
    let opening = open.work.as_mut().unwrap();
    opening.manifest = vec![0];
    opening.binding_signature = principal(1)
        .1
        .sign_digest(hellas_channel::job::opening_digest(opening, &[8; 32]))
        .unwrap()
        .bytes()
        .to_vec();
    assert!(
        upload_grant_frames(
            &f.work,
            frames,
            TransportContext {
                open_exporter: Some([8; 32]),
                ..context()
            },
            hellas_channel::work::admission::Cancellation::new(),
        )
        .await
        .is_err()
    );
    assert!(f.staged());
    assert_eq!(pending_snapshot(&f).await, before);
}
