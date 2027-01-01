mod protocol;
use super::*;

use crate::test_support::{self as common, lease};
use hellas_channel::test_support::assert_err;
use hellas_storage::Transaction as _;

use hellas_channel::test_support::backend::{Backend, Reply};
async fn start(directory: &std::path::Path, backend: Backend) -> (GrantService, ChannelId, Digest) {
    let (store, secret) = common::setup_with_credential(directory).await;
    let (mut authorization, _, input) = common::proposal(&store, 1);
    let service = GrantService::new(
        store,
        Arc::new(common::principal(2).1),
        backend,
        vec![],
        hellas_channel::test_support::context(),
        crate::test_support::content_store(directory).await,
    )
    .unwrap();
    let (work_service, _) = common::common_node::execution(
        &service,
        &secret,
        &common::principal(1).1,
        authorization.grant_id,
    )
    .await;
    let signature = common::live(&mut authorization, &common::principal(1).1);
    let id = grant_work_id(common::network(), &authorization);
    let response = crate::test_support::accept_grant(
        &work_service,
        &AcceptWorkRequest {
            route: Some(WorkRoute::grant(authorization.channel_id.0)),
            authorization: authorization.encode(),
            client_signature: signature.bytes().to_vec(),
            prepared_input: input.canonical_bytes().unwrap(),
        },
        &common::principal(1).1,
    )
    .await;
    assert!(matches!(
        response.outcome,
        Some(accept_work_response::Outcome::Accepted(_))
    ));
    (service, authorization.channel_id, id)
}

#[tokio::test]
async fn backend_panic_finishes_the_job_and_does_not_strand_shutdown() {
    let directory = tempfile::tempdir().unwrap();
    let backend = Backend {
        reply: Reply::Failure { panic: true },
        ..Backend::default()
    };
    let (service, channel, id) = start(directory.path(), backend.clone()).await;
    backend.started.notified().await;
    backend.finish.release();
    service.drain().await.unwrap();
    assert_eq!(backend.slots.available_permits(), 1);
    service
        .administer(async |store, _| {
            let terminal = store
                .state()
                .channel(channel)
                .unwrap()
                .job_book()
                .terminal_by_id(id)
                .unwrap();
            assert_eq!(terminal.outcome.outcome, GrantOutcome::Failed);
            Ok(())
        })
        .await
        .unwrap();
    drop(service);
    let reopened = NodeStore::open(
        lease(directory.path()),
        common::network(),
        Some(hellas_channel::test_support::software_enrollment(
            2, [2; 32],
        )),
        UnixMillis(1000),
    )
    .await
    .unwrap();
    assert_eq!(
        reopened
            .state()
            .channel(channel)
            .unwrap()
            .job_book()
            .terminal_by_id(id)
            .unwrap()
            .outcome
            .outcome,
        GrantOutcome::Failed
    );
}

/// The provider stays in service. Whoever needs its state next finds the job
/// ended the way opening again after a crash would end it.
#[tokio::test]
async fn a_job_whose_ending_cannot_be_saved_is_ended_once_saving_works() {
    let directory = tempfile::tempdir().unwrap();
    let home = hellas_private::StoreLocation::for_test(directory.path());
    let database = hellas_storage::home::HomeDatabase::at(&home);
    let change = async |sql: &'static str| {
        let mut tx = database.write().await.unwrap();
        #[expect(clippy::disallowed_methods, reason = "no checked query adds a trigger")]
        let change = sqlx::query(sql);
        change.execute(tx.connection()).await.unwrap();
        tx.commit().await.unwrap();
    };
    let backend = Backend {
        reply: Reply::Failure { panic: false },
        ..Backend::default()
    };
    let (service, channel, id) = start(directory.path(), backend.clone()).await;
    backend.started.notified().await;
    change(
        "CREATE TRIGGER full BEFORE UPDATE ON provider_job
        BEGIN SELECT RAISE(ABORT, 'disk full'); END",
    )
    .await;
    backend.finish.release();
    service.drain().await.unwrap();
    change("DROP TRIGGER full").await;
    service
        .administer(async |store, _| {
            assert_eq!(store.state().ledger().holds().count(), 0);
            let book = store.state().channel(channel).unwrap().job_book();
            assert_eq!(
                book.terminal_by_id(id).unwrap().outcome.outcome,
                GrantOutcome::Indeterminate
            );
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn a_failed_provider_waits_for_physical_completion_before_returning_the_error() {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Failure {
        RuntimePanic,
        StorePanic,
    }
    for failure_kind in [Failure::RuntimePanic, Failure::StorePanic] {
        let directory = tempfile::tempdir().unwrap();
        let backend = Backend {
            reply: Reply::Failure { panic: false },
            ..Backend::default()
        };
        let (service, _, _) = start(directory.path(), backend.clone()).await;
        backend.started.notified().await;
        if failure_kind == Failure::RuntimePanic {
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _held = service.inner.lock().unwrap();
                panic!("writer fixture panic");
            }));
            panic.unwrap_err();
        } else {
            let panic = std::panic::AssertUnwindSafe(async {
                let _held = service.node.store.lock().await.unwrap();
                panic!("store fixture panic");
            })
            .catch_unwind()
            .await;
            panic.unwrap_err();
            assert_err!(
                service.administer(async |_, _| Ok(())).await,
                NodeStoreError::WriterPoisoned
            );
            assert_err!(
                service
                    .node()
                    .begin_authentication(Digest::hash(b"failed writer"))
                    .await,
                NodeStoreError::WriterPoisoned
            );
        }
        let mut draining = std::pin::pin!(service.drain());
        assert!(futures::poll!(&mut draining).is_pending());
        assert_eq!(backend.slots.available_permits(), 0);
        backend.finish.release();
        let NodeStoreError::Completion(source) = draining.await.unwrap_err() else {
            panic!("shutdown lost its durable failure");
        };
        assert!(matches!(source.as_ref(), NodeStoreError::WriterPoisoned));
        assert_eq!(backend.slots.available_permits(), 1);
    }
}

#[tokio::test]
async fn cancelled_shutdown_keeps_ownership_for_the_next_drain() {
    let directory = tempfile::tempdir().unwrap();
    let backend = Backend {
        reply: Reply::Failure { panic: false },
        ..Backend::default()
    };
    let (service, _, _) = start(directory.path(), backend.clone()).await;
    backend.started.notified().await;
    let writer = service.node.store.lock().await.unwrap();
    {
        let mut blocked = std::pin::pin!(service.drain());
        assert!(futures::poll!(&mut blocked).is_pending());
    }
    assert_eq!(backend.slots.available_permits(), 0);
    drop(writer);
    {
        let mut first = std::pin::pin!(service.drain());
        assert!(futures::poll!(&mut first).is_pending());
    }
    let mut second = std::pin::pin!(service.drain());
    assert!(futures::poll!(&mut second).is_pending());
    assert_eq!(backend.slots.available_permits(), 0);
    backend.finish.release();
    second.await.unwrap();
    assert_eq!(backend.slots.available_permits(), 1);
}
