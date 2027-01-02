//! Grant session execution through public SDK APIs, without an HTTP listener.
use hellas_auth::authority::{GrantId, UnixMillis};
use hellas_authority::grant_service::GrantService;
use hellas_authority::model::grant::budget::{Limit, Meter, Window};
use hellas_authority::model::grant::records::{GrantDef, Offer, SignedOffer};
use hellas_authority::test_support::{common_node, definition};
use hellas_channel::test_support::backend::{Backend, Completion, Reply};
use hellas_channel::test_support::{network, principal, software_enrollment};
use hellas_client::ProviderTrustAnchor;
use hellas_private::StoreLocation;
use hellas_rpc::Assurance;
use hellas_sdk::grant_client::{AccessOptions, GrantSessionOptions, GrantTransport, UnpinnedOffer};
use hellas_sdk::node_control::profile::ClientProfile;
use std::path::Path;
use std::sync::{Arc, atomic::Ordering};
use tokio::sync::Semaphore;

async fn local_grant(
    root: &Path,
    grant: &GrantDef,
    backend: Backend,
) -> (GrantService, GrantSessionOptions) {
    let provider = software_enrollment(
        2,
        *iroh::SecretKey::from_bytes(&[2; 32]).public().as_bytes(),
    );
    let (mut store, secret) = common_node::bootstrap_node_with_credential(
        &root.join("provider"),
        network(),
        Some(provider.clone()),
        UnixMillis(1000),
    )
    .await
    .unwrap();
    common_node::provision(
        &mut store,
        (4, vec![Limit::new(Meter::Requests, Window::Total, 4)]),
        vec![(
            grant.clone(),
            vec![Limit::new(Meter::Requests, Window::Total, 3)],
            2,
        )],
    )
    .await;
    let service = GrantService::new(
        store,
        Arc::new(principal(2).1),
        backend,
        vec![],
        hellas_channel::test_support::context(),
        hellas_authority::test_support::content_store(root).await,
    )
    .unwrap();
    let credential =
        common_node::execution_credential(&service.node(), &secret, principal(1).0, grant.id).await;
    let caller = hellas_authority::test_support::session(&service.node(), &secret).await;
    // The provider serves on the real clock. Sign only after opening its store.
    let now = hellas_channel::test_support::now();
    let offer = SignedOffer::sign(
        Offer {
            network: network(),
            provider: provider.clone(),
            grant: grant.clone(),
            generation: 0,
            sequence: 1,
            valid_until: UnixMillis(now.0 + 1_000_000),
            addresses: vec![],
        },
        &principal(2).1,
    )
    .unwrap();
    let database =
        hellas_storage::home::HomeDatabase::at(&StoreLocation::for_test(&root.join("client")));
    let target = UnpinnedOffer::decode(&offer.encode().unwrap(), now)
        .unwrap()
        .pin(&ProviderTrustAnchor::new(
            provider.content_id(),
            Assurance::ProducerSigned,
            Default::default(),
            database.clone(),
        ))
        .unwrap();
    let options = GrantSessionOptions {
        target,
        principal: principal(1).0,
        signer: Arc::new(principal(1).1),
        application: Arc::new(ClientProfile {
            authority: caller.authority(),
            authorization: common_node::EXECUTION_AUTHORIZATION,
            credential,
            local: None,
        }),
        database,
        // The admission window includes the proposal commit.
        control_timeout: AccessOptions::default().control_timeout,
        context: Arc::new(hellas_channel::test_support::context()),
    };
    (service, options)
}

#[tokio::test]
async fn cancelled_compute_can_run_again_under_the_same_number() {
    use hellas_sdk::execution::{ExecutionError, RequestStopped, stop_on};
    let root = tempfile::tempdir().unwrap();
    let mut grant = definition(GrantId([1; 16]), principal(1).0);
    grant.policies = vec![hellas_authority::test_support::compute::Compute.policy()];
    let backend = Backend {
        stop_on_cancel: true,
        ..Backend::default()
    };
    let started = backend.started.clone();
    let cancelled = backend.cancelled.clone();
    let finish = backend.finish.clone();
    let calls = backend.calls.clone();
    let (service, options) = local_grant(root.path(), &grant, backend).await;
    let environment = hellas_channel::test_support::channel::environment();
    let content = super::source_content([environment.canonical_bytes().unwrap()]).await;
    let input = hellas_sdk::job::JobInput::Compute {
        evaluator: hellas_channel::test_support::channel::evaluator(),
        environment,
        plan: hellas_channel::test_support::channel::plan(),
        inputs: vec![],
        content: content.into(),
    };
    let job = hellas_sdk::job::Job::from_input(0, input).unwrap();
    let target = hellas_sdk::Backend::grant(
        grant.policies[0].clone(),
        options,
        GrantTransport::Local(service.clone().into()),
    );
    let context = hellas_channel::test_support::context();
    let signer = &principal(1).1;
    let stop = target.executor().run(
        &context,
        &job,
        signer,
        None,
        stop_on(async move { started.notified().await }),
        Default::default(),
        Box::new(|_| panic!("cancelled job delivered an answer")),
    );
    let (stopped, ()) = tokio::join!(stop, async {
        cancelled.notified().await;
        finish.release();
    });
    assert!(matches!(
        stopped,
        Err(ExecutionError::Stopped(RequestStopped::Disconnected))
    ));
    finish.release();
    let result = super::execute(target.executor(), &job, Default::default())
        .await
        .unwrap();
    assert_eq!(result.output.artifacts[0].bytes.as_bytes(), &[0]);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn local_grant_session_executes_without_http() {
    let root = tempfile::tempdir().unwrap();
    let grant = definition(GrantId([1; 16]), principal(1).0);
    let finish = Completion::Permits(Arc::new(Semaphore::new(0)));
    let backend = Backend {
        slots: Arc::new(Semaphore::new(2)),
        finish: finish.clone(),
        reply: Reply::usage(200),
        ..Backend::default()
    };
    let calls = backend.calls.clone();
    let (service, options) = local_grant(root.path(), &grant, backend).await;
    let request = hellas_authority::test_support::http_body(
        grant.policies[0].http().unwrap(),
        br#"{"model":"fixture","input":"fixture","max_tokens":8}"#,
    );
    let input = hellas_sdk::job::JobInput::Fetch {
        target: hellas_rpc::fetch::FetchTarget::Resource {
            resource: grant.policies[0].resource,
            operation: 0,
        },
        contract: hellas_rpc::FetchContract::http().unwrap(),
        service: "http".into(),
        method: "fetch".into(),
        request: serde_json::to_vec(&request).unwrap(),
        assurance: Assurance::ProducerSigned,
    };
    let job = hellas_sdk::job::Job::from_input(0, input).unwrap();
    let target = hellas_sdk::Backend::grant(
        grant.policies[0].clone(),
        options,
        GrantTransport::Local(service.clone().into()),
    );
    let run = |n, observers| {
        let mut executor = target.executor();
        executor.attempt = std::num::NonZeroU32::new(n).unwrap();
        super::execute(executor, &job, observers)
    };
    finish.release();
    let result = run(1, Default::default()).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!result.transcript.is_empty());
    // Drop the connection as the provider saves the terminal decision.
    // Fetch needs the lost events to determine the charge.
    let first_output = Arc::new(tokio::sync::Notify::new());
    {
        let notified = first_output.clone();
        let operation = run(
            2,
            hellas_sdk::execution::ExecutionObservers {
                progress: Some(Arc::new(move |_| {
                    notified.notify_one();
                    Ok(())
                })),
                ..Default::default()
            },
        );
        tokio::pin!(operation);
        tokio::select! {
            result = &mut operation => panic!("held grant ended before disconnect: {:?}", result.err()),
            () = first_output.notified() => (),
        }
        assert!(matches!(
            run(2, Default::default()).await,
            Err(hellas_sdk::execution::ExecutionError::Running)
        ));
        let (saving, release) =
            hellas_authority::test_support::pause_next_commit(&service.node()).await;
        finish.release();
        saving.await.unwrap();
        drop(release);
    }
    assert!(matches!(
        run(2, Default::default()).await,
        Err(hellas_sdk::execution::ExecutionError::Unclear)
    ));
    service.shutdown().await.unwrap();
    assert!(matches!(
        run(2, Default::default()).await,
        Err(hellas_sdk::execution::ExecutionError::Unclear)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
