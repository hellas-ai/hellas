//! Grant session execution through public SDK APIs, without an HTTP listener.
use hellas_auth::authority::{GrantId, UnixMillis};
use hellas_authority::grant_service::GrantService;
use hellas_authority::model::grant::budget::{Limit, Meter, Window};
use hellas_authority::model::grant::records::{GrantDef, Offer, SignedOffer};
use hellas_authority::test_support::{common_node, definition};
use hellas_chain::genesis::{Chain, ChainProfile};
use hellas_channel::test_support::backend::{Backend, Completion, Reply};
use hellas_channel::test_support::{network, principal, software_enrollment};
use hellas_client::ProviderTrustAnchor;
use hellas_client::grant::profile::ClientProfile;
use hellas_client::grant::{AccessOptions, GrantSessionOptions, GrantTransport, UnpinnedOffer};
use hellas_private::StoreLocation;
use hellas_rpc::Assurance;
use hellas_sdk::engine::{Stored, open_grant};
use hellas_sdk::node::{Node, NodeConfig, OperationId, Target};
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
        &secret,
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
    // The provider serves on the real clock. Sign only after opening its journal.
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
    let target = UnpinnedOffer::decode(&offer.encode().unwrap(), now)
        .unwrap()
        .pin(&ProviderTrustAnchor::new(
            provider.content_id(),
            Assurance::ProducerSigned,
            Default::default(),
            hellas_sdk::identity::assertion_counters(root),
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
        journal_root: StoreLocation::for_test(&root.join("client")),
        // The admission window includes the attempt journal flush.
        control_timeout: AccessOptions::default().control_timeout,
        context: Arc::new(hellas_channel::test_support::context()),
    };
    (service, options)
}

#[tokio::test]
async fn granted_compute_executes_through_the_native_facade() {
    let root = tempfile::tempdir().unwrap();
    let mut grant = definition(GrantId([1; 16]), principal(1).0);
    grant.policies = vec![hellas_authority::test_support::compute::Compute.policy()];
    let backend = Backend {
        finish: Completion::Immediate,
        ..Backend::default()
    };
    let calls = backend.calls.clone();
    let (service, mut options) = local_grant(root.path(), &grant, backend).await;
    let home = StoreLocation::for_test(&root.path().join("home"));
    let identity = hellas_sdk::identity::create_for_test(&home.join("identity"), principal(1).1);
    let config = NodeConfig::from_identity(
        &identity,
        Some(&hellas_channel::test_support::passkey(1)),
        &home,
        &ChainProfile::known(Chain::Devnet),
        hellas_channel::test_support::context(),
    );
    let node = Node::open(config.unwrap()).await.unwrap();
    options.journal_root = home
        .child(hellas_client::grant::data_root(&home, &principal(1).0).unwrap())
        .child("channels");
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
    let transport = GrantTransport::Local(service.clone().into());
    let target = Target::grant_from_parts(grant.policies[0].clone(), options, transport);
    let id = OperationId::generate().unwrap();
    let mut operation = node.submit(id, target, job).await.unwrap();
    let result = operation.result().await.unwrap();
    assert_eq!(result.output.artifacts[0].bytes.as_bytes(), &[0]);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let facts = node.operation(id).await.unwrap().unwrap();
    assert_eq!(facts.terminal, hellas_sdk::engine::Terminal::Verified);
    node.shutdown().await.unwrap();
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
        reply: Reply::text("fixture output", 1),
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
    let terms = hellas_sdk::engine::ExecutionTerms::Grant {
        resource: grant.policies[0].resource,
    };
    let job = hellas_sdk::job::Job::from_input(0, input.clone()).unwrap();
    let select = async |name| {
        let file = root.path().join(name);
        let resource = grant.policies[0].resource;
        Stored::selected(&options, resource, &job, &file)
            .await
            .unwrap()
    };
    let path = select("attempt").await;
    let mut attempt = path.open().await.unwrap();
    let mut session = open_grant(
        options.clone(),
        GrantTransport::Local(service.clone().into()),
        &mut attempt,
    )
    .await
    .unwrap();
    finish.release();
    let result = super::execute(
        hellas_sdk::engine::Session::Grant(&mut session),
        input.clone(),
        terms,
        &principal(1).1,
        Default::default(),
        Some(&mut attempt),
    )
    .await
    .unwrap();
    let Some(hellas_sdk::engine::ExecutionResult::Grant(result)) = result.live else {
        panic!("grant result")
    };
    hellas_auth::signature::verify_digest_signature(
        &result.provider_key,
        &result.acceptance_signature,
        result.work_id,
    )
    .unwrap();
    hellas_auth::signature::verify_digest_signature(
        &result.provider_key,
        &result.result_signature,
        result
            .result
            .digest(network(), session.store().channel().id.0),
    )
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(result.events.len(), 2);
    assert!(attempt.inspect().await.unwrap().result_available);
    // Restart after receipt commit but before the caller acknowledges delivery.
    drop(attempt);
    let mut attempt = path.reopen().await.unwrap();
    assert!(attempt.replay(None).await.unwrap().is_some());
    assert!(!attempt.inspect().await.unwrap().reported);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    attempt.reported().await.unwrap();
    assert!(attempt.inspect().await.unwrap().reported);
    assert!(
        super::execute(
            hellas_sdk::engine::Session::Grant(&mut session),
            input.clone(),
            terms,
            &principal(1).1,
            Default::default(),
            Some(&mut attempt)
        )
        .await
        .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    drop(attempt);
    let mut reopened = path.open().await.unwrap();
    assert!(reopened.inspect().await.unwrap().reported);
    assert!(reopened.replay(None).await.unwrap().is_some());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // Simulate losing the process after attempt intent was persisted, but
    // before the corresponding proposal was appended to the grant journal.
    use hellas_channel::model::work::PrivateRecord as _;
    let mut orphan = path.record().await.unwrap();
    let mut authorization = hellas_channel::model::grant::GrantJobAuthorizationV1::decode(
        orphan.authorization.as_deref().unwrap(),
    )
    .unwrap();
    authorization.proposal_nonce = 1000;
    let orphan_work = hellas_channel::model::grant::grant_work_id(network(), &authorization);
    orphan.authorization = Some(authorization.encode());
    orphan.work = Some(orphan_work.as_bytes().into());
    let orphan_path = select("orphan").await;
    orphan_path.seed(&orphan).await;
    let mut orphan_attempt = orphan_path.reopen().await.unwrap();
    assert!(matches!(
        super::execute(
            hellas_sdk::engine::Session::Grant(&mut session),
            input.clone(),
            terms,
            &principal(1).1,
            Default::default(),
            Some(&mut orphan_attempt)
        )
        .await,
        Err(hellas_sdk::engine::ExecutionError::RecoveryRequired)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // A durable refusal tombstone also remains terminal after reopening.
    orphan.disposition = Some(0);
    let rejected_path = select("rejected").await;
    rejected_path.seed(&orphan).await;
    let mut rejected_attempt = rejected_path.reopen().await.unwrap();
    assert_eq!(
        rejected_attempt.inspect().await.unwrap().acceptance,
        hellas_sdk::engine::Acceptance::Rejected
    );
    assert_eq!(
        rejected_attempt.inspect().await.unwrap().terminal,
        hellas_sdk::engine::Terminal::Rejected
    );
    assert!(matches!(
        super::execute(
            hellas_sdk::engine::Session::Grant(&mut session),
            input.clone(),
            terms,
            &principal(1).1,
            Default::default(),
            Some(&mut rejected_attempt)
        )
        .await,
        Err(hellas_sdk::engine::ExecutionError::RecoveryRequired)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    path.damage_result().await;
    assert!(reopened.replay(None).await.is_err());
    reopened.purge_result().await.unwrap();
    let facts = reopened.inspect().await.unwrap();
    assert!(facts.reported);
    assert!(!facts.result_available);
    assert_eq!(facts.terminal, hellas_sdk::engine::Terminal::Verified);
    let mut second = select("second").await.open().await.unwrap();
    second
        .bind_target(hellas_sdk::engine::ExecutionTarget {
            network: network(),
            provider: session.provider().unwrap(),
        })
        .await
        .unwrap();
    finish.release();
    super::execute(
        hellas_sdk::engine::Session::Grant(&mut session),
        input.clone(),
        terms,
        &principal(1).1,
        Default::default(),
        Some(&mut second),
    )
    .await
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let mut third = select("third").await.open().await.unwrap();
    third
        .bind_target(hellas_sdk::engine::ExecutionTarget {
            network: network(),
            provider: session.provider().unwrap(),
        })
        .await
        .unwrap();
    // Disconnect only after this invocation starts. Acceptance alone can precede
    // dispatch, in which case dropping the request can prevent execution.
    let first_output = Arc::new(tokio::sync::Notify::new());
    {
        let notified = first_output.clone();
        let signer = principal(1).1;
        let operation = super::execute(
            hellas_sdk::engine::Session::Grant(&mut session),
            input.clone(),
            terms,
            &signer,
            hellas_sdk::engine::ExecutionObservers {
                progress: Some(Arc::new(move |_| {
                    notified.notify_one();
                    Ok(())
                })),
                ..Default::default()
            },
            Some(&mut third),
        );
        tokio::pin!(operation);
        tokio::select! {
            result = &mut operation => panic!("held grant ended before cancellation: {:?}", result.err()),
            () = first_output.notified() => (),
        }
    }
    let facts = hellas_sdk::engine::Session::Grant(&mut session)
        .recover(&mut third)
        .await
        .unwrap();
    assert_eq!(facts.acceptance, hellas_sdk::engine::Acceptance::Accepted);
    assert_eq!(facts.terminal, hellas_sdk::engine::Terminal::Unknown);
    assert!(!facts.result_available);
    assert!(
        super::execute(
            hellas_sdk::engine::Session::Grant(&mut session),
            input.clone(),
            terms,
            &principal(1).1,
            Default::default(),
            Some(&mut third)
        )
        .await
        .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    finish.release();
    session.shutdown().await.unwrap();
    drop(session);
    let (unresolved, _) = orphan_attempt.inspect_grant(&options).await.unwrap();
    assert_eq!(
        unresolved.acceptance,
        hellas_sdk::engine::Acceptance::Unknown
    );
    assert_eq!(unresolved.terminal, hellas_sdk::engine::Terminal::Unknown);
    // Simulate a crash after the signed terminal was journaled but before
    // application completion metadata was committed.
    let before_inspection = select("second").await.record().await.unwrap();
    select("second").await.seed(&before_inspection).await;
    let (facts, _) = second.inspect_grant(&options).await.unwrap();
    let after_inspection = select("second").await.record().await;
    assert_eq!(after_inspection, Some(before_inspection));
    assert_eq!(facts.acceptance, hellas_sdk::engine::Acceptance::Accepted);
    assert_eq!(facts.terminal, hellas_sdk::engine::Terminal::Verified);
    assert!(!facts.result_available);
    let (pending, _) = third.inspect_grant(&options).await.unwrap();
    assert_eq!(pending.acceptance, hellas_sdk::engine::Acceptance::Accepted);
    assert_eq!(pending.terminal, hellas_sdk::engine::Terminal::Unknown);
    assert!(!pending.result_available);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let mut recovered_session = open_grant(
        options.clone(),
        GrantTransport::Local(service.clone().into()),
        &mut third,
    )
    .await
    .unwrap();
    let recovered = hellas_sdk::engine::Session::Grant(&mut recovered_session)
        .recover(&mut third)
        .await
        .unwrap();
    assert_eq!(
        recovered.acceptance,
        hellas_sdk::engine::Acceptance::Accepted
    );
    assert!(!recovered.result_available);
    assert!(
        super::execute(
            hellas_sdk::engine::Session::Grant(&mut recovered_session),
            input,
            terms,
            &principal(1).1,
            Default::default(),
            Some(&mut third)
        )
        .await
        .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    recovered_session.shutdown().await.unwrap();
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn attempt_identity_and_exclusive_lock_are_enforced() {
    use hellas_sdk::job::Job;
    let root = tempfile::tempdir().unwrap();
    let child = std::env::var_os("HELLAS_ATTEMPT_LOCK_TEST_PATH").map(std::path::PathBuf::from);
    let home = child.clone().unwrap_or_else(|| root.path().join("home"));
    let grant = definition(GrantId([1; 16]), principal(1).0);
    let (_service, mut options) = local_grant(root.path(), &grant, Backend::default()).await;
    options.journal_root = StoreLocation::for_test(&home.join("client"));
    let input = hellas_sdk::job::JobInput::Fetch {
        target: hellas_rpc::fetch::FetchTarget::Generic,
        contract: hellas_rpc::FetchContract::http().unwrap(),
        service: "openai".into(),
        method: "responses".into(),
        request: super::BODY.to_vec(),
        assurance: Assurance::ProducerSigned,
    };
    let resource = hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"resource"));
    let job = Job::from_input(0, input.clone()).unwrap();
    let file = home.join("attempt");
    let select = async |job: &Job, resource| Stored::selected(&options, resource, job, &file).await;
    if child.is_some() {
        let held = select(&job, resource).await.unwrap();
        assert!(held.open().await.is_err());
        return;
    }
    let missing = Stored::grant(&options, resource, &job, [1; 16]).unwrap();
    assert!(missing.reopen().await.is_err());
    assert!(!home.exists());
    let stored = select(&job, resource).await.unwrap();
    let mut attempt = stored.open().await.unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "grant::attempt_identity_and_exclusive_lock_are_enforced",
        ])
        .env("HELLAS_ATTEMPT_LOCK_TEST_PATH", &home)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    attempt
        .bind_target(hellas_sdk::engine::ExecutionTarget {
            network: network(),
            provider: hellas_client::ProviderAddress::of(&software_enrollment(
                2,
                *iroh::SecretKey::from_bytes(&[2; 32]).public().as_bytes(),
            ))
            .unwrap(),
        })
        .await
        .unwrap();
    assert!(stored.open().await.is_err());
    drop(attempt);
    let mut changed = input;
    if let hellas_sdk::job::JobInput::Fetch { request, .. } = &mut changed {
        let body = String::from_utf8_lossy(request);
        *request = body.replace(":4096}", ":4095}").into_bytes();
    }
    let changed = Job::from_input(0, changed).unwrap();
    assert!(select(&changed, resource).await.is_err());
    let other = hellas_auth::authority::ResourceId(hellas_auth::Digest::hash(b"other"));
    assert!(select(&job, other).await.is_err());
    // A malformed selector must not reserve another attempt.
    assert_eq!(std::fs::read_to_string(&file).unwrap().len(), 32);
    std::fs::write(&file, b"invalid operation ID").unwrap();
    assert!(select(&job, resource).await.is_err());
}
