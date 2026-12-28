//! An operation ID never authenticates the job, buyer, provider or grant.
use super::*;
use hellas_client::grant::GrantTransport;
use hellas_sdk::engine::{self, Session};

fn identity<T>(result: Result<T, ExecutionError>) {
    assert!(matches!(
        result,
        Err(ExecutionError::Identity | ExecutionError::Purchase(PurchaseError::Identity))
    ));
}

fn identity_error<T>(result: Result<T, Error>) {
    match result {
        Err(Error::Execution(error)) => identity::<T>(Err(*error)),
        Err(Error::Identity(_)) => {}
        Err(error) => panic!("{error:?}"),
        Ok(_) => panic!("accepted"),
    }
}

#[tokio::test]
async fn a_bad_first_open_cannot_reserve_or_fund_another_job() {
    let dir = tempfile::tempdir().unwrap();
    let buyer = Buyer::new(dir.path()).await;
    let (a, b) = (job("a"), job("b"));
    let provider = live::address();
    let id = buyer.select(provider, &a, ContinueOrStart).await.unwrap();
    let client = buyer.chain().client();
    let path = buyer.path(provider, &a, id);
    // Another principal may use the same ID. Holding either never blocks the other.
    let other = grant_fixture::principal(1).0;
    let other = Stored::paid(&buyer.chain(), provider, other, &a, id.to_bytes());
    let held = (path.reopen().await.unwrap(), other.open().await.unwrap());
    drop(held);
    let mut different = provider;
    different.enrollment = hellas_rpc::ContentId::hash(b"elsewhere");
    for (provider, job) in [(different, &a), (provider, &b)] {
        let target = Target::Paid(paid_target(&buyer.node, buyer.chain(), provider).await);
        identity_error(buyer.node.submit(id, target, job.clone()).await);
    }
    assert!(!client.join("owners").exists() && !client.join("content").exists());
    for path in [&path, &other] {
        let held = path.reopen().await.unwrap();
        assert!(!held.inspect().await.unwrap().target_bound);
    }
}

#[tokio::test]
async fn replay_checks_owner_home_and_saved_requirements_before_reporting() {
    let dir = tempfile::tempdir().unwrap();
    let buyer = Buyer::new(dir.path()).await;
    let job = job(CANARIES[0]);
    let provider = live::address();
    let id = buyer.select(provider, &job, ContinueOrStart).await.unwrap();
    let seller = Box::pin(live::Seller::start(&buyer)).await;
    let mut client = Box::pin(seller.connect(&buyer)).await;
    let mut attempt = buyer.path(provider, &job, id).reopen().await.unwrap();
    let sent = client.submit_unreported(&job, &mut attempt).await;
    let wrong = grant_fixture::principal(3).1.public_key();
    identity(attempt.replay(Some(wrong)).await);
    drop(attempt);
    seller.check(1).await;
    client.close().await;
    seller.close().await;

    let chain = buyer.chain();
    let keys = hellas_sdk::identity::create_for_test(
        &buyer.root.join("identity"),
        ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap(),
    );
    let node = async |chain: &ChainDir, key: &SoftPasskey| {
        let context = hellas_channel::test_support::context();
        let config = NodeConfig::from_identity(&keys, Some(key), chain.home(), &profile(), context);
        Node::open(config.unwrap()).await.unwrap()
    };
    let stranger = SoftPasskey::from_secret_scalar([0x34; 32]).unwrap();
    let foreign = node(&chain, &stranger).await;
    assert!(foreign.operation(id).await.unwrap().is_none());
    assert!(matches!(foreign.resume(id).await, Err(Error::Unknown(_))));
    let other = tempfile::tempdir().unwrap();
    let home = StoreLocation::for_test(other.path());
    let other_chain = ChainDir::prepare(&home, &profile()).unwrap();
    let key = hellas_sdk::identity::principal(&buyer.root).unwrap();
    let elsewhere = node(&other_chain, &key).await;
    assert!(matches!(elsewhere.resume(id).await, Err(Error::Unknown(_))));
    let buyer = node(&chain, &key).await;
    let target = paid_target(&elsewhere, other_chain, provider).await;
    identity_error(buyer.submit(id, Target::Paid(target), job.clone()).await);
    let pinned = job
        .clone()
        .with_requirements(Assurance::ProducerSigned, None, Some(vec![[7; 32].into()]))
        .unwrap();
    assert_eq!(pinned.digest(), job.digest());
    let reported = async || buyer.operation(id).await.unwrap().unwrap().reported;
    let mut refused = buyer.resume_with(id, pinned).await.unwrap();
    assert!(matches!(
        refused.result().await,
        Err(Error::Execution(error)) if matches!(*error, ExecutionError::InsufficientEvidence)
    ));
    drop(refused);
    assert!(!reported().await);
    let mut replay = buyer.resume_with(id, job).await.unwrap();
    let retained = replay.result().await.unwrap();
    assert!(retained.live.is_none());
    assert_eq!(retained.provider_key, sent.provider_key);
    assert_eq!(retained.transcript, sent.transcript);
    assert!(!reported().await);
    replay.report_delivered().await.unwrap();
    assert!(reported().await);
}

#[tokio::test]
async fn grant_file_binds_the_grant_and_holder_even_without_output_retention() {
    use hellas_channel::test_support::backend::Reply;
    let mut f = Box::pin(grant_content::Fixture::with_reply(
        false,
        Some(Reply::text(CANARIES[1], 1)),
    ))
    .await;
    let options = f.options(vec![]);
    let policy = f.grant.policies[0].clone();
    let body = br#"{"model":"fixture","input":"private-input","max_tokens":8}"#;
    assert!(!f.input_from(body).request.retain);
    let request = grant_fixture::http_body(policy.http().unwrap(), body);
    let job = Job::fetch(
        hellas_rpc::fetch::FetchTarget::Resource {
            resource: policy.resource,
            operation: 0,
        },
        0,
        FetchContract::http().unwrap(),
        "http".into(),
        "fetch".into(),
        serde_json::to_vec(&request).unwrap(),
        Assurance::ProducerSigned,
    )
    .unwrap();
    let terms = ExecutionTerms::Grant {
        resource: policy.resource,
    };
    let id = OperationId::generate().unwrap().to_bytes();
    let open = async |options: &hellas_client::grant::GrantSessionOptions| {
        let stored = Stored::grant(options, policy.resource, &job, id)?;
        stored.without_result().open().await
    };
    drop(open(&options).await.unwrap());
    f.grant.id = hellas_auth::authority::GrantId([2; 16]);
    let other = f.options(vec![]);
    let mut device = options.clone();
    device.signer = Arc::new(grant_fixture::principal(3).1);
    for changed in [&other, &device] {
        identity(open(changed).await);
        // A handle already held must match the options it runs on too.
        let mut held = open(&options).await.unwrap();
        let transport = GrantTransport::Local(f.service.clone().into());
        identity(engine::open_grant(changed.clone(), transport, &mut held).await);
    }
    let transport = GrantTransport::Local(f.service.clone().into());
    let mut attempt = open(&options).await.unwrap();
    let mut session = engine::open_grant(options.clone(), transport, &mut attempt)
        .await
        .unwrap();
    let request = hellas_sdk::WorkRequest::Job(job.input().clone(), Default::default());
    let (signer, held) = (&options.signer, Some(&mut attempt));
    let run = Session::Grant(&mut session);
    let completed = Box::pin(run.execute(&request, terms, signer, Default::default(), held))
        .await
        .unwrap();
    assert!(completed.paid.is_none());
    attempt.reported().await.unwrap();
    session.shutdown().await.unwrap();
    drop(attempt);
    let attempt = open(&options).await.unwrap();
    let facts = attempt.inspect().await.unwrap();
    assert!(facts.reported && !facts.result_available);
    assert_eq!(facts.work, Some(completed.work_id));
    assert!(!mentions_private_bytes(f.root.path()));
    assert!(matches!(
        attempt.replay(None).await,
        Err(ExecutionError::ResultUnavailable)
    ));
    drop(attempt);
    assert_eq!(f.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    f.service.drain().await.unwrap();
    f.node_content.close().await;
}
