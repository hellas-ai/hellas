use super::*;

/// A vendor 5xx is free even when it reports usage, and it is not an
/// accounting fault.
#[tokio::test]
async fn a_vendor_server_error_is_free_and_does_not_fault_the_route() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, secret) = setup_with_credential(dir.path()).await;
    let id = GrantId([1; 16]);
    let mut def = store.state().grant(id).unwrap().clone();
    def.revision = Revision(2);

    use_http(&mut def.policies[0], chat_resource("https://glm.test", 8));
    let resource = def.policies[0].resource;
    def.policies[0].revision.0 += 1;
    store
        .configure_resource(def.policies[0].clone(), UnixMillis(1000))
        .await
        .unwrap();
    store.define(def, UnixMillis(1000)).await.unwrap();
    let request = request(&store, 1);
    let a = GrantJobAuthorizationV1::decode(&request.authorization).unwrap();
    let backend = Backend {
        reply: Reply::usage(500, false),
        ..Backend::default()
    };
    let (service, work_service, _) = service(dir.path(), store, backend.clone(), &secret).await;
    let work = accepted_id(
        crate::test_support::accept_grant(
            &work_service,
            &request,
            &hellas_channel::test_support::principal(1).1,
        )
        .await,
    );
    backend.started.notified().await;
    backend.finish.release();
    service.drain().await.unwrap();
    let state = snapshot(&service).await;
    assert_eq!(
        state
            .ledger()
            .node(BudgetNode::Machine.key())
            .unwrap()
            .counter(Meter::OutputTokens, Window::Total)
            .used,
        0
    );
    let health = state.resource_health(resource).unwrap();
    assert!(!health.quarantined);
    assert_eq!(
        state
            .channel(a.channel_id)
            .unwrap()
            .job_book()
            .terminal_by_id(work)
            .unwrap()
            .outcome
            .outcome,
        GrantOutcome::Finished
    );
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn late_settlement_fails_the_job_but_keeps_verified_usage_without_faulting_the_route() {
    use crate::test_support::ids;
    use hellas_channel::test_support::actors::*;
    let dir = tempfile::tempdir().unwrap();
    let node = Node::bootstrap(dir.path())
        .with_allowance(Allowance::chat(ids::ALLOWANCE, FRIEND))
        .with_grant(
            ids::FRIEND_GRANT,
            Rights::new(authority(), FRIEND)
                .allow(
                    crate::grant_service::WORK_EXECUTE,
                    crate::grant_service::allowance_resource(authority(), ids::ALLOWANCE),
                )
                .valid_until(UnixMillis(u64::MAX))
                .build(),
        )
        .build()
        .await;
    let backend = Backend {
        reply: Reply::usage(200, false),
        signer: Arc::new(PROVIDER.node_key()),
        ..Backend::default()
    };
    let world = node.serve(backend.clone());
    let work = world.work(FRIEND, ids::FRIEND_GRANT).await;
    let request = world.proposal(FRIEND, ids::ALLOWANCE, 1).await;
    let resource = request.authorization.resource_id;
    let id = accepted_id(
        crate::test_support::accept_grant(&work, &request.request(), &FRIEND.node_key()).await,
    );
    backend.started.notified().await;
    world
        .service
        .node()
        .writer()
        .await
        .unwrap()
        .tick(UnixMillis(request.authorization.terminal_deadline_ms.0 + 1))
        .await
        .unwrap();
    backend.finish.release();
    world.service.drain().await.unwrap();
    let state = world.snapshot().await;
    let exchange = state
        .admission(request.authorization.channel_id, id)
        .unwrap()
        .exchange
        .unwrap();
    assert_eq!(exchange.row, 11);
    assert_eq!(exchange.observed.unwrap().output, 2);
    assert_eq!(
        state
            .ledger()
            .reserved(BudgetNode::Machine.key(), Meter::Requests),
        0
    );
    assert_eq!(
        state
            .ledger()
            .node(BudgetNode::Machine.key())
            .unwrap()
            .counter(Meter::OutputTokens, Window::Total)
            .used,
        2
    );
    let health = state.resource_health(resource).unwrap();
    assert!(!health.quarantined);
    assert_eq!(
        state
            .channel(request.authorization.channel_id)
            .unwrap()
            .job_book()
            .terminal_by_id(request.work())
            .unwrap()
            .outcome
            .outcome,
        GrantOutcome::Failed
    );
}

#[tokio::test]
async fn metered_https_health_requests_do_not_quarantine_generation() {
    use crate::test_support::ids;
    use hellas_channel::test_support::actors::*;
    use hellas_channel::test_support::backend::Completion;
    let dir = tempfile::tempdir().unwrap();
    let mut http = chat_resource("https://glm.test", 8);
    let mut health = hellas_fetch::resource::Operation::plain("GET", "/health", 0, &[]);
    health.max_response_bytes = 4096;
    http.operations.push(health);
    let mut allowance = Allowance::chat(ids::ALLOWANCE, FRIEND);
    use_http(&mut allowance.definition.policies[0], http.clone());
    let resource = allowance.definition.policies[0].resource;
    let node = Node::bootstrap(dir.path())
        .with_allowance(allowance)
        .with_grant(
            ids::FRIEND_GRANT,
            Rights::new(authority(), FRIEND)
                .allow(
                    crate::grant_service::WORK_EXECUTE,
                    crate::grant_service::allowance_resource(authority(), ids::ALLOWANCE),
                )
                .valid_until(UnixMillis(u64::MAX))
                .build(),
        )
        .build()
        .await;
    #[derive(Clone)]
    struct BackendByRequest {
        health: Backend,
        generation: Backend,
        calls: Arc<AtomicUsize>,
    }
    impl hellas_channel::work::WorkBackend for BackendByRequest {
        fn try_admit(
            &self,
            backend: &hellas_channel::work::admission::BackendKey,
            _caller: hellas_auth::PublicKey,
        ) -> Result<hellas_channel::work::admission::WorkPermit, hellas_channel::work::BackendFault>
        {
            hellas_channel::work::WorkBackend::try_admit(&self.health, backend, _caller)
        }
        async fn execute(
            &self,
            _input: hellas_channel::work::Admitted,
        ) -> Result<Vec<hellas_rpc::OutputEventEnvelope>, hellas_channel::work::BackendFault>
        {
            unreachable!("grant execution always streams")
        }
        async fn execute_stream(
            &self,
            input: hellas_channel::work::Admitted,
            progress: hellas_channel::work::PaidProgress,
        ) -> Result<Vec<hellas_rpc::OutputEventEnvelope>, hellas_channel::work::BackendFault>
        {
            let backend = if self.calls.fetch_add(1, Ordering::SeqCst) < 3 {
                &self.health
            } else {
                &self.generation
            };
            hellas_channel::work::WorkBackend::execute_stream(backend, input, progress).await
        }
    }
    let backend = Backend {
        reply: Reply::events(Reply::http(200, "application/json", r#"{"ok":true}"#)),
        finish: Completion::Immediate,
        signer: Arc::new(PROVIDER.node_key()),
        ..Backend::default()
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let generation = Backend {
        reply: Reply::usage(200, false),
        ..backend.clone()
    };
    let world = node.serve(BackendByRequest {
        health: backend,
        generation,
        calls: calls.clone(),
    });
    let work = world.work(FRIEND, ids::FRIEND_GRANT).await;
    for nonce in 1..=4 {
        let mut proposal = world.proposal(FRIEND, ids::ALLOWANCE, nonce).await;
        if nonce <= 3 {
            let request = hellas_fetch::http::HttpFetchRequest {
                url: "https://glm.test/health".into(),
                method: "GET".into(),
                headers: vec![],
                body_base64: String::new(),
                tls: http.tls.clone(),
                max_response_bytes: 4096,
            };
            let contract = hellas_rpc::FetchContract::http().unwrap();
            let events = hellas_rpc::fetch::build_input_events_with_retention(
                hellas_rpc::fetch::FetchTarget::Resource {
                    resource,
                    operation: 1,
                },
                "http",
                "fetch",
                &serde_json::to_vec(&request).unwrap(),
                contract.manifest_id(),
                Assurance::ProducerSigned,
                &FRIEND.node_key(),
                Retention::Ephemeral,
            )
            .unwrap();
            proposal.input = hellas_rpc::protocol::invocation::fetch::prepare(
                &events,
                &contract,
                PROVIDER.node_key().public_key(),
                proposal.input.application_policy.0.clone(),
                [nonce as u8; 32],
            )
            .unwrap();
            proposal.authorization.input_content =
                hellas_rpc::ContentRef::for_bytes(&proposal.input.canonical_bytes().unwrap());
            proposal.authorization.prepared_input_digest =
                hellas_channel::job::bound_prepared_input_digest(
                    network(),
                    proposal.authorization.channel_id.0,
                    &proposal.input,
                )
                .unwrap();
            proposal.authorization.request_commitment =
                proposal.input.request.commitment().unwrap();
            proposal.signature = FRIEND.node_key().sign_digest(proposal.work()).unwrap();
        }
        let id = accepted_id(
            crate::test_support::accept_grant(&work, &proposal.request(), &FRIEND.node_key()).await,
        );
        async {
            loop {
                let state = world.snapshot().await;
                if state
                    .channel(proposal.authorization.channel_id)
                    .and_then(|c| c.job_book().terminal_by_id(id))
                    .is_some()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        }
        .await;
        {
            let health = world.snapshot().await.resource_health(resource).unwrap();
            assert!(
                !health.quarantined,
                "health request {nonce} quarantined the resource"
            );
        }
    }
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(
        world.used(BudgetNode::Machine, Meter::OutputTokens).await,
        2
    );
    world.service.drain().await.unwrap();
}
