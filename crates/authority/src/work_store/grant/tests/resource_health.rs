use super::*;
use {crate::test_support::ids, hellas_channel::test_support::actors::FRIEND};

#[derive(Clone, Copy, Debug)]
enum Profile {
    Responses,
    Http,
}
async fn fixture(path: &std::path::Path, profile: Profile) -> TestNode {
    fixture_with(path, profile, Allowance::responses(ids::ALLOWANCE, FRIEND)).await
}
async fn fixture_with(
    path: &std::path::Path,
    profile: Profile,
    mut allowance: Allowance,
) -> TestNode {
    if matches!(profile, Profile::Http) {
        use_http(
            &mut allowance.definition.policies[0],
            chat_resource("https://glm.test", 8),
        );
    }
    Node::bootstrap(path)
        .with_capacity(Capacity::new(64))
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
        .with_allowance(allowance)
        .build()
        .await
}
fn proposal(node: &TestNode, nonce: u64) -> Proposal {
    let mut request = node.proposal(FRIEND, ids::ALLOWANCE, nonce);
    let now = node.now.0;
    request.authorization.acceptance_deadline_ms = UnixMillis(now + 1000);
    request.authorization.terminal_deadline_ms = UnixMillis(now + 4000);
    request.authorization.delivery_deadline_ms = UnixMillis(now + 5000);
    request.signature = FRIEND.node_key().sign_digest(request.work()).unwrap();
    request
}
async fn end(node: &mut TestNode, request: &Proposal, usage: Usage, fault: bool) {
    node.dispatch(FRIEND, ids::FRIEND_GRANT, request)
        .await
        .unwrap();
    node.finish(request, usage, fault).await;
}
async fn settle(node: &mut TestNode, nonce: u64, usage: Usage, fault: bool) {
    let request = proposal(node, nonce);
    node.accept(FRIEND, ids::FRIEND_GRANT, &request)
        .await
        .unwrap();
    end(node, &request, usage, fault).await;
}
fn quarantined(node: &TestNode) -> bool {
    node.store
        .state()
        .resource_health(policy().resource)
        .unwrap()
        .quarantined
}
fn assert_spent(node: &TestNode, output: u64) {
    let leaf = BudgetNode::Subject {
        pool: common_node::POOL,
        subject: FRIEND.principal(),
    };
    for ancestor in ledger::path(node.store.state().ledger(), leaf).unwrap() {
        assert_eq!(
            node.used(ancestor, Meter::OutputTokens),
            output,
            "{ancestor:?}"
        );
    }
}

#[tokio::test]
async fn an_observed_overrun_quarantines_the_resource() {
    for profile in [Profile::Responses, Profile::Http] {
        let directory = tempfile::tempdir().unwrap();
        let mut node = fixture(directory.path(), profile).await;
        settle(
            &mut node,
            1,
            Usage::Observed(Charge([1, 0, 9, 0, 0, 0, 0])),
            false,
        )
        .await;
        assert!(quarantined(&node), "{profile:?}");
        assert_spent(&node, 9);
        let request = node.proposal(FRIEND, ids::ALLOWANCE, 2);
        let before = node.snapshot();
        assert_err!(
            node.accept(FRIEND, ids::FRIEND_GRANT, &request).await,
            NodeStoreError::Grant(GrantError::Quarantined)
        );
        assert_eq!(node.snapshot(), before);
    }
}

#[tokio::test]
async fn unverified_results_pause_their_own_grant_and_a_success_does_not_reset_the_count() {
    for profile in [Profile::Responses, Profile::Http] {
        let directory = tempfile::tempdir().unwrap();
        let mut node = fixture(directory.path(), profile).await;
        // Fail, succeed cheaply, fail, fail: the success does not wipe the faults.
        for (nonce, usage, fault) in [
            (1, Usage::Unknown, true),
            (2, Usage::Observed(Charge([1, 1, 2, 0, 0, 0, 0])), false),
            (3, Usage::Unknown, true),
            (4, Usage::Unknown, true),
        ] {
            settle(&mut node, nonce, usage, fault).await;
            assert!(!quarantined(&node), "{profile:?} result {nonce}");
        }
        node.store.rotate().await.unwrap();
        let mut node = node.reopen().await;
        let request = node.proposal(FRIEND, ids::ALLOWANCE, 5);
        let before = node.snapshot();
        let error = node
            .accept(FRIEND, ids::FRIEND_GRANT, &request)
            .await
            .unwrap_err();
        assert!(
            matches!(error, NodeStoreError::Grant(GrantError::Unverified)),
            "{profile:?}: {error}"
        );
        assert_eq!(
            error.to_string(),
            "this grant had jobs end without verified usage today; until the UTC day ends, those jobs and its jobs in flight may not exceed three"
        );
        assert_eq!(node.snapshot(), before);
    }
}

/// With concurrency N, k of a grant's jobs ended unverified today and some
/// in flight, the next job is admitted while no job has ended unverified and
/// fewer than N run; after one has, only while those and the jobs in flight
/// stay under three.
#[tokio::test]
async fn unverified_jobs_today_limit_jobs_in_flight_and_concurrency_does_otherwise() {
    enum Next {
        Admitted,
        Concurrency,
        Unverified,
    }
    for (k, in_flight, n, next) in [
        (0_u16, 15_u16, 16_u16, Next::Admitted),
        (0, 16, 16, Next::Concurrency),
        (0, 3, 4, Next::Admitted),
        (1, 1, 16, Next::Admitted),
        (1, 2, 16, Next::Unverified),
        (1, 15, 16, Next::Unverified),
        (2, 0, 16, Next::Admitted),
        (3, 0, 16, Next::Unverified),
        (16, 0, 16, Next::Unverified),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let allowance = Allowance::responses(ids::ALLOWANCE, FRIEND).with_concurrency(n);
        let mut node = fixture_with(directory.path(), Profile::Responses, allowance).await;
        // All start before any ends, as an agent's parallel jobs do.
        let mut started = Vec::new();
        for nonce in 1..=k + in_flight {
            let request = proposal(&node, u64::from(nonce));
            node.accept(FRIEND, ids::FRIEND_GRANT, &request)
                .await
                .unwrap();
            started.push(request);
        }
        for request in &started[..usize::from(k)] {
            end(&mut node, request, Usage::Unknown, true).await;
        }
        let request = proposal(&node, 1000);
        let result = node.accept(FRIEND, ids::FRIEND_GRANT, &request).await;
        let case = (k, in_flight, n);
        match next {
            Next::Admitted => assert!(result.is_ok(), "{case:?}: {result:?}"),
            Next::Concurrency => assert!(
                matches!(
                    result,
                    Err(NodeStoreError::Refused(Refusal {
                        why: Why::Limit(Meter::Requests, Window::Held, l),
                        ..
                    })) if l == u64::from(n)
                ),
                "{case:?}: {result:?}"
            ),
            Next::Unverified => assert!(
                matches!(result, Err(NodeStoreError::Grant(GrantError::Unverified))),
                "{case:?}: {result:?}"
            ),
        }
    }
}

#[tokio::test]
async fn an_explicit_no_fault_terminal_stays_clear_on_replay() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = fixture(directory.path(), Profile::Responses).await;
    settle(&mut node, 1, Usage::Unknown, false).await;
    let node = node.reopen().await;
    let health = node
        .store
        .state()
        .resource_health(policy().resource)
        .unwrap();
    assert!(!health.quarantined);
}

#[tokio::test]
async fn only_explicit_repair_clears_persisted_quarantine() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = fixture(directory.path(), Profile::Responses).await;
    settle(
        &mut node,
        1,
        Usage::Observed(Charge([1, 0, 99, 0, 0, 0, 0])),
        false,
    )
    .await;
    let mut terms = node.store.state().grant(ids::ALLOWANCE).unwrap().clone();
    let mut budget = ledger::definition(node.store.state().ledger(), terms.budget).unwrap();
    budget.revision.0 += 1;
    budget.limits = vec![Limit::new(Meter::Requests, Window::Total, 100)];
    node.store.configure_budget(budget, node.now).await.unwrap();
    let mut changed = policy();
    changed.revision.0 += 1;
    changed.name = "renamed".into();
    node.store
        .configure_resource(changed.clone(), node.now)
        .await
        .unwrap();
    assert!(quarantined(&node));
    terms.revision.0 += 1;
    terms.policies = vec![changed.clone()];
    node.store.define(terms, node.now).await.unwrap();
    assert!(quarantined(&node));
    node.now = UnixMillis(86_400_000);
    node.store.tick(node.now).await.unwrap();
    assert!(quarantined(&node));
    node.store.rotate().await.unwrap();
    let mut node = node.reopen().await;
    assert_eq!(
        node.store.state().resource(changed.resource),
        Some(&changed)
    );
    assert!(quarantined(&node));
    let request = node.proposal(FRIEND, ids::ALLOWANCE, 2);
    let before = node.snapshot();
    assert_err!(
        node.accept(FRIEND, ids::FRIEND_GRANT, &request).await,
        NodeStoreError::Grant(GrantError::Quarantined)
    );
    assert_eq!(node.snapshot(), before);
    node.store
        .repair_resource(policy().resource, node.now)
        .await
        .unwrap();
    assert!(!quarantined(&node));
    assert_spent(&node, 99);
    settle(
        &mut node,
        2,
        Usage::Observed(Charge([1, 0, 2, 0, 0, 0, 0])),
        false,
    )
    .await;
    assert!(!quarantined(&node));
    assert_spent(&node, 101);
}

#[tokio::test]
async fn accepted_policy_history_survives_current_policy_changes() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = fixture(directory.path(), Profile::Responses).await;
    let request = node.proposal(FRIEND, ids::ALLOWANCE, 1);
    let original = node
        .store
        .state()
        .policy_for(&request.authorization)
        .unwrap()
        .clone();
    node.accept(FRIEND, ids::FRIEND_GRANT, &request)
        .await
        .unwrap();
    let mut terms = node.store.state().grant(ids::ALLOWANCE).unwrap().clone();
    terms.revision.0 += 1;
    terms.max_job_millis = std::num::NonZeroU64::new(9000).unwrap();
    node.store.define(terms, node.now).await.unwrap();
    assert_eq!(
        node.store
            .state()
            .policy_for(&request.authorization)
            .unwrap(),
        &original
    );
    node.dispatch(FRIEND, ids::FRIEND_GRANT, &request)
        .await
        .unwrap();
    let mut changed = original.clone();
    changed.revision.0 += 1;
    changed.name = "renamed".into();
    node.store
        .configure_resource(changed, node.now)
        .await
        .unwrap();
    node.store
        .state()
        .check_resource(&request.authorization)
        .unwrap();
    assert_eq!(
        node.store
            .state()
            .ledger()
            .reserved(BudgetNode::Machine.key(), Meter::Requests),
        1
    );
    assert_eq!(
        node.store
            .state()
            .policy_for(&request.authorization)
            .unwrap(),
        &original
    );
    node.finish(
        &request,
        Usage::Observed(Charge([1, 0, 2, 0, 0, 0, 0])),
        false,
    )
    .await;
    assert_eq!(node.used(BudgetNode::Machine, Meter::Requests), 1);
    node.store.rotate().await.unwrap();
    let node = node.reopen().await;
    assert_eq!(
        node.store
            .state()
            .policy_for(&request.authorization)
            .unwrap(),
        &original
    );
}
