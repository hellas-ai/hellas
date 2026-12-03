use super::*;
use {crate::test_support::ids, hellas_channel::test_support::actors::FRIEND};

fn daily(amount: u64) -> Limit {
    Limit::new(Meter::InputTokens, Window::Day, amount)
}
async fn limited(path: &std::path::Path, amount: u64) -> TestNode {
    let mut node = work_node(path).build().await;
    let budget = node.store.state().grant(ids::ALLOWANCE).unwrap().budget;
    let mut definition = ledger::definition(node.store.state().ledger(), budget).unwrap();
    definition.revision.0 += 1;
    definition.limits = vec![daily(amount)];
    node.store
        .configure_budget(definition, node.now)
        .await
        .unwrap();
    node
}
async fn running(node: &mut TestNode, nonce: u64) -> Proposal {
    let request = node.proposal(FRIEND, ids::ALLOWANCE, nonce);
    node.accept(FRIEND, ids::FRIEND_GRANT, &request)
        .await
        .unwrap();
    node.dispatch(FRIEND, ids::FRIEND_GRANT, &request)
        .await
        .unwrap();
    request
}

#[tokio::test]
async fn the_request_that_overruns_is_charged_in_full_and_the_next_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = limited(directory.path(), 100).await;
    let budget = node.store.state().grant(ids::ALLOWANCE).unwrap().budget;
    let first = running(&mut node, 1).await;
    node.finish(&first, Usage::Observed(Charge([1, 12_807, 2, 0, 0])), false)
        .await;
    assert_eq!(node.used(budget, Meter::InputTokens), 12_807);
    let health = node
        .store
        .state()
        .resource_health(policy().resource)
        .unwrap();
    assert!(!health.quarantined);

    let second = node.proposal(FRIEND, ids::ALLOWANCE, 2);
    let before = node.snapshot();
    let error = node
        .accept(FRIEND, ids::FRIEND_GRANT, &second)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "admission refused: not enough remains of the limit of 100 input tokens per day"
    );
    let refused = hellas_rpc::pb::work::WorkRefused::from(&error)
        .grant
        .unwrap();
    assert_eq!(
        refused.code,
        hellas_rpc::pb::work::GrantRefusalCode::Budget as i32
    );
    assert_eq!(
        refused
            .limit
            .as_ref()
            .and_then(hellas_authority::work_store::grant::refusal::limit_from_wire),
        Some(daily(100))
    );
    assert_eq!(node.snapshot(), before);
}

#[tokio::test]
async fn requests_in_flight_hold_one_input_token_each() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = limited(directory.path(), 2).await;
    let budget = node.store.state().grant(ids::ALLOWANCE).unwrap().budget;
    let first = running(&mut node, 1).await;
    let second = running(&mut node, 2).await;
    let third = node.proposal(FRIEND, ids::ALLOWANCE, 3);
    assert_err!(
        node.accept(FRIEND, ids::FRIEND_GRANT, &third).await,
        NodeStoreError::Refused(Refusal {
            why: Why::Limit(Meter::InputTokens, Window::Day, 2),
            ..
        })
    );
    for request in [&first, &second] {
        node.finish(request, Usage::Observed(Charge([1, 50, 2, 0, 0])), false)
            .await;
    }
    // Both requests admitted before the budget ran out are charged in full.
    assert_eq!(node.used(budget, Meter::InputTokens), 100);
}

#[tokio::test]
async fn an_input_token_limit_refuses_windows_that_cannot_count_it() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = work_node(directory.path()).build().await;
    let budget = node.store.state().grant(ids::ALLOWANCE).unwrap().budget;
    for window in [Window::Held, Window::Bucket { every: 1000 }] {
        let mut definition = ledger::definition(node.store.state().ledger(), budget).unwrap();
        definition.revision.0 += 1;
        definition.limits = vec![Limit::new(Meter::InputTokens, window, 100)];
        let before = node.snapshot();
        let error = node
            .store
            .configure_budget(definition, node.now)
            .await
            .unwrap_err();
        assert!(
            matches!(error, NodeStoreError::Grant(GrantError::InputWindow)),
            "{window:?}: {error}"
        );
        assert_eq!(node.snapshot(), before);
    }
}
