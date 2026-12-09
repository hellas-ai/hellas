use super::*;
use {crate::test_support::ids, hellas_channel::test_support::actors::FRIEND};

fn daily(amount: u64) -> Limit {
    Limit::new(Meter::InputTokens, Window::Day, amount)
}
async fn limited(path: &std::path::Path, amount: u64) -> TestNode {
    limited_by(path, daily(amount)).await
}
async fn limited_by(path: &std::path::Path, limit: Limit) -> TestNode {
    let mut node = work_node(path).build().await;
    let budget = node.store.state().grant(ids::ALLOWANCE).unwrap().budget;
    let mut definition = ledger::definition(node.store.state().ledger(), budget).unwrap();
    definition.revision.0 += 1;
    definition.limits = vec![limit];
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

/// Any input meter: the request that crosses its limit is charged in full,
/// and the next is refused naming that limit.
#[tokio::test]
async fn the_request_that_overruns_is_charged_in_full_and_the_next_is_refused() {
    for (meter, name) in [
        (Meter::InputTokens, "input tokens"),
        (Meter::CachedInputTokens, "cached input tokens"),
        (Meter::CacheWriteTokens, "cache write tokens"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        overrun(directory.path(), Limit::new(meter, Window::Day, 100), name).await;
    }
}
async fn overrun(path: &std::path::Path, limit: Limit, name: &str) {
    let mut node = limited_by(path, limit).await;
    let budget = node.store.state().grant(ids::ALLOWANCE).unwrap().budget;
    let first = running(&mut node, 1).await;
    let mut charge = Charge([1, 0, 2, 0, 0, 0, 0]);
    charge.set(limit.meter, 12_807);
    node.finish(&first, Usage::Observed(charge), false).await;
    assert_eq!(node.used(budget, limit.meter), 12_807);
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
        format!("admission refused: not enough remains of the limit of 100 {name} per day")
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
        Some(limit)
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
        node.finish(
            request,
            Usage::Observed(Charge([1, 50, 2, 0, 0, 0, 0])),
            false,
        )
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
    for (meter, window) in [
        Meter::InputTokens,
        Meter::CachedInputTokens,
        Meter::CacheWriteTokens,
    ]
    .into_iter()
    .flat_map(|meter| {
        [
            (meter, Window::Held),
            (meter, Window::Bucket { every: 1000 }),
        ]
    }) {
        let mut definition = ledger::definition(node.store.state().ledger(), budget).unwrap();
        definition.revision.0 += 1;
        definition.limits = vec![Limit::new(meter, window, 100)];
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

#[tokio::test]
async fn crash_recovery_charges_metered_work_once_and_consumes_unverified_slots() {
    for checkpoint in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let mut node = work_node(directory.path()).build().await;
        let mut jobs = Vec::new();
        for nonce in 1..=3 {
            jobs.push(running(&mut node, nonce).await);
        }
        if checkpoint {
            // Older checkpoints do not contain the request-size field. Its
            // reservation still applies and it counts as unverified work.
            node.store
                .state
                .admissions
                .get_mut(&jobs[0].work())
                .unwrap()
                .request_bytes = None;
            node.store.rotate().await.unwrap();
        }
        let input_bytes =
            br#"{"model":"fixture","input":"never-journal-this-body","max_output_tokens":8}"#.len()
                as u64;
        let (expected_input, expected_cached) = if checkpoint {
            (2 * input_bytes + 1, 1)
        } else {
            (3 * input_bytes, 0)
        };

        for _ in 0..2 {
            node = node.reopen().await;
            let budget = node.store.state().grant(ids::ALLOWANCE).unwrap().budget;
            assert_eq!(node.used(budget, Meter::Requests), 3);
            assert_eq!(node.used(budget, Meter::InputTokens), expected_input);
            assert_eq!(node.used(budget, Meter::CachedInputTokens), expected_cached);
            assert_eq!(node.used(budget, Meter::OutputTokens), 24);
            for request in &jobs {
                let terminal = node
                    .store
                    .state()
                    .channel(request.authorization.channel_id)
                    .unwrap()
                    .job_book()
                    .terminal_by_id(request.work())
                    .unwrap();
                assert_eq!(terminal.outcome.outcome, GrantOutcome::Indeterminate);
            }
            let next = node.proposal(FRIEND, ids::ALLOWANCE, 4);
            assert_err!(
                node.accept(FRIEND, ids::FRIEND_GRANT, &next).await,
                NodeStoreError::Grant(GrantError::Unverified)
            );
        }
    }
}
