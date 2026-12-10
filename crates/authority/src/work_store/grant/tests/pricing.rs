use super::*;
use hellas_admission::{Pricing, UnitPrice};
use std::num::NonZeroU64;
use {crate::test_support::ids, hellas_channel::test_support::actors::FRIEND};

fn kernel(public: hellas_auth::PublicKey) -> hellas_kernel::Key {
    match public {
        hellas_auth::PublicKey::Secp256k1(bytes) => hellas_kernel::Key::from_bytes(bytes),
        _ => unreachable!(),
    }
}

fn rate(meter: Meter, usd_micros: u64, units: u64) -> UnitPrice {
    UnitPrice {
        meter,
        usd_micros,
        units: NonZeroU64::new(units).unwrap(),
    }
}
pub(super) fn rates() -> Vec<UnitPrice> {
    vec![rate(Meter::Requests, 2, 1), rate(Meter::OutputTokens, 3, 4)]
}
pub(super) async fn prices(
    store: &mut NodeStore,
    rates: Vec<UnitPrice>,
    grants: &[GrantId],
) -> GrantPolicy {
    let mut configured = store.state().resource(policy().resource).unwrap().clone();
    configured.revision.0 += 1;
    configured.pricing.revision.0 += 1;
    configured.pricing.rates = Some(rates);
    store
        .configure_resource(configured.clone(), UnixMillis(1000))
        .await
        .unwrap();
    for id in grants {
        let mut grant = store.state().grant(*id).unwrap().clone();
        grant.revision.0 += 1;
        grant.policies = vec![configured.clone()];
        store.define(grant, UnixMillis(1000)).await.unwrap();
    }
    configured
}
async fn limit(store: &mut NodeStore, amount: u64) -> Result<(), NodeStoreError> {
    let budget = store.state().grant(ids::ALLOWANCE).unwrap().budget;
    let mut definition = ledger::definition(store.state().ledger(), budget).unwrap();
    definition.revision.0 += 1;
    definition.limits = vec![Limit::new(Meter::UsdMicros, Window::Total, amount)];
    store.configure_budget(definition, UnixMillis(1000)).await
}
fn counters(node: &TestNode, expected_used: u64, reserved: u64) {
    let budget = node.store.state().grant(ids::ALLOWANCE).unwrap().budget;
    for ancestor in ledger::path(node.store.state().ledger(), budget).unwrap() {
        assert_eq!(
            node.used(ancestor, Meter::UsdMicros),
            expected_used,
            "{ancestor:?}"
        );
        assert_eq!(
            node.store
                .state()
                .ledger()
                .reserved(ancestor.key(), Meter::UsdMicros),
            reserved,
            "{ancestor:?}"
        );
    }
}
async fn priced_node(path: &std::path::Path, rates: Vec<UnitPrice>) -> TestNode {
    let mut node = work_node(path).build().await;
    prices(&mut node.store, rates, &[ids::ALLOWANCE]).await;
    node
}
async fn accept_request(node: &mut TestNode, nonce: u64) -> Proposal {
    let request = node.proposal(FRIEND, ids::ALLOWANCE, nonce);
    node.accept(FRIEND, ids::FRIEND_GRANT, &request)
        .await
        .unwrap();
    request
}
async fn running_request(node: &mut TestNode, nonce: u64) -> Proposal {
    let request = accept_request(node, nonce).await;
    node.dispatch(FRIEND, ids::FRIEND_GRANT, &request)
        .await
        .unwrap();
    request
}

#[tokio::test]
async fn open_egress_and_bound_operation_reserve_dispatch_and_read_the_signed_product() {
    use hellas_auth::test_support::actors::PROVIDER;
    use hellas_rpc::protocol::invocation::{
        Admission,
        fetch::{self, FetchRoutePolicy},
    };
    let directory = tempfile::tempdir().unwrap();
    let mut node = work_node(directory.path()).build().await;
    let mut resource = policy();
    let mut terms = resource.http().unwrap().clone();
    terms.operations[0].replace = vec!["authorization".into()];
    use_http(&mut resource, terms);
    resource.revision.0 += 1;
    let Admission::Fetch { mut admission } = resource.invocation_policy.admissions[0].clone()
    else {
        unreachable!()
    };
    admission.resource = None;
    admission.route = FetchRoutePolicy::open_fetch(false, Vec::new());
    let contract = admission.contract.clone();
    resource
        .invocation_policy
        .admissions
        .push(Admission::Fetch { admission });
    node.store
        .configure_resource(resource.clone(), node.now)
        .await
        .unwrap();
    let mut grant = node.store.state().grant(ids::ALLOWANCE).unwrap().clone();
    grant.revision.0 += 1;
    grant.policies = vec![resource.clone()];
    grant.allow_account_backed = true;
    node.store.define(grant, node.now).await.unwrap();
    let request = http_body(resource.http().unwrap(), PROPOSAL_BODY);
    let caller = FRIEND.node_key();
    let provider = PROVIDER.node_key();
    for (nonce, service, url, metered) in [
        (1, "http", request.url.as_str(), true),
        (2, "http", request.url.as_str(), false),
        (3, "http", "https://other.test/raw", false),
    ] {
        let mut proposal = node.proposal(FRIEND, ids::ALLOWANCE, nonce);
        let mut wire = request.clone();
        wire.url = url.into();
        let events = hellas_rpc::fetch::build_input_events_with_retention(
            if metered {
                hellas_rpc::fetch::FetchTarget::Resource {
                    resource: resource.resource,
                    operation: 0,
                }
            } else {
                hellas_rpc::fetch::FetchTarget::Generic
            },
            service,
            "fetch",
            &serde_json::to_vec(&wire).unwrap(),
            contract.manifest_id(),
            Assurance::ProducerSigned,
            &caller,
            Retention::Ephemeral,
        )
        .unwrap();
        let input = fetch::prepare(
            &events,
            &contract,
            provider.public_key(),
            resource.invocation_policy.canonical_bytes().unwrap(),
            [nonce as u8; 32],
        )
        .unwrap();
        let a = &mut proposal.authorization;
        a.request_commitment = input.request.commitment().unwrap();
        a.input_content = ContentRef::for_bytes(&input.canonical_bytes().unwrap());
        a.prepared_input_digest =
            hellas_channel::job::bound_prepared_input_digest(network(), a.channel_id.0, &input)
                .unwrap();
        proposal.signature = caller.sign_digest(grant_work_id(network(), a)).unwrap();
        proposal.input = input;
        node.accept(FRIEND, ids::FRIEND_GRANT, &proposal)
            .await
            .unwrap();
        node.dispatch(FRIEND, ids::FRIEND_GRANT, &proposal)
            .await
            .unwrap();
        let record = node
            .store
            .state()
            .admission(proposal.authorization.channel_id, proposal.work())
            .unwrap();
        assert_eq!(record.reserved().get(Meter::OutputTokens) > 0, metered);
        let selected = record.selection.unwrap();
        let credential = selected.dispatch(&resource.invocation_policy).unwrap().1;
        assert_eq!(
            credential.as_ref().map(|c| c.replace.as_slice()),
            metered.then(|| resource.http().unwrap().operations[0].replace.as_slice())
        );
        let facts = resource
            .invocation_policy
            .accepted_fetch(&proposal.input, selected)
            .unwrap();
        use hellas_rpc::protocol::invocation::output::{FailureReason, InvocationOutput, Outcome};
        let out = InvocationOutput {
            outcome: Outcome::Failed(FailureReason::CallerLimit),
            artifacts: vec![],
            metadata: hellas_rpc::value::JsonBytes(vec![]),
        };
        let events = out.sign(&proposal.input.request, &provider, 1024).unwrap();
        let channel = proposal.authorization.channel_id;
        let context = hellas_channel::job::WorkContext {
            network: network(),
            channel: channel.0,
            client: kernel(caller.public_key()),
            provider: kernel(provider.public_key()),
        };
        let (result, verified) = hellas_channel::job::admitted_terminal_result(
            &context,
            proposal.work(),
            &resource.invocation_policy,
            &proposal.input,
            &events,
            facts,
        )
        .unwrap();
        let UsageObservation::Fetch(exchange) = crate::grant_service::accounting::usage(
            &resource,
            facts,
            &verified.output,
            record.reserved(),
        ) else {
            panic!("exchange")
        };
        assert_eq!(exchange.row, 7);
        assert_eq!(exchange.health.is_some(), metered);
        let signature = provider
            .sign_digest(result.digest(network(), channel.0))
            .unwrap();
        node.store
            .finish(
                channel,
                proposal.work(),
                GrantOutcome::Failed,
                Some(crate::work_store::grant::SignedResult { result, signature }),
                UsageObservation::Fetch(exchange),
                node.now,
            )
            .await
            .unwrap();
        assert_eq!(
            node.store
                .state()
                .admission(channel, proposal.work())
                .unwrap()
                .seller_health(),
            exchange.health.map(|health| (selected, health))
        );
    }
}

#[tokio::test]
async fn a_verified_cut_debits_requests_without_spending_money_after_replay() {
    use hellas_auth::test_support::actors::PROVIDER;
    use hellas_fetch::http::HttpResponseEvent;
    use hellas_rpc::{
        fetch::encode_fetch_event_payload,
        output::{AdaptorEvent, OutputEvent},
        protocol::invocation::{
            fetch,
            output::{FailureReason, OutputStream},
        },
    };
    let directory = tempfile::tempdir().unwrap();
    let mut node = priced_node(directory.path(), vec![rate(Meter::Requests, 37, 1)]).await;
    let request = running_request(&mut node, 1).await;
    let work = request.work();
    let channel = request.authorization.channel_id;
    let key = PROVIDER.node_key();
    let context = hellas_channel::job::WorkContext {
        network: network(),
        channel: channel.0,
        client: kernel(FRIEND.node_key().public_key()),
        provider: kernel(key.public_key()),
    };
    let policy = node
        .store
        .state()
        .policy_for(&request.authorization)
        .unwrap();
    let admission = node.store.state().admission(channel, work).unwrap();
    let selection = admission.selection.unwrap();
    let facts = policy
        .invocation_policy
        .accepted_fetch(&request.input, selection)
        .unwrap();
    let head = encode_fetch_event_payload(&OutputEvent::Adaptor(AdaptorEvent::Http(
        HttpResponseEvent::Head {
            dropped_non_ascii: false,
            status: 200,
            headers: vec![],
        },
    )))
    .unwrap();
    let mut framed = fetch::frame_event(&head).unwrap();
    framed.extend_from_slice(&[0, 0, 0]);
    let mut output = OutputStream::new(&request.input.request, &key, 65536).unwrap();
    output
        .push(
            fetch::RESPONSE_EVENTS,
            fetch::RESPONSE_EVENTS_FORMAT,
            0,
            &framed,
        )
        .unwrap();
    let (_, events) = output.fail(FailureReason::Execution).unwrap();
    let (result, verified) = hellas_channel::job::admitted_terminal_result(
        &context,
        work,
        &policy.invocation_policy,
        &request.input,
        &events,
        facts,
    )
    .unwrap();
    let observation = crate::grant_service::accounting::usage(
        policy,
        facts,
        &verified.output,
        admission.reserved(),
    );
    let UsageObservation::Fetch(exchange) = observation else {
        panic!("missing exchange")
    };
    assert_eq!(
        (exchange.row, exchange.payment, exchange.quota),
        (12, hellas_fetch::outcome::Payment::Zero, true)
    );
    let signature = key
        .sign_digest(result.digest(network(), channel.0))
        .unwrap();
    node.store
        .finish(
            channel,
            work,
            GrantOutcome::Failed,
            Some(crate::work_store::grant::SignedResult { result, signature }),
            observation,
            node.now,
        )
        .await
        .unwrap();
    let check = |node: &TestNode| {
        counters(node, 0, 0);
        assert_eq!(node.used(BudgetNode::Machine, Meter::Requests), 1);
        let record = node.store.state().admission(channel, work).unwrap();
        assert_eq!(record.selection, Some(selection));
        assert_eq!(record.exchange, Some(exchange));
    };
    check(&node);
    node.store.rotate().await.unwrap();
    check(&node.reopen().await);
}

#[tokio::test]
async fn an_unpriced_resource_cannot_supply_a_money_budget() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = work_node(directory.path()).build().await;
    let before = node.snapshot();
    assert_err!(
        limit(&mut node.store, 100).await,
        NodeStoreError::Grant(GrantError::Limits)
    );
    assert_eq!(node.snapshot(), before);
}

#[tokio::test]
async fn prices_require_a_bounded_source_meter() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = work_node(directory.path()).build().await;
    for meter in [Meter::InputTokens, Meter::DeviceMillis, Meter::UsdMicros] {
        let mut changed = policy();
        changed.revision.0 += 1;
        changed.pricing = Pricing {
            revision: Revision(2),
            rates: Some(vec![rate(meter, 1, 1)]),
        };
        let before = node.snapshot();
        assert_err!(
            node.store.configure_resource(changed, node.now).await,
            NodeStoreError::Grant(GrantError::Limits)
        );
        assert_eq!(node.snapshot(), before);
    }
}

#[tokio::test]
async fn an_explicitly_free_resource_supports_a_zero_money_budget() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = priced_node(directory.path(), vec![]).await;
    limit(&mut node.store, 0).await.unwrap();
    assert!(
        node.store
            .state()
            .resource(policy().resource)
            .unwrap()
            .supports(Meter::UsdMicros)
    );
}

#[tokio::test]
async fn settlement_uses_the_signed_price() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = priced_node(directory.path(), vec![rate(Meter::OutputTokens, 2, 1)]).await;
    let request = running_request(&mut node, 1).await;
    let original = node
        .store
        .state()
        .policy_for(&request.authorization)
        .unwrap()
        .clone();
    prices(
        &mut node.store,
        vec![rate(Meter::OutputTokens, 10, 1)],
        &[ids::ALLOWANCE],
    )
    .await;

    // The backend's money field is untrusted; verified token usage is rated locally.
    node.finish(
        &request,
        Usage::Observed(Charge([1, 0, 2, 0, 999, 0, 0])),
        false,
    )
    .await;

    counters(&node, 4, 0);
    node.store.rotate().await.unwrap();
    let node = node.reopen().await;
    counters(&node, 4, 0);
    assert_eq!(
        node.store
            .state()
            .policy_for(&request.authorization)
            .unwrap(),
        &original
    );
}

#[tokio::test]
async fn recovery_uses_the_newly_signed_money_bound() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = priced_node(directory.path(), vec![rate(Meter::OutputTokens, 2, 1)]).await;
    let next = prices(
        &mut node.store,
        vec![rate(Meter::OutputTokens, 10, 1)],
        &[ids::ALLOWANCE],
    )
    .await;
    let request = running_request(&mut node, 1).await;
    assert_eq!(
        request.authorization.pricing_revision,
        next.pricing.revision
    );
    counters(&node, 0, 80);

    node.store.rotate().await.unwrap();
    let node = node.reopen().await;

    counters(&node, 80, 0);
}

async fn priced_checkpoint(path: &std::path::Path) -> serde_json::Value {
    let mut node = priced_node(path, rates()).await;
    let request = running_request(&mut node, 1).await;
    prices(
        &mut node.store,
        vec![rate(Meter::OutputTokens, 10, 1)],
        &[ids::ALLOWANCE],
    )
    .await;
    node.finish(
        &request,
        Usage::Observed(Charge([1, 0, 2, 0, 0, 0, 0])),
        false,
    )
    .await;
    serde_json::to_value(node.store.state().snapshot().unwrap()).unwrap()
}

#[tokio::test]
async fn checkpoints_require_a_positive_price_revision_in_every_policy_copy() {
    let directory = tempfile::tempdir().unwrap();
    let checkpoint = priced_checkpoint(directory.path()).await;
    for copy in PolicyCopy::ALL {
        let mut corrupt = checkpoint.clone();
        copy.get_mut(&mut corrupt)["pricing"]["revision"] = 0.into();
        assert_err!(
            super::super::State::restore(serde_json::from_value(corrupt).unwrap()),
            NodeStoreError::Grant(GrantError::Limits)
        );
    }
}

#[tokio::test]
async fn checkpoints_bind_the_frozen_money_bound_to_signed_terms() {
    let directory = tempfile::tempdir().unwrap();
    let mut corrupt = priced_checkpoint(directory.path()).await;
    corrupt["admissions"][0][1]["reserved"][4] = 0.into();
    assert_err!(
        super::super::State::restore(serde_json::from_value(corrupt).unwrap()),
        NodeStoreError::Malformed
    );
}

#[tokio::test]
async fn price_changes_require_the_next_revision() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = priced_node(directory.path(), rates()).await;
    let configured = node
        .store
        .state()
        .resource(policy().resource)
        .unwrap()
        .clone();
    for (revision, rates) in [
        (2, None),
        (1, Some(vec![])),
        (4, Some(vec![])),
        (2, Some(vec![])),
    ] {
        let mut altered = configured.clone();
        altered.revision.0 += 1;
        altered.pricing = Pricing {
            revision: Revision(revision),
            rates,
        };
        let before = node.snapshot();
        assert_err!(node.store.configure_resource(altered, node.now).await,
            NodeStoreError::Grant(GrantError::Revision(old)) if old == configured.pricing.revision);
        assert_eq!(node.snapshot(), before);
    }
}

#[tokio::test]
async fn a_money_bound_overflow_refuses_admission() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = priced_node(
        directory.path(),
        vec![rate(Meter::OutputTokens, u64::MAX, 1)],
    )
    .await;
    let request = node.proposal(FRIEND, ids::ALLOWANCE, 1);
    let before = node.snapshot();
    assert_err!(
        node.accept(FRIEND, ids::FRIEND_GRANT, &request).await,
        NodeStoreError::Grant(GrantError::Limits)
    );
    assert_eq!(node.snapshot(), before);
}

#[tokio::test]
async fn a_verified_money_overflow_saturates_spending() {
    let directory = tempfile::tempdir().unwrap();
    let mut node = priced_node(
        directory.path(),
        vec![rate(Meter::OutputTokens, u64::MAX, 8)],
    )
    .await;
    limit(&mut node.store, u64::MAX).await.unwrap();
    let request = running_request(&mut node, 1).await;
    counters(&node, 0, u64::MAX);

    node.finish(
        &request,
        Usage::Observed(Charge([1, 0, 9, 0, 0, 0, 0])),
        false,
    )
    .await;

    counters(&node, u64::MAX, 0);
    assert!(
        node.store
            .state()
            .resource_health(policy().resource)
            .unwrap()
            .quarantined
    );
    node.store.rotate().await.unwrap();
    let node = node.reopen().await;
    counters(&node, u64::MAX, 0);
    assert!(
        node.store
            .state()
            .resource_health(policy().resource)
            .unwrap()
            .quarantined
    );
}
