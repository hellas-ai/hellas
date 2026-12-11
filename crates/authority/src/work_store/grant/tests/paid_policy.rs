use super::*;
use crate::test_support::common_node::{NoBackend, WorkAdmin};
use hellas_private::StoreLocation;
use hellas_rpc::protocol::invocation::{Admission, InvocationPolicy, fetch::FetchAdmission};
use std::sync::Arc;
use {
    crate::model::grant::admin::WorkControlCommand, hellas_channel::model::paid_policy::PaidPolicy,
};

fn paid() -> PaidPolicy {
    crate::test_support::common_node::fixed_price_offer(policy().invocation_policy)
}

#[test]
fn covered_deposit_and_award_default_and_invalid_offers_are_refused() {
    let original = paid();
    let mut json = serde_json::to_value(&original).unwrap();
    let a = json["offers"]["a"].as_object_mut().unwrap();
    a.remove("deposit");
    a.remove("route");
    json["offers"]
        .as_object_mut()
        .unwrap()
        .remove("redelegate_payout");
    let decoded: PaidPolicy = serde_json::from_value(json).unwrap();
    assert_eq!(decoded, original);
    for invalid in [0, 1, 2, 3, 4] {
        let mut p = original.clone();
        match invalid {
            0 => p.offers.max_open_offers = 0,
            1 => p.offers.a.cap = 0,
            2 => p.offers.b.job_price_max = 0,
            3 => p.timing.admission = 0,
            _ => p.timing.evidence = Some(1),
        }
        assert!(p.check().is_err());
    }
}

#[test]
fn only_owner_configuration_may_omit_block_windows() {
    let mut p = paid();
    p.timing.response = None;
    p.timing.filing = None;
    p.timing.evidence = None;
    p.offers.b.deposit = 10;
    p.offers.b.route.award = 10;
    p.offers.b.penalty.violation = 10;
    let resolved = p.timing.resolve(p.staked(), Some(2000)).unwrap();
    assert_eq!(
        (resolved.response, resolved.filing, resolved.evidence),
        (300, 1800, 1807)
    );
    assert!(p.timing.resolve(p.staked(), None).is_none());
    let stored = hellas_channel::model::paid_policy::StoredPaidPolicy {
        enabled: true,
        revision: Revision(1),
        policy_salt: [0; 32],
        policy: p,
    };
    let provider = stored.provider_policy(network(), Some(2000)).unwrap();
    let mut json = serde_json::to_value(provider).unwrap();
    json["timing"].as_object_mut().unwrap().remove("response");
    assert!(
        serde_json::from_value::<hellas_channel::model::setup::ProviderChannelPolicy>(json)
            .is_err()
    );
}

#[tokio::test]
async fn paid_policy_requires_owner_passkey_and_current_revision_and_survives_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let (store, secret) = setup_with_credential(dir.path()).await;
    let service = crate::grant_service::GrantService::new(
        store,
        Arc::new(principal(2).1),
        NoBackend,
        vec![],
        hellas_channel::test_support::context(),
        crate::test_support::content_store(dir.path()).await,
    )
    .unwrap();
    let admin = WorkAdmin::new(service.clone(), &secret, vec![policy()]).await;
    let node = service.node();
    let command = |revision| WorkControlCommand::SetPaidPolicy {
        expected_revision: Revision(revision),
        policy: Box::new(paid()),
    };
    let daily_key = device(admin.caller.subject());
    let daily = node
        .authenticate_session(&secret, crate::node::SessionKey::Node(&daily_key))
        .await
        .unwrap();
    assert!(matches!(
        admin
            .service
            .execute(&daily, GrantId([0; 16]), command(0))
            .await,
        Err(NodeStoreError::Authority(
            hellas_auth::authority::AuthorityError::StepUp
        ))
    ));
    admin.command(command(0)).await.unwrap();
    let first = node.paid_policy().await.unwrap().unwrap();
    assert_eq!(first.policy, paid());
    assert_eq!(first.revision, Revision(1));
    let before = node.configuration().await.unwrap().unwrap();
    let mut sibling = policy();
    sibling.name = "sibling".into();
    sibling.resource = ResourceId(Digest::hash(b"sibling"));
    let terms = sibling.http().unwrap().clone();
    crate::test_support::use_http(&mut sibling, terms);
    let replacement = crate::test_support::common_node::configuration(vec![sibling]);
    assert!(
        node.configure_startup(before.clone(), &replacement)
            .await
            .is_err()
    );
    assert!(node.configuration().await.unwrap() == Some(before));

    assert!(matches!(
        node.reconcile_paid_policy(&daily, GrantId([0; 16]), Some(paid()))
            .await,
        Err(NodeStoreError::Authority(
            hellas_auth::authority::AuthorityError::StepUp
        ))
    ));
    node.reconcile_paid_policy(&admin.caller, GrantId([0; 16]), Some(paid()))
        .await
        .unwrap();
    assert_eq!(node.paid_policy().await.unwrap(), Some(first.clone()));
    let mut invalid = paid();
    invalid.offers.max_open_offers = 0;
    assert!(
        node.reconcile_paid_policy(&admin.caller, GrantId([0; 16]), Some(invalid))
            .await
            .is_err()
    );
    assert_eq!(node.paid_policy().await.unwrap(), Some(first.clone()));

    assert!(matches!(
        admin.command(command(0)).await,
        Err(NodeStoreError::Authority(
            hellas_auth::authority::AuthorityError::Revision
        ))
    ));
    assert_eq!(node.paid_policy().await.unwrap(), Some(first.clone()));
    admin.command(command(1)).await.unwrap();
    assert_eq!(node.paid_policy().await.unwrap(), Some(first.clone()));
    let mut changed = paid();
    changed.offers.max_open_offers += 1;
    admin
        .command(WorkControlCommand::SetPaidPolicy {
            expected_revision: Revision(1),
            policy: Box::new(changed),
        })
        .await
        .unwrap();
    let current = node.paid_policy().await.unwrap().unwrap();
    assert_eq!(current.revision, Revision(2));
    assert_ne!(current.policy_salt, first.policy_salt);
    assert!(
        admin
            .service
            .execute(
                &daily,
                GrantId([0; 16]),
                WorkControlCommand::DisablePaidPolicy {
                    expected_revision: Revision(2)
                }
            )
            .await
            .is_err()
    );
    admin
        .command(WorkControlCommand::DisablePaidPolicy {
            expected_revision: Revision(2),
        })
        .await
        .unwrap();
    let disabled = node.paid_policy().await.unwrap().unwrap();
    assert!(!disabled.enabled);
    assert_eq!(disabled.revision, Revision(3));
    assert_eq!(disabled.policy_salt, current.policy_salt);
    admin
        .command(WorkControlCommand::DisablePaidPolicy {
            expected_revision: Revision(3),
        })
        .await
        .unwrap();
    node.reconcile_paid_policy(&admin.caller, GrantId([0; 16]), None)
        .await
        .unwrap();
    assert_eq!(node.paid_policy().await.unwrap(), Some(disabled));
    node.reconcile_paid_policy(&admin.caller, GrantId([0; 16]), Some(paid()))
        .await
        .unwrap();
    let current = node.paid_policy().await.unwrap().unwrap();
    assert!(current.enabled);
    assert_eq!(current.revision, Revision(4));

    let held = node.writer().await.unwrap();
    let restored =
        crate::work_store::grant::State::restore(held.state().snapshot().unwrap()).unwrap();
    assert_eq!(restored.paid_policy(), Some(&current));
    drop(held);
    drop(admin);
    drop(service);
    drop(node);
    let location = StoreLocation::for_test(dir.path());
    let reopened = NodeStore::open(&location, network(), None, UnixMillis(1000))
        .await
        .unwrap();
    assert_eq!(reopened.state().paid_policy(), Some(&current));
}

async fn publish(
    resource: GrantPolicy,
    invocation_policy: InvocationPolicy,
) -> Result<(), NodeStoreError> {
    let dir = tempfile::tempdir().unwrap();
    crate::test_support::common_node::publish_fixed_price_offer(
        dir.path(),
        resource,
        invocation_policy,
    )
    .await
}

fn fetch_admission(policy: &mut InvocationPolicy) -> &mut FetchAdmission {
    policy
        .admissions
        .iter_mut()
        .find_map(|entry| match entry {
            Admission::Fetch { admission } => Some(admission),
            _ => None,
        })
        .unwrap()
}

#[tokio::test]
async fn generic_paid_egress_needs_no_resource_credential() {
    let mut generic = policy().invocation_policy;
    let admission = fetch_admission(&mut generic);
    admission.resource = None;
    admission.route = hellas_rpc::protocol::invocation::fetch::FetchRoutePolicy::open_fetch(
        true,
        vec!["glm.test".into()],
    );
    let mut configured = policy();
    let mut terms = chat_resource("https://glm.test", 8);
    terms.operations[0].replace = vec!["authorization".into()];
    use_http(&mut configured, terms.clone());
    publish(configured, generic.clone()).await.unwrap();
    let mut http = http_body(&terms, PROPOSAL_BODY);
    http.tls.as_mut().unwrap().spki_sha256 = vec!["22".repeat(32)];
    let caller = hellas_auth::ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
    let runner = hellas_auth::ProducerSigningKey::from_secret_bytes([0x22; 32]).unwrap();
    let contract = hellas_rpc::FetchContract::http().unwrap();
    let events = hellas_rpc::fetch::build_input_events_with_retention(
        hellas_rpc::fetch::FetchTarget::Generic,
        "http",
        "fetch",
        &serde_json::to_vec(&http).unwrap(),
        contract.manifest_id(),
        hellas_rpc::Assurance::ProducerSigned,
        &caller,
        hellas_rpc::Retention::Ephemeral,
    )
    .unwrap();
    let input = hellas_rpc::protocol::invocation::fetch::prepare(
        &events,
        &contract,
        runner.public_key(),
        generic.canonical_bytes().unwrap(),
        [1; 32],
    )
    .unwrap();
    let ready = hellas_channel::test_support::channel::ready();
    let a = hellas_channel::job::propose(
        ready.channel(),
        hellas_kernel::Side::B,
        &generic,
        10,
        &input,
        1,
        hellas_channel::test_support::channel::anchor_at(
            hellas_channel::test_support::channel::CURSOR,
        ),
    )
    .unwrap();
    let facts =
        hellas_channel::job::check_paid_input(ready.channel(), &a, &generic, &input).unwrap();
    assert_eq!(a.price, 10);
    assert_eq!(facts.fetch().unwrap().dispatch(&generic).unwrap().1, None);
}

/// A buyer is held to the resource's current operations, not a copy the
/// offer edited.
#[tokio::test]
async fn a_paid_fetch_offer_must_carry_its_resource_terms() {
    let mut edited = policy().invocation_policy;
    let terms = &mut fetch_admission(&mut edited)
        .resource
        .as_mut()
        .unwrap()
        .terms;
    terms.operations[0].models = Some(vec!["other".into()].into());
    let error = publish(policy(), edited).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "a paid Fetch offer must carry exactly its resource's current terms"
    );
}

/// A metered resource sells under the same terms as a grant; one that
/// promises more response than the offer can deliver is refused.
#[tokio::test]
async fn grants_and_paid_offers_refuse_an_undeliverable_resource() {
    let mut resource = chat_resource("https://glm.test", 8);
    let mut grant = policy();
    let (limits, output_bytes) = hellas_rpc::http_fetch::response_bounds().unwrap();
    fetch_admission(&mut grant.invocation_policy).limits = limits;
    grant.invocation_policy.limits.max_output_bytes = output_bytes;
    resource.operations[0].max_response_bytes = hellas_fetch::http::MAX_HTTP_RESPONSE_BYTES;
    use_http(&mut grant, resource);
    grant.validate().unwrap();
    publish(grant.clone(), grant.invocation_policy.clone())
        .await
        .unwrap();
    let mut offer = grant.invocation_policy.clone();
    offer.limits.max_output_bytes -= 1;
    assert_eq!(
        offer.validate().unwrap_err().to_string(),
        "Fetch response bound exceeds deliverable output"
    );
    assert!(publish(grant.clone(), offer.clone()).await.is_err());
    grant.invocation_policy = offer;
    assert!(grant.validate().is_err());
}
