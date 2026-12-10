use super::*;
use crate::test_support::common_node::{NoBackend, WorkAdmin};
use hellas_channel::model::work::PaidChannelPolicy;
use hellas_private::StoreLocation;
use hellas_rpc::protocol::invocation::{Admission, InvocationPolicy, fetch::FetchAdmission};
use std::sync::Arc;
use {
    crate::model::grant::admin::WorkControlCommand,
    hellas_channel::model::paid_policy::OfferPolicy,
    hellas_channel::model::paid_policy::PaidPolicy,
};

fn paid() -> PaidPolicy {
    use hellas_channel::model::paid_policy::{OneWayTerms, Stake};
    use hellas_kernel::ChannelTiming;
    let [a, b] = OneWayTerms {
        price: 10,
        jobs: 10,
        buyer: Stake {
            deposit: 101,
            understate: 101,
            miss: 0,
        },
        provider: Stake::default(),
        violation: 0,
    }
    .sides()
    .unwrap();
    PaidPolicy {
        timing: ChannelTiming {
            admission: 1,
            dispatch: 4,
            delivery: 2,
            grace: 6,
            response: 8,
            filing: 0,
            evidence: 0,
        }
        .into(),
        channel_policy: PaidChannelPolicy::one_way(40, 40),
        invocation_policy: policy().invocation_policy,
        fixed_price: 10,
        offers: OfferPolicy {
            fee_payer: OneWayTerms::FEE_PAYER,
            a,
            b,
            channel_lifetime_blocks: 200,
            max_open_offers: 2,
            min_response_wait_ms: 7_500,
            redelegate_payout: true,
        },
    }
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
    // An offer must name the resource it sells.
    let mut unbound = paid();
    unbound.invocation_policy = policy().invocation_policy;
    fetch_admission(&mut unbound.invocation_policy).resource = None;
    assert!(
        node.reconcile_paid_policy(&admin.caller, GrantId([0; 16]), Some(unbound))
            .await
            .is_err()
    );
    assert!(node.paid_policy().await.unwrap().is_none());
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

async fn publish(resource: GrantPolicy, invocation_policy: InvocationPolicy) -> NodeStoreError {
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
    let admin = WorkAdmin::new(service.clone(), &secret, vec![resource]).await;
    let mut offer = paid();
    offer.invocation_policy = invocation_policy;
    let error = service
        .node()
        .reconcile_paid_policy(&admin.caller, GrantId([0; 16]), Some(offer))
        .await
        .unwrap_err();
    assert!(service.node().paid_policy().await.unwrap().is_none());
    error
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
async fn a_paid_fetch_offer_must_name_its_resource() {
    let mut generic = policy().invocation_policy;
    fetch_admission(&mut generic).resource = None;
    let error = publish(policy(), generic).await;
    assert_eq!(
        error.to_string(),
        "a paid Fetch offer must name a configured shared resource"
    );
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
    terms.operations[0].models = Some(vec!["other".into()]);
    let error = publish(policy(), edited).await;
    assert_eq!(
        error.to_string(),
        "a paid Fetch offer must carry exactly its resource's current terms"
    );
}

/// A metered resource sells under the same terms as a grant; one that
/// promises more response than the offer can deliver is refused.
#[tokio::test]
async fn a_paid_offer_refuses_an_undeliverable_resource() {
    let mut resource = chat_resource("https://glm.test", 8);
    resource.operations[0].max_response_bytes = 1 << 20;
    let mut policy = policy();
    use_http(&mut policy, resource);
    let offer = policy.invocation_policy.clone();
    let error = publish(policy, offer).await;
    assert_eq!(
        error.to_string(),
        "a paid offer's response cap exceeds what its output bound can deliver"
    );
}
