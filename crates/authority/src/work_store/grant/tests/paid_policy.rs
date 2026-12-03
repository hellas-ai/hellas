use super::*;
use crate::test_support::common_node::{NoBackend, WorkAdmin};
use hellas_channel::model::work::PaidChannelPolicy;
use hellas_private::StoreLocation;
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
        invocation_policy: policy().paid_invocation_policy(),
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
    let mut unbounded = paid();
    unbounded.invocation_policy = policy().invocation_policy;
    assert!(
        node.reconcile_paid_policy(&admin.caller, GrantId([0; 16]), Some(unbounded))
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

async fn publish(resource: GrantPolicy, invocation_policy: InvocationPolicyFor) -> NodeStoreError {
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
    let admin = WorkAdmin::new(service.clone(), &secret, vec![resource.clone()]).await;
    let mut offer = paid();
    offer.invocation_policy = match invocation_policy {
        InvocationPolicyFor::Grant => resource.invocation_policy.clone(),
        InvocationPolicyFor::Paid => resource.paid_invocation_policy(),
    };
    let error = service
        .node()
        .reconcile_paid_policy(&admin.caller, GrantId([0; 16]), Some(offer))
        .await
        .unwrap_err();
    assert!(service.node().paid_policy().await.unwrap().is_none());
    error
}
enum InvocationPolicyFor {
    Grant,
    Paid,
}

#[tokio::test]
async fn a_paid_responses_offer_must_name_its_resource() {
    let error = publish(policy(), InvocationPolicyFor::Grant).await;
    assert_eq!(
        error.to_string(),
        "a paid Fetch offer must name a configured shared resource"
    );
}

#[tokio::test]
async fn a_paid_offer_refuses_a_resource_with_unrestricted_settings() {
    let mut unrestricted = policy();
    unrestricted.responses.as_mut().unwrap().settings =
        hellas_rpc::protocol::invocation::responses::ResponsesSettings::Unrestricted(
            Default::default(),
        );
    let error = publish(unrestricted, InvocationPolicyFor::Paid).await;
    assert_eq!(
        error.to_string(),
        "a paid offer needs a resource with restricted settings: paid jobs are not metered against an input-token budget"
    );
}

/// A paid HTTP offer is refused when the resource's request checks apply only
/// to grants (a metered resource) or when it promises more than it can deliver.
#[tokio::test]
async fn a_paid_http_offer_refuses_metered_or_undeliverable_resources() {
    use crate::model::grant::resource::AccountingProfile;
    let http = |accounting, max_response_bytes| {
        let mut resource = chat_resource("https://glm.test", 8);
        resource.accounting = accounting;
        resource.max_response_bytes = max_response_bytes;
        let mut policy = policy();
        use_http(&mut policy, resource);
        policy
    };
    for (resource, expected) in [
        (
            http(AccountingProfile::OpenaiChat, 4096),
            "a paid offer cannot sell a metered HTTP resource: its model allow-list and output cap are checked only for grants",
        ),
        (
            http(AccountingProfile::None, 1 << 20),
            "a paid HTTP offer's response cap exceeds what its output bound can deliver",
        ),
    ] {
        let error = publish(resource, InvocationPolicyFor::Paid).await;
        assert_eq!(error.to_string(), expected);
    }
}
