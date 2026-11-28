use super::*;
use hellas_auth::ProducerSigningKey;
use hellas_auth::test_support::actors::{FRIEND, ROOT};
use hellas_channel::model::work::{JobPaymentPolicy, PaidChannelPolicyV1};
use hellas_channel::work_store::discover_setups;
use hellas_kernel::{EdgeValues, Fees, List};
use hellas_private::StoreLocation;
use std::path::Path;

fn signer(seed: u8) -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([seed; 32]).unwrap()
}
fn options(root: &Path) -> ProvisionOptions {
    let key = ProducerSigningKey::from_secret_bytes([0x22; 32]).unwrap();
    let provider = hellas_channel::test_support::enrollment(&key, &key, [7; 32], [3; 32]);
    let location = StoreLocation::for_test(root);
    ProvisionOptions {
        network: NetworkId::new("test-network").unwrap(),
        journal_root: location,
        settlement_key: signer(0x22),
        provider,
        addresses: vec!["127.0.0.1:9000".into()],
        client_principal: FRIEND.principal(),
        client_node: signer(0x21).party_key(),
        peer: [8; 32],
        redelegate_payout: true,
        horizon: BlockHeight::new(200),
        omission_bond: 101,
        payment_funding: Funding::new(
            List::take([CoinId::from_bytes([2; 32]); MAX_PARTY_INPUTS], 1),
            List::empty(CoinId::from_bytes([0; 32])),
        ),
        policy: ProviderChannelPolicy {
            timing: hellas_kernel::WorkPaymentTiming {
                evidence_blocks: 0,
                ..hellas_channel::test_support::channel::TEST_TIMING
            },
            network: NetworkId::new("test-network").unwrap(),
            policy_salt: [9; 32],
            channel_policy: PaidChannelPolicyV1 {
                compute_credit_limit: 40,
                delivery_credit_limit: 40,
            },
            invocation_policy: hellas_channel::test_support::channel::work_policy(),
            payment_policy: JobPaymentPolicy { fixed_price: 10 },
            expected_payment_values: EdgeValues::new(201, 0, Fees::ZERO),
        },
    }
}
fn planned(options: &ProvisionOptions, held: &[SetupState]) -> Result<Offer> {
    Offer::plan(options.clone(), ROOT.principal(), held)
}

#[tokio::test]
async fn offer_peer_policy_and_funding_are_durable_in_one_record() {
    let dir = tempfile::tempdir().unwrap();
    let options = options(&dir.path().join("journal"));
    let offered = planned(&options, &[])
        .unwrap()
        .journal(&std::sync::atomic::AtomicBool::new(false))
        .await
        .unwrap();
    offered.offer.check().unwrap();
    assert_eq!(offered.offer.offer().stake, None);
    let mut store = open_provider_journal(&options.journal_root, options.network, offered.setup_id)
        .await
        .unwrap();
    assert_eq!(store.len(), 1, "the offer is one durable record");
    let (peer, offer) = store.state().offer().unwrap();
    assert_eq!(*peer, options.peer);
    assert_eq!(*offer, offered.offer);
    assert_eq!(offer.offer().policy, options.policy);
    assert_eq!(offer.offer().payment_funding, options.payment_funding);
    assert_eq!(
        offer.offer().proposal.provider().owner().to_bytes(),
        *ROOT.principal().as_bytes()
    );
    assert_eq!(
        offer.offer().proposal.client().owner().to_bytes(),
        *FRIEND.principal().as_bytes()
    );
    store.rotate().await.unwrap();
    drop(store);
    let reopened = open_provider_journal(&options.journal_root, options.network, offered.setup_id)
        .await
        .unwrap();
    assert_eq!(
        reopened.state().offer().unwrap().1.encode().unwrap(),
        offered.offer.encode().unwrap()
    );
    drop(reopened);
    let location = StoreLocation::for_test(&options.journal_root);
    assert_eq!(
        discover_setups(&location, options.network)
            .await
            .unwrap()
            .setups
            .len(),
        1
    );
}

#[tokio::test]
async fn every_unanswered_offer_reserves_its_coins_before_another_offer_is_signed() {
    let dir = tempfile::tempdir().unwrap();
    let first = options(dir.path());
    let offered = planned(&first, &[])
        .unwrap()
        .journal(&std::sync::atomic::AtomicBool::new(false))
        .await
        .unwrap();
    let location = StoreLocation::for_test(dir.path());
    let store = open_provider_journal(&location, first.network, offered.setup_id)
        .await
        .unwrap();
    let held = store.state().clone();
    let mut second = options(dir.path());
    second.client_node = signer(0x23).party_key();
    assert!(
        matches!(planned(&second, &[held]), Err(ProvisionError::ReservedCoin { coin, .. }) if coin == *first.payment_funding.maker().iter().next().unwrap())
    );
    assert_eq!(store.len(), 1);
}

#[tokio::test]
async fn a_crash_after_creating_an_unsigned_header_does_not_block_discovery_or_retry() {
    let dir = tempfile::tempdir().unwrap();
    let options = options(dir.path());
    let candidate = planned(&options, &[]).unwrap();
    let location = StoreLocation::for_test(dir.path());
    drop(
        open_provider_journal(&location, options.network, candidate.proposal.setup_id())
            .await
            .unwrap(),
    );
    let found = discover_setups(&location, options.network).await.unwrap();
    assert!(found.setups.is_empty() && found.unidentified.is_empty());
    let offered = planned(&options, &[])
        .unwrap()
        .journal(&std::sync::atomic::AtomicBool::new(false))
        .await
        .unwrap();
    assert_eq!(offered.setup_id, candidate.proposal.setup_id());
    let found = discover_setups(&location, options.network).await.unwrap();
    assert_eq!(found.setups.len(), 1);
    assert!(found.unidentified.is_empty());
}

#[tokio::test]
async fn signed_offer_rejects_changed_policy_funding_enrollment_and_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let options = options(dir.path());
    let offered = planned(&options, &[])
        .unwrap()
        .journal(&std::sync::atomic::AtomicBool::new(false))
        .await
        .unwrap();
    let original = serde_json::to_value(&offered.offer).unwrap();
    for field in [
        "policy",
        "omission_bond",
        "payment_funding",
        "provider",
        "addresses",
    ] {
        let mut changed = original.clone();
        match field {
            "policy" => changed["offer"][field]["payment_policy"]["fixed_price"] = 9.into(),
            "omission_bond" => changed["offer"][field] = 102.into(),
            "addresses" => changed["offer"][field] = serde_json::json!(["127.0.0.1:9001"]),
            _ => {
                let bytes = changed["offer"][field].as_array_mut().unwrap();
                bytes[0] = ((bytes[0].as_u64().unwrap() + 1) % 256).into();
            }
        }
        if let Ok(signed) =
            serde_json::from_value::<hellas_channel::model::offer::SignedPaidOffer>(changed)
        {
            assert!(signed.check().is_err(), "mutated {field}");
        }
    }
}

#[tokio::test]
async fn unfinished_offer_with_spent_funding_is_not_reused_after_settlement() {
    use hellas_chain::{LatestBlock, WorkChannelQuery, WorkChannelSnapshot};
    let root = tempfile::tempdir().unwrap();
    let options = options(root.path());
    let offered = planned(&options, &[])
        .unwrap()
        .journal(&std::sync::atomic::AtomicBool::new(false))
        .await
        .unwrap();
    let store = open_provider_journal(&options.journal_root, options.network, offered.setup_id)
        .await
        .unwrap();
    let state = store.state();
    assert!(state.end().is_none());
    assert!(state.origin().is_none());
    let funding = state.funding_coins();
    let snapshot = |live| {
        WorkChannelSnapshot::new(
            WorkChannelQuery {
                bond_edge: state.bond_edge(),
                payment_edge: state.payment_edge(),
                funding: funding.clone(),
            },
            LatestBlock {
                height: 100,
                payload: [0; 32].into(),
                state_root: [0; 32].into(),
                finalization: vec![],
            },
            0,
            None,
            None,
            [None; 2],
            None,
            live,
        )
    };
    // An unanswered offer still reserves its payment funding before its horizon.
    assert!(offer_is_live(state, &snapshot(funding.clone())).unwrap());
    // The provider missed completion before stopping. Both edges have since
    // settled, and the old funding is spent, though the offer horizon is future.
    assert!(!offer_is_live(state, &snapshot(BTreeSet::new())).unwrap());
}
