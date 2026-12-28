use super::*;
use hellas_auth::ProducerSigningKey;
use hellas_auth::test_support::actors::{FRIEND, ROOT};
use hellas_channel::model::work::PaidChannelPolicy;
use hellas_channel::work_store::discover_setups;
use hellas_kernel::List;
use hellas_private::StoreLocation;
use std::path::Path;

fn signer(seed: u8) -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([seed; 32]).unwrap()
}
fn options(root: &Path) -> ProvisionOptions {
    let key = ProducerSigningKey::from_secret_bytes([0x22; 32]).unwrap();
    let provider = hellas_channel::test_support::enrollment(&key, &key, [7; 32], [3; 32]);
    let location = StoreLocation::for_test(root);
    let network = NetworkId::new("test-network").unwrap();
    let policy = ProviderChannelPolicy {
        timing: hellas_channel::test_support::channel::TEST_TIMING,
        network,
        policy_salt: [9; 32],
        channel_policy: PaidChannelPolicy::one_way(40, 40),
        invocation_policy: hellas_channel::test_support::channel::work_policy(),
        fixed_price: 10,
    };
    let parties = Parties::new(
        PartyKeys::new(
            Key::from_bytes(*FRIEND.principal().as_bytes()),
            signer(0x21).party_key(),
            CoinDelegation::Plain(signer(0x21).party_key()),
        ),
        PartyKeys::new(
            Key::from_bytes(*ROOT.principal().as_bytes()),
            signer(0x22).party_key(),
            CoinDelegation::None,
        ),
    );
    let terms = policy.payment_terms(
        parties,
        BlockHeight::new(200),
        hellas_channel::test_support::channel::payment_terms().side,
        Side::A,
    );
    let funding = Funding::new(
        List::take([CoinId::from_bytes([2; 32]); MAX_PARTY_INPUTS], 1),
        List::take([CoinId::from_bytes([3; 32]); MAX_PARTY_INPUTS], 1),
    );
    ProvisionOptions {
        proposal: ChannelSetup::offer(network, funding, terms).unwrap(),
        journal_root: location,
        settlement_key: signer(0x22),
        provider,
        addresses: vec!["127.0.0.1:9000".into()],
        peer: [8; 32],
        policy,
    }
}
fn planned(options: &ProvisionOptions, held: &[SetupState]) -> Result<Offer> {
    Offer::plan(options.clone(), held)
}

#[tokio::test]
async fn offer_peer_policy_and_funding_are_durable_in_one_record() {
    let dir = tempfile::tempdir().unwrap();
    let options = options(&dir.path().join("journal"));
    let (mut store, offered) = planned(&options, &[]).unwrap().journal().await.unwrap();
    offered.check().unwrap();
    assert_eq!(offered.offer().proposal.terms(), options.proposal.terms());
    assert_eq!(store.revision(), 1, "the offer is one durable record");
    let (peer, offer) = store.state().offer().unwrap();
    assert_eq!(*peer, options.peer);
    assert_eq!(*offer, offered);
    assert_eq!(offer.offer().policy, options.policy);
    assert_eq!(offer.offer().proposal.funding(), options.proposal.funding());
    assert_eq!(
        offer
            .offer()
            .proposal
            .parties()
            .get(Side::B)
            .owner()
            .to_bytes(),
        *ROOT.principal().as_bytes()
    );
    assert_eq!(
        offer
            .offer()
            .proposal
            .parties()
            .get(Side::A)
            .owner()
            .to_bytes(),
        *FRIEND.principal().as_bytes()
    );
    store.close().await;
    drop(store);
    let reopened = open_provider_journal(
        &options.journal_root,
        options.proposal.network(),
        options.proposal.setup_id(),
    )
    .await
    .unwrap();
    assert_eq!(
        reopened.state().offer().unwrap().1.encode().unwrap(),
        offered.encode().unwrap()
    );
    drop(reopened);
    let location = StoreLocation::for_test(&options.journal_root);
    assert_eq!(
        discover_setups(&location, options.proposal.network())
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
    let (store, _) = planned(&first, &[]).unwrap().journal().await.unwrap();
    let held = store.state().clone();
    let mut second = options(dir.path());
    let mut terms = *second.proposal.terms();
    terms.horizon = BlockHeight::new(201);
    second.proposal = ChannelSetup::offer(
        second.proposal.network(),
        second.proposal.funding().clone(),
        terms,
    )
    .unwrap();
    assert!(
        matches!(planned(&second, &[held]), Err(ProvisionError::ReservedCoin { coin, .. }) if coin == *first.proposal.funding().get(hellas_kernel::Side::A).iter().next().unwrap())
    );
    assert_eq!(store.revision(), 1);
}

#[tokio::test]
async fn a_crash_after_creating_an_unsigned_header_does_not_block_discovery_or_retry() {
    let dir = tempfile::tempdir().unwrap();
    let options = options(dir.path());
    let location = StoreLocation::for_test(dir.path());
    drop(
        open_provider_journal(
            &location,
            options.proposal.network(),
            options.proposal.setup_id(),
        )
        .await
        .unwrap(),
    );
    let found = discover_setups(&location, options.proposal.network())
        .await
        .unwrap();
    assert!(found.setups.is_empty() && found.unidentified.is_empty());
    let (store, _) = planned(&options, &[]).unwrap().journal().await.unwrap();
    assert_eq!(store.state().setup_id(), options.proposal.setup_id());
    drop(store);
    let found = discover_setups(&location, options.proposal.network())
        .await
        .unwrap();
    assert_eq!(found.setups.len(), 1);
    assert!(found.unidentified.is_empty());
}

#[tokio::test]
async fn signed_offer_rejects_changed_policy_funding_enrollment_and_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let options = options(dir.path());
    let (_, offered) = planned(&options, &[]).unwrap().journal().await.unwrap();
    let original = serde_json::to_value(&offered).unwrap();
    for field in ["policy", "proposal", "provider", "addresses"] {
        let mut changed = original.clone();
        match field {
            "policy" => changed["offer"][field]["fixed_price"] = 9.into(),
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
    let (store, _) = planned(&options, &[]).unwrap().journal().await.unwrap();
    let state = store.state();
    assert!(state.end().is_none());
    assert!(state.origin().is_none());
    let funding = state.funding_coins();
    let snapshot = |live| {
        WorkChannelSnapshot::new(
            WorkChannelQuery {
                edge: state.edge().unwrap(),
                funding: funding.clone(),
            },
            LatestBlock {
                height: 100,
                payload: [0; 32].into(),
                state_root: [0; 32].into(),
                finalization: vec![],
            },
            hellas_channel::test_support::channel::now_ms(),
            None,
            None,
            live,
        )
        .unwrap()
    };
    // An unanswered offer still reserves its payment funding before its horizon.
    assert!(offer_is_live(state, &snapshot(funding.clone()), 100, 0).unwrap());
    // The provider missed completion before stopping. The channel has since
    // settled, and the old funding is spent, though the offer horizon is future.
    assert!(!offer_is_live(state, &snapshot(BTreeSet::new()), 100, 0).unwrap());
}

#[tokio::test]
async fn offer_liveness_requires_the_height_in_the_provider_journal() {
    use crate::provider::tests::node::{open_channel, write_setup_journal};
    use hellas_chain::{LatestBlock, WorkChannelSnapshot};
    use hellas_channel::test_support::channel::{payload_at, payment_object_for, provider};
    let root = tempfile::tempdir().unwrap();
    let setup = write_setup_journal(root.path()).await;
    let origin = setup.origin().unwrap();
    let mount = MountedWork::default();
    let snapshot = |height, payment| {
        WorkChannelSnapshot::new(
            WorkChannelQuery {
                edge: origin.edge,
                funding: setup.funding_coins(),
            },
            LatestBlock {
                height,
                payload: payload_at(height).into(),
                state_root: [0; 32].into(),
                finalization: vec![],
            },
            0,
            payment,
            None,
            BTreeSet::new(),
        )
        .unwrap()
    };
    let live = snapshot(
        origin.height,
        Some(payment_object_for(*setup.bundle().unwrap().terms())),
    );
    let before_open = snapshot(origin.height - 1, None);
    let required = journal_height(&mount.mounted, &setup).await.unwrap();
    assert!(offer_is_live(&setup, &live, required, required).unwrap());
    assert_eq!(
        ChainNotReady::from_status(
            &offer_is_live(&setup, &before_open, required, required).unwrap_err()
        ),
        Some(ChainNotReady::BehindJournal {
            height: origin.height - 1,
            required: origin.height
        })
    );

    let channel = WorkService::close_only(
        hellas_channel::test_support::context(),
        CloseEndpoint::new(open_channel(root.path()).await, provider()).unwrap(),
    );
    mount
        .mount(PeerId::from_bytes([1; 32]), &channel)
        .await
        .unwrap();
    let closed = snapshot(origin.height + 1, None);
    channel
        .observe_absence(origin.edge, &closed.observed_channel())
        .await
        .unwrap();
    let required = journal_height(&mount.mounted, &setup).await.unwrap();
    for (snapshot, tip) in [(&live, required), (&closed, origin.height)] {
        let status = offer_is_live(&setup, snapshot, tip, required).unwrap_err();
        assert_eq!(
            ChainNotReady::from_status(&status),
            Some(ChainNotReady::BehindJournal {
                height: origin.height,
                required: origin.height + 1
            })
        );
    }
    assert!(!offer_is_live(&setup, &closed, required, required).unwrap());
}

#[tokio::test]
async fn redial_timeout_returns_timed_out_while_connect_error_returns_unavailable() {
    use hellas_chain::genesis::{Chain, ChainProfile};
    use hellas_channel::test_support::{channel::anchor_at, context};
    use hellas_channel::work::{AnchorCertification as Cert, OBSERVATION_MAX_AGE};
    use std::time::Duration;
    use tokio::io::AsyncReadExt as _;
    use tokio_tungstenite::accept_async_with_config as accept_ws;

    async fn wt<T>(s: u64, f: impl Future<Output = T>) -> T {
        let d = Duration::from_secs(s);
        tokio::select! { o = f => o, () = context().sleep(d) => panic!("timeout") }
    }
    let case = |stall: bool| async move {
        let (root, ctx) = (tempfile::tempdir().unwrap(), context());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", l.local_addr().unwrap());
        let p = ChainProfile::known(Chain::Devnet);
        let p = p.with_validators(vec![url.clone()]).unwrap();
        let v = Arc::new(hellas_chain::proof_verify::ProofVerifier::for_profile(&p).unwrap());
        let loc = StoreLocation::for_test(root.path());
        let chain = crate::work_config::WorkConfig::for_chain(p, &loc).unwrap();
        let (_, rx) = tokio::sync::watch::channel(WorkSettings {
            chain,
            addresses: vec![],
        });
        let offers = OfferChain::new(rx, context());
        let srv = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let ws = accept_ws(s, Some(hellas_wire::ws::websocket_config()))
                .await
                .unwrap();
            drop(hellas_wire::ws::accept_upgraded(ws, None).unwrap());
            if stall {
                let (mut s2, _) = l.accept().await.unwrap();
                let _ = s2.read_to_end(&mut Vec::new()).await;
            }
        });
        let abort = srv.abort_handle();
        let c = wt(5, RemoteLightClient::connect(url, v)).await.unwrap();
        wt(5, c.carrier_closed()).await;
        if !stall {
            wt(5, srv).await.unwrap();
        }
        offers.source.lock().await.client = Some(c);
        let t0 = ctx.current();
        let cert = wt(20, offers.certifies(anchor_at(1))).await;
        let want = [Cert::Unavailable, Cert::TimedOut][stall as usize];
        let fast =
            !stall || ctx.current().duration_since(t0).unwrap_or_default() < OBSERVATION_MAX_AGE;
        assert!(cert == want && fast && offers.source.lock().await.client.is_none());
        abort.abort();
    };
    tokio::join!(case(true), case(false));
}
