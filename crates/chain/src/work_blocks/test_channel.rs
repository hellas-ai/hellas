//! A single funded channel used in setup and full-node watcher tests.
use crate::domain::{SettlementKey, TEST_NETWORK, genesis_object_id};
use hellas_channel::{
    model::{
        bundle::ChannelSetup,
        setup::{ProviderChannelPolicy, WorkChannelDescriptor},
        work::PaidChannelPolicy,
    },
    test_support::channel::{content_store, work_policy},
    work_store::{SetupRecord, SetupStore},
};
use hellas_kernel::{
    Authority, BlockHeight, ChannelTiming, CoinId, Funding, List, MAX_PARTY_INPUTS, Parties,
    PartyAuth, PartyKeys, Penalty, PenaltyRoute, Secp256k1Signer, Secp256k1Verifier, Side,
    SideTerms,
};
use std::path::Path;

pub(crate) const PRICE: u64 = 10;

pub(crate) fn signer(side: Side) -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([[0x21, 0x22][side.index()]; 32]).unwrap()
}

pub(crate) fn allocations() -> [(SettlementKey, u64); 2] {
    Side::ALL.map(|side| {
        (
            SettlementKey::from(signer(side).party_key()),
            [100, 12][side.index()],
        )
    })
}

pub(crate) fn offer(coins: &[(SettlementKey, u64)]) -> (ChannelSetup, WorkChannelDescriptor) {
    let policy = ProviderChannelPolicy {
        network: TEST_NETWORK,
        policy_salt: [0x5a; 32],
        channel_policy: PaidChannelPolicy::one_way(40, 40),
        invocation_policy: work_policy(),
        fixed_price: PRICE,
        timing: ChannelTiming {
            admission: 4,
            dispatch: 4,
            delivery: 2,
            grace: 6,
            response: 3,
            filing: 0,
            evidence: 0,
        },
    };
    let parties = Side::ALL.map(|side| PartyKeys::sole(signer(side).party_key()));
    let side = [(90, 10, 0), (0, 12, PRICE)].map(|(cap, deposit, job_price_max)| SideTerms {
        cap,
        deposit,
        job_price_max,
        penalty: Penalty {
            understate: 3,
            violation: 0,
            miss: 2,
        },
        route: PenaltyRoute {
            award: deposit,
            remainder: None,
        },
    });
    let terms = policy.payment_terms(
        Parties::new(parties[0], parties[1]),
        BlockHeight::new(32),
        side,
        Side::A,
    );
    let [a, b] = Side::ALL.map(|side| {
        let owner = SettlementKey::from(signer(side).party_key());
        let index =
            u16::try_from(coins.iter().position(|(key, _)| *key == owner).unwrap()).unwrap();
        let coin = CoinId::from_bytes(genesis_object_id(index).into());
        List::take([coin; MAX_PARTY_INPUTS], 1)
    });
    let setup = ChannelSetup::offer(TEST_NETWORK, Funding::new(a, b), terms).unwrap();
    let descriptor = policy.admit(setup.edge(), terms).unwrap();
    (setup, descriptor)
}

/// Stores all three revisions, with the descriptor alongside the first executable authorization.
pub(crate) async fn journal(
    root: &Path,
    side: Side,
    offered: &ChannelSetup,
    descriptor: &WorkChannelDescriptor,
) -> SetupStore {
    let mut store = reopen(root, side, offered).await;
    if store.state().revision().is_some() {
        return store;
    }
    let verifier = Secp256k1Verifier::new();
    let mut bundle = offered.clone();
    store
        .commit(
            SetupRecord::Bundle {
                bundle: bundle.encode(),
            },
            &verifier,
        )
        .await
        .unwrap();
    for author in Side::ALL {
        let auth = PartyAuth::owner(signer(author).sign(bundle.consent(author, Authority::Owner)));
        bundle = bundle.sign(author, auth).unwrap();
        let record = if author == side {
            SetupRecord::ArmedBundle {
                bundle: bundle.encode(),
                close_descriptor: Box::new(descriptor.clone()),
            }
        } else {
            SetupRecord::Bundle {
                bundle: bundle.encode(),
            }
        };
        store.commit(record, &verifier).await.unwrap();
    }
    store
}

pub(crate) async fn reopen(root: &Path, side: Side, setup: &ChannelSetup) -> SetupStore {
    let location = hellas_private::StoreLocation::for_test(root);
    let mut store = SetupStore::open(
        &location,
        TEST_NETWORK,
        setup.setup_id(),
        side,
        &Secp256k1Verifier::new(),
    )
    .await
    .unwrap();
    let content = content_store(root).await;
    content.finish_recovery().await.unwrap();
    store.set_content_store(content);
    store
}
