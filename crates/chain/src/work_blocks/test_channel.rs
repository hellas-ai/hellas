//! A single funded channel used in setup and full-node watcher tests.
use crate::domain::{SettlementKey, TEST_NETWORK, genesis_object_id};
use hellas_channel::{
    model::{
        bundle::ChannelSetup,
        offer::SignedPaidOffer,
        paid_policy::{OneWayTerms, Stake},
        setup::ProviderChannelPolicy,
        work::PaidChannelPolicy,
    },
    test_support::channel::{receive_setup, setup_resources, setups, signed_offer, work_policy},
    work_store::SetupDriver,
};
use hellas_kernel::{
    Authority, BlockHeight, ChannelTiming, CoinId, Funding, List, MAX_PARTY_INPUTS, Parties,
    PartyAuth, PartyKeys, Secp256k1Signer, Side,
};
use hellas_wire::peers::PeerId;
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

pub(crate) fn offer(coins: &[(SettlementKey, u64)]) -> SignedPaidOffer {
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
    let stake = |deposit| Stake {
        deposit,
        understate: 3,
        miss: 2,
    };
    let side = OneWayTerms {
        price: PRICE,
        jobs: 9,
        buyer: stake(10),
        provider: stake(12),
        violation: 0,
    }
    .sides()
    .unwrap();
    let terms = policy.payment_terms(
        Parties::new(parties[0], parties[1]),
        BlockHeight::new(32),
        side,
        OneWayTerms::FEE_PAYER,
    );
    let [a, b] = Side::ALL.map(|side| {
        let owner = SettlementKey::from(signer(side).party_key());
        let index =
            u16::try_from(coins.iter().position(|(key, _)| *key == owner).unwrap()).unwrap();
        let coin = CoinId::from_bytes(genesis_object_id(index).into());
        List::take([coin; MAX_PARTY_INPUTS], 1)
    });
    let setup = ChannelSetup::offer(TEST_NETWORK, Funding::new(a, b), terms).unwrap();
    signed_offer(setup, policy)
}

/// `side`'s opening of `offer`'s channel, signed by both.
pub(crate) async fn opening(root: &Path, side: Side, offer: &SignedPaidOffer) -> SetupDriver {
    let resources = setup_resources(root, signer(side)).await;
    resources.content.finish_recovery().await.unwrap();
    let peer = PeerId::from_bytes([7; 32]);
    let setups = setups(root, side);
    let created = setups.create(peer, offer.clone(), resources).await;
    let (opening, _) = created.unwrap();
    let mut bundle = offer.offer().proposal.clone();
    for author in Side::ALL {
        let auth = PartyAuth::owner(signer(author).sign(bundle.consent(author, Authority::Owner)));
        bundle = bundle.sign(author, auth).unwrap();
    }
    receive_setup(&opening, bundle).await;
    opening
}
