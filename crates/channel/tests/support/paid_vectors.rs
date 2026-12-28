//! Shared inputs for the independent paid work and Fetch vectors.
use hellas_channel::model::work::{PaidChannel, PaidChannelPolicy, private_policy_commitment};
use hellas_kernel::{
    BlockHeight, ChannelTerms, EdgeId, NetworkId, Parties, PartyKeys, Secp256k1Signer, Side,
};

pub(super) const NETWORK: &str = "test-network";
pub(super) const OTHER_NETWORK: &str = "other-network";

pub(super) const SALT: [u8; 32] = [0x5a; 32];

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn network() -> NetworkId {
    NetworkId::new(NETWORK).expect("legal network id")
}

pub(super) fn client() -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([3; 32]).expect("legal scalar")
}

pub(super) fn provider() -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([4; 32]).expect("legal scalar")
}

pub(super) fn payment_terms(network: NetworkId) -> ChannelTerms {
    let sides = [(1_000_000, 100, 0, 0), (0, 900, 250, 500)].map(
        |(cap, deposit, violation, job_price_max)| hellas_kernel::SideTerms {
            cap,
            deposit,
            penalty: hellas_kernel::Penalty {
                understate: 10,
                violation,
                miss: 2,
            },
            route: hellas_kernel::PenaltyRoute {
                award: deposit,
                remainder: None,
            },
            job_price_max,
        },
    );
    ChannelTerms {
        parties: Parties::new(
            PartyKeys::sole(client().party_key()),
            PartyKeys::sole(provider().party_key()),
        ),
        horizon: BlockHeight::new(5_000),
        timing: hellas_kernel::ChannelTiming {
            admission: 100,
            dispatch: 25,
            delivery: 25,
            grace: 50,
            response: 8,
            filing: 1,
            evidence: 151,
        },
        side: sides,
        fee_payer: Side::A,
        private_policy_commitment: private_policy_commitment(network, &SALT, &channel_policy()),
    }
}

pub(super) fn channel() -> PaidChannel {
    channel_on(network(), EdgeId::from_bytes([0xe1; 32]))
}

/// The credit commitment binds the network, so each network needs its own terms.
pub(super) fn channel_on(network: NetworkId, edge: EdgeId) -> PaidChannel {
    PaidChannel::new(
        network,
        edge,
        payment_terms(network),
        &SALT,
        channel_policy(),
    )
    .expect("terms that commit to this credit policy")
}

pub(super) fn channel_policy() -> PaidChannelPolicy {
    PaidChannelPolicy::one_way(700, 800)
}
