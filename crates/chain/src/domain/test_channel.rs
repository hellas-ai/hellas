//! Signed bilateral channel fixture shared by chain admission, codec and database tests.
#[cfg(feature = "full-node")]
use super::{SettlementKey, Transaction};
use super::{TEST_NETWORK, genesis_object_id};
use hellas_kernel::{
    BlockHeight, ChannelAction, ChannelTerms, ChannelTiming, CoinId, EdgeId, Funding, LaneCert,
    List, Move, Parties, PartyAuth, PartyKeys, Penalty, PenaltyRoute, Secp256k1Signer, Side,
    SideTerms, SignedLane, StartId, Terms, Tx, Validity, raise_digest, start_digest,
};

pub(crate) struct TestChannel {
    pub edge: EdgeId,
    pub terms: Terms,
    #[cfg(feature = "full-node")]
    funding: Funding,
    #[cfg(feature = "full-node")]
    pub allocations: [(SettlementKey, u64); 2],
    signers: [Secp256k1Signer; 2],
}

impl TestChannel {
    /// Use consecutive genesis allocations for the two sides, funding both lanes.
    pub fn new(index: usize) -> Self {
        let signers =
            [0x21, 0x22].map(|byte| Secp256k1Signer::from_secret_scalar([byte; 32]).unwrap());
        let [a, b] = signers.each_ref().map(|s| PartyKeys::sole(s.party_key()));
        let policy = SideTerms {
            cap: 100,
            deposit: 2,
            penalty: Penalty {
                understate: 2,
                miss: 1,
                violation: 0,
            },
            job_price_max: 2,
            route: PenaltyRoute {
                award: 2,
                remainder: None,
            },
        };
        let terms = Terms::channel(ChannelTerms {
            parties: Parties::new(a, b),
            side: [policy; 2],
            fee_payer: Side::A,
            horizon: BlockHeight::new(2),
            timing: ChannelTiming {
                admission: 1,
                dispatch: 1,
                delivery: 1,
                grace: 1,
                response: 3,
                filing: 0,
                evidence: 0,
            },
            private_policy_commitment: [0x25; 32],
        });
        let coins = Side::ALL.map(|side| {
            let n = u16::try_from(index * 2 + side.index()).unwrap();
            let coin = CoinId::from_bytes(genesis_object_id(n).into());
            List::take([coin; hellas_kernel::MAX_PARTY_INPUTS], 1)
        });
        let [first, second] = coins;
        let funding = Funding::new(first, second);
        let edge = Tx::edge_id_of(&funding, &terms);
        Self {
            edge,
            terms,
            #[cfg(feature = "full-node")]
            funding,
            #[cfg(feature = "full-node")]
            allocations: signers
                .each_ref()
                .map(|s| (SettlementKey::from(s.party_key()), 102)),
            signers,
        }
    }

    #[cfg(feature = "full-node")]
    pub fn open(&self) -> Transaction {
        use hellas_kernel::{Authority, consent_digest};
        let body = Tx::open_hash(TEST_NETWORK, &self.funding, &self.terms);
        let [a, b] = Side::ALL.map(|side| {
            PartyAuth::owner(self.signers[side.index()].sign(consent_digest(
                TEST_NETWORK,
                body,
                side,
                Authority::Owner,
            )))
        });
        Transaction::Kernel(Tx::open(self.funding.clone(), self.terms.clone(), a, b))
    }

    pub fn movement(&self, action: ChannelAction) -> Move {
        Move {
            edge: self.edge,
            terms: self.terms.clone(),
            action,
        }
    }

    pub fn start(&self) -> Move {
        let validity = Validity {
            from: 1,
            through: 3,
        };
        let body = start_digest(
            TEST_NETWORK,
            self.edge,
            self.terms.hash(),
            Side::A,
            0,
            None,
            validity,
        );
        self.movement(ChannelAction::Start {
            opener: Side::A,
            own: 0,
            owed: None,
            validity,
            auth: PartyAuth::owner(self.signers[0].sign(body)),
        })
    }

    #[cfg(feature = "validator")]
    pub fn exit(&self, id: StartId, side: Side) -> Move {
        let digest =
            hellas_kernel::exit_digest(TEST_NETWORK, self.edge, self.terms.hash(), id, side);
        self.movement(ChannelAction::Exit {
            start_id: id,
            side,
            auth: PartyAuth::owner(self.signers[side.index()].sign(digest)),
        })
    }

    #[cfg(feature = "validator")]
    pub fn concede(&self, id: StartId, side: Side) -> Move {
        let body =
            hellas_kernel::concede_digest(TEST_NETWORK, self.edge, self.terms.hash(), id, side);
        self.movement(ChannelAction::Concede {
            start_id: id,
            side,
            auth: PartyAuth::owner(self.signers[side.index()].sign(body)),
        })
    }

    pub fn response(&self, id: StartId, side: Side, amount: u64) -> Move {
        let payer = side.other();
        let cert = LaneCert {
            edge: self.edge,
            terms_hash: self.terms.hash(),
            payer,
            cumulative: amount,
        };
        let auth = PartyAuth::owner(self.signers[payer.index()].sign(cert.digest(TEST_NETWORK)));
        let body = raise_digest(TEST_NETWORK, self.edge, self.terms.hash(), id, side, &cert);
        self.movement(ChannelAction::Raise {
            start_id: id,
            side,
            cert: SignedLane { cert, auth },
            auth: PartyAuth::owner(self.signers[side.index()].sign(body)),
        })
    }
}
