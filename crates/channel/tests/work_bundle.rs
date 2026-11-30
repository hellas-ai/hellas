//! Canonical three-stage handshake and authority commitments for one atomic Open.
use hellas_channel::{
    model::bundle::{ChannelSetup, SetupBundleError},
    test_support::channel as fixture,
};
use hellas_kernel::{
    Authority, CoinId, Funding, List, MAX_PARTY_INPUTS, PartyAuth, Secp256k1Verifier, Side, Tx,
};

#[test]
fn revisions_preserve_funding_terms_and_prior_signatures() {
    let [offered, a, b] = fixture::setup_revisions();
    for (index, stage) in [&offered, &a, &b].into_iter().enumerate() {
        assert_eq!(usize::from(stage.revision()), index + 1);
        assert_eq!(ChannelSetup::decode(&stage.encode()), Ok(stage.clone()));
        stage.check(&Secp256k1Verifier::new()).unwrap();
        assert_eq!(stage.edge(), offered.edge());
        assert_eq!(stage.open().is_some(), index == 2);
        let mut trailing = stage.encode();
        trailing.push(0);
        assert_eq!(
            ChannelSetup::decode(&trailing),
            Err(SetupBundleError::Malformed)
        );
    }
    a.check_extends(&offered).unwrap();
    b.check_extends(&a).unwrap();
    assert_eq!(a.check_extends(&b), Err(SetupBundleError::Conflict));
    let Some(Tx::Open { funding, terms, .. }) = b.open() else {
        panic!("completed stage produces an Open")
    };
    assert_eq!(&funding, b.funding());
    assert_eq!(Tx::edge_id_of(&funding, &terms), b.edge());
}

#[test]
fn each_stage_binds_the_side_and_authority_that_signed() {
    let offered = fixture::setup_offer();
    let verifier = Secp256k1Verifier::new();
    for (wrong_side, wrong_class, wrong_key) in [
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let side = if wrong_side { Side::B } else { Side::A };
        let class = if wrong_class {
            Authority::Signer
        } else {
            Authority::Owner
        };
        let key = if wrong_key {
            fixture::provider()
        } else {
            fixture::client()
        };
        let signed = PartyAuth::owner(key.sign(offered.consent(side, class)));
        let changed = offered.clone().sign(Side::A, signed.clone()).unwrap();
        assert_eq!(
            changed.check(&verifier),
            Err(SetupBundleError::BadAuthorization(Side::A))
        );
        assert!(matches!(
            offered.clone().sign(Side::B, signed),
            Err(SetupBundleError::WrongStage { actual: 1 })
        ));
    }
    let input = CoinId::from_bytes([7; 32]);
    let list = List::take([input; MAX_PARTY_INPUTS], 1);
    assert_eq!(
        ChannelSetup::offer(
            offered.network(),
            Funding::new(list.clone(), list),
            *offered.terms()
        ),
        Err(SetupBundleError::DuplicateFunding { coin: input })
    );
}
