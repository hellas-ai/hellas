//! The two endpoints exchange and retain the same executable channel Open.
use hellas_channel::{
    model::setup::ProviderChannelPolicy,
    test_support::channel as fixture,
    work_store::{SetupStateError, WorkStoreError},
};
use hellas_kernel::Side;
use hellas_rpc::pb::work::exchange_setup_response::Outcome;
use hellas_storage::home::DatabaseError;
use hellas_wire::peers::PeerId;

/// One home buys from its own provider, so it holds both sides.
#[tokio::test]
async fn the_exchanged_open_survives_a_restart_of_both_endpoints() {
    let root = tempfile::tempdir().unwrap();
    let peer = PeerId::from_bytes([7; 32]);
    let offer = fixture::signed_offer(fixture::setup_offer(), fixture::provider_policy());
    let id = offer.offer().proposal.setup_id();
    let [a, b] = Side::ALL.map(|side| fixture::setups(root.path(), side));
    let buying = fixture::setup_resources(root.path(), fixture::client()).await;
    let mut selling = buying.clone();
    selling.signer = fixture::provider();

    let (client, _) = a.create(peer, offer.clone(), buying.clone()).await.unwrap();
    let (provider, _) = b
        .create(peer, offer.clone(), selling.clone())
        .await
        .unwrap();
    let request = client.sign().await.unwrap().request().unwrap();
    let answer = provider.exchange(&request).await;
    assert_eq!(answer, provider.exchange(&request).await);
    let mut unsigned = request;
    unsigned.bundle = offer.offer().proposal.encode();
    assert!(matches!(
        provider.exchange(&unsigned).await.outcome,
        Some(Outcome::Refused(_))
    ));
    let signed = client.accept_exchange(answer).await.unwrap();
    assert!(signed.bundle().open().is_some());
    assert_eq!(signed.request(), None);

    assert!(matches!(
        a.open(id, buying.clone()).await,
        Err(WorkStoreError::Database(DatabaseError::Locked { .. }))
    ));
    drop((client, provider));
    let (_, resumed) = a.open(id, buying.clone()).await.unwrap();
    assert_eq!(resumed, signed);
    let (_, resumed) = b.create(peer, offer, selling).await.unwrap();
    assert_eq!(resumed.bundle(), signed.bundle());

    // Another offer for the same channel cannot take its place.
    let cheaper = ProviderChannelPolicy {
        fixed_price: fixture::PRICE - 1,
        ..fixture::provider_policy()
    };
    let other = fixture::signed_offer(fixture::setup_offer(), cheaper);
    assert!(matches!(
        a.create(peer, other, buying).await,
        Err(WorkStoreError::Setup(SetupStateError::OtherOffer))
    ));
}
