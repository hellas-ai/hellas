use super::*;
use hellas_chain::test_support::devnet::{Devnet, DevnetConfig, GenesisOwner, OwnerKind, run};
use hellas_kernel::{Payout, Secp256k1Signer, SoftPasskey};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

struct Approval {
    key: SoftPasskey,
    count: AtomicUsize,
    pause: AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Semaphore,
}
impl Approval {
    fn new() -> Self {
        Self {
            key: SoftPasskey::from_secret_scalar([0x13; 32]).unwrap(),
            count: AtomicUsize::new(0),
            pause: AtomicBool::new(false),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Semaphore::new(0),
        }
    }
}
#[async_trait::async_trait]
impl Authenticator for Approval {
    fn public_key(&self) -> Result<PublicKey, AuthorityError> {
        self.key.public_key()
    }
    async fn assert(
        &self,
        challenge: Digest,
    ) -> Result<hellas_auth::authority::PasskeyAssertion, AuthorityError> {
        self.count.fetch_add(1, Ordering::SeqCst);
        self.entered.notify_one();
        if self.pause.load(Ordering::SeqCst) {
            self.release.acquire().await.unwrap().forget();
        }
        self.key.assert(challenge).await
    }
}
#[derive(Default)]
struct Gate {
    id: [u8; 16],
    amount: u64,
    requests: AtomicUsize,
    recovered: AtomicUsize,
}
impl Gate {
    fn new(id: u8, amount: u64) -> Self {
        Self {
            id: [id; 16],
            amount,
            ..Self::default()
        }
    }
    fn controls(&self) -> FundingControls<'_> {
        FundingControls {
            approval: Some(self),
            before_sign: None,
        }
    }
}
impl crate::paid_client::FundingApproval for Gate {
    fn reservation(&self, _: NetworkId, _: iroh::EndpointId) -> [u8; 16] {
        self.id
    }
    fn reserve(
        &self,
        id: [u8; 16],
        amount: u64,
    ) -> futures::future::BoxFuture<'_, std::result::Result<(), crate::paid_client::PaidClientError>>
    {
        Box::pin(async move {
            assert_eq!((id, amount), (self.id, self.amount));
            self.requests.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
    fn recover(
        &self,
        id: [u8; 16],
        amount: u64,
    ) -> futures::future::BoxFuture<'_, std::result::Result<(), crate::paid_client::PaidClientError>>
    {
        Box::pin(async move {
            assert_eq!((id, amount), ([7; 16], 200));
            self.recovered.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}
struct Deny;
impl crate::paid_client::FundingApproval for Deny {
    fn reservation(&self, _: NetworkId, _: iroh::EndpointId) -> [u8; 16] {
        [9; 16]
    }
    fn reserve(
        &self,
        _: [u8; 16],
        _: u64,
    ) -> futures::future::BoxFuture<'_, std::result::Result<(), crate::paid_client::PaidClientError>>
    {
        Box::pin(async {
            Err(crate::paid_client::PaidClientError::InvalidOptions(
                "denied",
            ))
        })
    }
    fn recover(
        &self,
        _: [u8; 16],
        _: u64,
    ) -> futures::future::BoxFuture<'_, std::result::Result<(), crate::paid_client::PaidClientError>>
    {
        Box::pin(async {
            Err(crate::paid_client::PaidClientError::InvalidOptions(
                "denied",
            ))
        })
    }
}
const OWNER: GenesisOwner = GenesisOwner {
    kind: OwnerKind::Passkey,
    secret_scalar: [0x13; 32],
    balance: 1000,
};
fn delegate() -> Key {
    Secp256k1Signer::from_secret_scalar([0x21; 32])
        .unwrap()
        .party_key()
}
fn provider(n: u8) -> iroh::EndpointId {
    iroh::SecretKey::from_bytes(&[n; 32]).public()
}
fn config(home: &std::path::Path, chain: hellas_chain::chain_dir::ChainDir) -> WorkConfig {
    let database =
        hellas_storage::home::HomeDatabase::at(&hellas_private::StoreLocation::for_test(home));
    WorkConfig::from_chain_dir(chain, database).unwrap()
}
async fn waiting(owner: &ClientOwner, n: u8) -> Option<FundingSplit> {
    let peer = PeerId::from_bytes(*provider(n).as_bytes());
    owner.wallet.waiting(peer).await.unwrap()
}

#[test]
fn an_owner_funds_the_channels_of_its_own_home_and_chain() {
    let homes = [(); 2].map(|()| tempfile::tempdir().unwrap());
    let network = NetworkId::new("same-sdk-network").unwrap();
    let [first, second] = [1, 2].map(|variant| {
        crate::test_support::chain_dir_with_variant(homes[0].path(), network, variant)
    });
    let other = config(homes[1].path(), first.clone());
    let configs = [
        config(homes[0].path(), first),
        config(homes[0].path(), second),
        other,
    ];
    let approval = Arc::new(Approval::new());
    for (i, own) in configs.iter().enumerate() {
        let owner = ClientOwner::new(approval.clone(), delegate(), own).unwrap();
        for (j, other) in configs.iter().enumerate() {
            assert_eq!(owner.funds(other), i == j);
        }
    }
}
// Finish any in-flight block before returning the result.
async fn sealing<T>(devnet: &mut Devnet, work: impl Future<Output = T>) -> T {
    tokio::pin!(work);
    loop {
        tokio::select! { output = &mut work => return output, () = commonware_runtime::Clock::sleep(&hellas_channel::test_support::context(), Duration::from_millis(500)) => {} }
        let seal = devnet.seal();
        tokio::pin!(seal);
        tokio::select! { output = &mut work => { seal.await; return output }, _ = &mut seal => {} }
    }
}
#[test]
fn durable_funding_retries_one_signature_and_reserves_other_providers() {
    run(|runtime| {
        Box::pin(async move {
            let root = tempfile::tempdir().unwrap();
            let mut devnet = Devnet::start(
                runtime,
                DevnetConfig {
                    name: "client_wallet",
                    owners: vec![OWNER],
                    full_nodes: 0,
                },
            )
            .await;
            let state = config(
                root.path(),
                crate::test_support::chain_dir_with_genesis(root.path(), devnet.genesis()),
            );
            devnet.seal().await;
            let chain =
                RemoteLightClient::connect(devnet.light_client_url(0), devnet.proof_verifier())
                    .await
                    .unwrap();
            let approval = Arc::new(Approval::new());
            let gate = Gate::new(7, 200);
            let owner = ClientOwner::new(approval.clone(), delegate(), &state).unwrap();
            let other = Secp256k1Signer::from_secret_scalar([0x22; 32]).unwrap();
            assert!(
                matches!(
                    ClientOwner::new(approval.clone(), other.party_key(), &state),
                    Err(ClientOwnerError::Store(_))
                ),
                "one at a time plans an owner's coins, whichever key spends them"
            );
            assert!(
                owner
                    .fund_with_approval(
                        &chain,
                        provider(3),
                        200,
                        FundingControls {
                            approval: Some(&Deny),
                            before_sign: None,
                        },
                    )
                    .await
                    .is_err()
            );
            assert_eq!(approval.count.load(Ordering::SeqCst), 0);
            assert_eq!(waiting(&owner, 3).await, None);
            approval.pause.store(true, Ordering::SeqCst);
            {
                let funding = owner.fund_with_approval(&chain, provider(3), 200, gate.controls());
                tokio::pin!(funding);
                tokio::select! {
                    result = &mut funding => panic!("funding completed before owner approval: {result:?}"),
                    () = approval.entered.notified() => {},
                }
            }
            assert_eq!(waiting(&owner, 3).await, None);
            approval.pause.store(false, Ordering::SeqCst);
            {
                let funding = owner.fund_with_approval(&chain, provider(3), 200, gate.controls());
                tokio::pin!(funding);
                // The signed approval reaches durable storage before cancellation.
                tokio::select! {
                    result = &mut funding => panic!("funding completed before a block was sealed: {result:?}"),
                    () = async { while waiting(&owner, 3).await.is_none() { tokio::task::yield_now().await; } } => {},
                }
                // Let the original signed intent reach the validator, then
                // finalize it without polling the caller's response.
                tokio::select! {
                    result = &mut funding => panic!("funding completed without finality: {result:?}"),
                    () = async { while !devnet.has_pending_transactions().await { tokio::task::yield_now().await; } } => {},
                }
                let output = waiting(&owner, 3).await.unwrap().coin;
                devnet.seal().await;
                let snapshot = devnet
                    .validator_light_client(0)
                    .get_objects(vec![ObjectKey::Coin(output)])
                    .await
                    .unwrap()
                    .unwrap();
                assert!(
                    snapshot.coin(output).unwrap().is_some(),
                    "original funding was finalized before the response was lost"
                );
            }
            assert_eq!(approval.count.load(Ordering::SeqCst), 2);
            let approved = waiting(&owner, 3).await.unwrap();
            assert_eq!(gate.requests.load(Ordering::SeqCst), 2);
            drop(owner);
            let owner = ClientOwner::new(approval.clone(), delegate(), &state).unwrap();
            // An application that restarted names a new attempt. It is asked for
            // the amount it approved, under the name it had then.
            let gate = Gate::new(8, 200);
            let first = sealing(
                &mut devnet,
                owner.fund_with_approval(&chain, provider(3), 200, gate.controls()),
            )
            .await
            .unwrap();
            let landed = waiting(&owner, 3).await.unwrap();
            assert_eq!(
                landed.split, approved.split,
                "retry submits the identical durable approval"
            );
            assert!(landed.seen.0 > approved.seen.0);
            assert_eq!(approval.count.load(Ordering::SeqCst), 2);
            assert_eq!(gate.recovered.load(Ordering::SeqCst), 1);
            assert_eq!(approved.reservation, Some([7; 16]));
            let (parallel_a, parallel_b) = tokio::join!(
                owner.fund_with_approval(&chain, provider(3), 200, gate.controls()),
                owner.fund_with_approval(&chain, provider(3), 200, gate.controls()),
            );
            assert_eq!(parallel_a.unwrap(), first);
            assert_eq!(parallel_b.unwrap(), first);
            assert_eq!(gate.requests.load(Ordering::SeqCst), 0);
            assert_eq!(approval.count.load(Ordering::SeqCst), 2);
            let (second, third) = sealing(&mut devnet, async {
                tokio::join!(
                    owner.fund(&chain, provider(4), 200),
                    owner.fund(&chain, provider(5), 200)
                )
            })
            .await;
            let second = second.unwrap();
            let third = third.unwrap();
            let coins: BTreeSet<_> = [first, second, third]
                .into_iter()
                .map(|funding| funding.get(hellas_kernel::Side::A).as_slice()[0])
                .collect();
            assert_eq!(
                coins.len(),
                3,
                "parallel providers receive disjoint exact funding"
            );
            assert_eq!(approval.count.load(Ordering::SeqCst), 4);
            let more = owner.fund(&chain, provider(6), 500).await;
            assert!(
                matches!(
                    more,
                    Err(ClientOwnerError::Plan(CoinOwnerError::Insufficient {
                        available: 400,
                        ..
                    }))
                ),
                "coins split off for one provider fund no other: {more:?}"
            );
            let snapshot = chain
                .get_objects(coins.iter().copied().map(ObjectKey::Coin).collect())
                .await
                .unwrap()
                .unwrap();
            for id in coins {
                let coin = snapshot.coin(id).unwrap().expect("coin");
                assert_eq!(coin.value, 200);
                assert_eq!(coin.delegate(), Some(delegate().into()));
            }
            devnet.shutdown().await;
        })
    });
}

/// A buyer that stopped after signing a split comes back to a provider that now
/// asks for another amount. The balance covers only one of the two.
#[test]
fn a_changed_quote_replaces_a_waiting_split() {
    run(|runtime| {
        Box::pin(async move {
            let root = tempfile::tempdir().unwrap();
            let mut devnet = Devnet::start(
                runtime,
                DevnetConfig {
                    name: "client_wallet_requote",
                    owners: vec![GenesisOwner {
                        balance: 300,
                        ..OWNER
                    }],
                    full_nodes: 0,
                },
            )
            .await;
            let state = config(
                root.path(),
                crate::test_support::chain_dir_with_genesis(root.path(), devnet.genesis()),
            );
            devnet.seal().await;
            let chain =
                RemoteLightClient::connect(devnet.light_client_url(0), devnet.proof_verifier())
                    .await
                    .unwrap();
            let approval = Arc::new(Approval::new());
            let owner = ClientOwner::new(approval.clone(), delegate(), &state).unwrap();
            let [first, reused, fresh] =
                [(7, 200), (7, 250), (8, 250)].map(|(id, amount)| Gate::new(id, amount));
            {
                let funding =
                    owner.fund_with_approval(&chain, provider(3), first.amount, first.controls());
                tokio::pin!(funding);
                tokio::select! {
                    result = &mut funding => panic!("funded before a block was sealed: {result:?}"),
                    () = async { while !devnet.has_pending_transactions().await { tokio::task::yield_now().await; } } => {},
                }
            }
            let other = owner.fund(&chain, provider(4), 1).await;
            assert!(
                matches!(
                    other,
                    Err(ClientOwnerError::Plan(CoinOwnerError::Insufficient {
                        available: 0,
                        ..
                    }))
                ),
                "the split on its way holds the coin it spends: {other:?}"
            );
            assert!(matches!(
                sealing(
                    &mut devnet,
                    owner.fund_with_approval(&chain, provider(3), reused.amount, reused.controls())
                )
                .await,
                Err(ClientOwnerError::Refused(_))
            ));
            assert_eq!(approval.count.load(Ordering::SeqCst), 1);
            let funding = sealing(
                &mut devnet,
                owner.fund_with_approval(&chain, provider(3), fresh.amount, fresh.controls()),
            )
            .await
            .unwrap();
            assert_eq!(approval.count.load(Ordering::SeqCst), 2);
            assert_eq!(fresh.recovered.load(Ordering::SeqCst), 0);
            let coin = funding.get(hellas_kernel::Side::A).as_slice()[0];
            let found = chain
                .get_objects(vec![ObjectKey::Coin(coin)])
                .await
                .unwrap()
                .unwrap();
            assert_eq!(found.coin(coin).unwrap().unwrap().value, 250);
            // A split made without an application is not taken up by one.
            sealing(&mut devnet, owner.fund(&chain, provider(5), 50))
                .await
                .unwrap();
            let asked = Gate::new(9, 50);
            sealing(
                &mut devnet,
                owner.fund_with_approval(&chain, provider(5), 50, asked.controls()),
            )
            .await
            .unwrap();
            assert_eq!(asked.requests.load(Ordering::SeqCst), 1);
            // An older block can show coins that a split has spent, so nothing
            // is planned on one.
            let ended = waiting(&owner, 5).await.unwrap().coin;
            let now = chain.get_objects(vec![ObjectKey::Coin(ended)]).await;
            let height = now.unwrap().unwrap().block.height + 2;
            let seen = (height, [0; 32]);
            owner.wallet.checked(ended, seen, true).await.unwrap();
            sealing(&mut devnet, owner.fund(&chain, provider(5), 50))
                .await
                .unwrap();
            assert!(waiting(&owner, 5).await.unwrap().seen.0 > height);
            devnet.shutdown().await;
        })
    });
}

#[test]
fn a_spend_of_one_input_ends_the_split() {
    competing_spend(1);
}

/// It gives its first coin the id the wallet waits for, with another value.
#[test]
fn another_split_of_the_same_inputs_ends_the_split() {
    competing_spend(2);
}

/// The owner spends `taken` of the two inputs elsewhere while it approves the
/// split. Nothing stays held for the provider the split was for.
fn competing_spend(taken: usize) {
    run(move |runtime| {
        Box::pin(async move {
            let root = tempfile::tempdir().unwrap();
            let owner_spec = GenesisOwner {
                balance: 600,
                ..OWNER
            };
            let mut devnet = Devnet::start(
                runtime,
                DevnetConfig {
                    name: "client_wallet_conflict",
                    owners: vec![owner_spec],
                    full_nodes: 0,
                },
            )
            .await;
            let state = config(
                root.path(),
                crate::test_support::chain_dir_with_genesis(root.path(), devnet.genesis()),
            );
            devnet.seal().await;
            let chain =
                RemoteLightClient::connect(devnet.light_client_url(0), devnet.proof_verifier())
                    .await
                    .unwrap();
            let genesis =
                hellas_chain::test_support::devnet::genesis_coin(devnet.allocations(), OWNER.key());
            let inputs = List::take([genesis; hellas_kernel::MAX_EDGE_INPUTS], 1);
            let payouts = List::take([Payout::new(OWNER.key().into_kernel(), 200); 4], 3);
            let auth =
                owner_spec.authorize(Reshape::payload_hash(devnet.network(), &inputs, &payouts));
            let split = Reshape::new(inputs, payouts, auth);
            let ids = Reshape::output_ids(devnet.network(), split.inputs(), split.outputs());
            // The wallet takes coins of one value in the order of their ids.
            let mut ids = ids.as_slice().to_vec();
            ids.sort_by_key(|id| id.to_bytes());
            chain
                .submit_tx(Transaction::Kernel(Tx::Owner(split)))
                .await
                .unwrap();
            devnet.seal().await;
            let approval = Arc::new(Approval::new());
            approval.pause.store(true, Ordering::SeqCst);
            let owner = ClientOwner::new(approval.clone(), delegate(), &state).unwrap();
            let funding = owner.fund(&chain, provider(3), 300);
            tokio::pin!(funding);
            tokio::select! { result = &mut funding => panic!("approval was not held: {result:?}"), () = approval.entered.notified() => {} }
            let competing = OwnerReshape::prepare(
                &chain,
                devnet.network(),
                OWNER.key().into_kernel(),
                &ids[..taken],
                hellas_kernel::CoinDelegation::Plain(
                    Secp256k1Signer::from_secret_scalar([0x22; 32])
                        .unwrap()
                        .party_key(),
                ),
                None,
            )
            .await
            .unwrap();
            chain
                .submit_tx(Transaction::Kernel(
                    competing
                        .clone()
                        .authorize(owner_spec.authorize(competing.payload_hash()))
                        .unwrap(),
                ))
                .await
                .unwrap();
            devnet.seal().await;
            approval.pause.store(false, Ordering::SeqCst);
            approval.release.add_permits(1);
            let funded = funding.await;
            assert!(
                matches!(funded, Err(ClientOwnerError::InputsSpent)),
                "another spend cannot imply successful funding: {funded:?}"
            );
            assert_eq!(waiting(&owner, 3).await, None);
            let other = sealing(&mut devnet, owner.fund(&chain, provider(4), 100))
                .await
                .unwrap();
            assert_eq!(approval.count.load(Ordering::SeqCst), 2);
            let found = chain
                .get_objects(
                    other
                        .get(hellas_kernel::Side::A)
                        .iter()
                        .copied()
                        .map(ObjectKey::Coin)
                        .collect(),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                other
                    .get(hellas_kernel::Side::A)
                    .iter()
                    .filter(|id| found.coin(**id).unwrap().is_some())
                    .count(),
                1
            );
            let retry = sealing(&mut devnet, owner.fund(&chain, provider(3), 100))
                .await
                .unwrap();
            assert_ne!(
                retry, other,
                "the conflicted provider can approve fresh, unreserved change"
            );
            assert_eq!(approval.count.load(Ordering::SeqCst), 3);
            devnet.shutdown().await;
        })
    });
}
