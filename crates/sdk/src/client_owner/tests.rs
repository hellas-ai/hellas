use super::*;
use hellas_chain::test_support::devnet::{Devnet, DevnetConfig, GenesisOwner, OwnerKind, run};
use hellas_kernel::{BlockHeight, NetworkId, Payout, Secp256k1Signer, SoftPasskey};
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
    approved: AtomicUsize,
    requests: AtomicUsize,
    recovered: AtomicUsize,
}
impl crate::paid_client::FundingApproval for Gate {
    fn reservation(&self, _: NetworkId, _: iroh::EndpointId) -> [u8; 16] {
        [7; 16]
    }
    fn reserve(
        &self,
        id: [u8; 16],
        amount: u64,
    ) -> futures::future::BoxFuture<'_, std::result::Result<(), crate::paid_client::PaidClientError>>
    {
        Box::pin(async move {
            assert_eq!((id, amount), ([7; 16], 200));
            self.requests.fetch_add(1, Ordering::SeqCst);
            self.approved.store(1, Ordering::SeqCst);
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

fn controls(gate: &dyn crate::paid_client::FundingApproval) -> FundingControls<'_, '_> {
    FundingControls {
        context: Arc::new(hellas_channel::test_support::context()),
        cutoff: u64::MAX,
        approval: Some(gate),
        committed: None,
        before_sign: None,
        replay: None,
    }
}

#[test]
fn an_unsigned_delegation_must_also_fit_the_current_award_limit() {
    let scope = |award| {
        CoinDelegation::Scoped(
            delegate(),
            hellas_kernel::DepositScope {
                max_deposit: 200,
                max_award: award,
                remainder: hellas_kernel::PayoutDestination::commitment(None),
                max_job_price: 0,
                expiry: BlockHeight::new(500),
            },
        )
    };
    assert!(check_delegation(scope(200), scope(101)).is_err());
    check_delegation(scope(101), scope(200)).unwrap();
}

fn scope(expiry: u64) -> CoinDelegation {
    let scope = hellas_kernel::DepositScope {
        max_deposit: 200,
        max_award: 200,
        remainder: hellas_kernel::PayoutDestination::commitment(None),
        max_job_price: 0,
        expiry: BlockHeight::new(expiry),
    };
    CoinDelegation::Scoped(delegate(), scope)
}

async fn pending(owner: &ClientOwner) -> Option<Row> {
    let mut db = owner.wallet().read().await.unwrap()?;
    Row::select(&mut db, Some(provider(3)), None, None)
        .await
        .unwrap()
}

#[test]
fn owner_state_uses_the_consensus_digest() {
    let home = tempfile::tempdir().unwrap();
    let network = NetworkId::new("same-sdk-network").unwrap();
    let first = crate::test_support::chain_dir_with_variant(home.path(), network, 1);
    let second = crate::test_support::chain_dir_with_variant(home.path(), network, 2);
    assert_eq!(first.network_id(), second.network_id());
    let approval = Arc::new(Approval::new());
    let a = ClientOwner::new(approval.clone(), delegate(), &first).unwrap();
    let b = ClientOwner::new(approval, delegate(), &second).unwrap();
    assert_ne!(a.wallet().root(), b.wallet().root());
    assert_eq!(a.chain().as_path(), first.as_path());
    assert_eq!(b.chain().as_path(), second.as_path());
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
            let state = crate::test_support::chain_dir_with_genesis(root.path(), devnet.genesis());
            devnet.seal().await;
            let chain =
                RemoteLightClient::connect(devnet.light_client_url(0), devnet.proof_verifier())
                    .await
                    .unwrap();
            let approval = Arc::new(Approval::new());
            let gate = Gate::default();
            let owner = ClientOwner::new(approval.clone(), delegate(), &state).unwrap();
            assert!(matches!(
                ClientOwner::new(approval.clone(), delegate(), &state),
                Err(ClientOwnerError::Locked(_))
            ));
            assert!(
                owner
                    .fund_with_approval(&chain, provider(3), 200, controls(&Deny),)
                    .await
                    .is_err()
            );
            assert_eq!(approval.count.load(Ordering::SeqCst), 0);
            assert!(pending(&owner).await.is_none());
            approval.pause.store(true, Ordering::SeqCst);
            {
                let funding = owner.fund_with_approval(&chain, provider(3), 200, controls(&gate));
                tokio::pin!(funding);
                tokio::select! {
                    result = &mut funding => panic!("funding completed before owner approval: {result:?}"),
                    () = approval.entered.notified() => {},
                }
            }
            let approved = pending(&owner).await.unwrap();
            assert!(approved.signed.is_none());
            assert_eq!(approved.approved, Some(200u64.to_be_bytes().to_vec()));
            assert_eq!(gate.approved.load(Ordering::SeqCst), 1);
            approval.pause.store(false, Ordering::SeqCst);
            // A saved purchase may replay an exact signed reservation only.
            let mut replay = controls(&gate);
            replay.replay = Some(fixed(&approved.id).unwrap());
            assert!(
                owner
                    .fund_with_approval(&chain, provider(3), 200, replay)
                    .await
                    .is_err()
            );
            assert_eq!(approval.count.load(Ordering::SeqCst), 1);
            {
                let funding = owner.fund_with_approval(&chain, provider(3), 200, controls(&gate));
                tokio::pin!(funding);
                // The signed approval reaches durable storage before cancellation.
                tokio::select! {
                    result = &mut funding => panic!("funding completed before a block was sealed: {result:?}"),
                    () = async { while pending(&owner).await.unwrap().signed.is_none() { tokio::task::yield_now().await; } } => {},
                }
                // Let the original signed intent reach the validator, then
                // finalize it without polling the caller's response.
                tokio::select! {
                    result = &mut funding => panic!("funding completed without finality: {result:?}"),
                    () = async { while !devnet.has_pending_transactions().await { tokio::task::yield_now().await; } } => {},
                }
                let signed = pending(&owner).await.unwrap();
                assert_eq!(approved.id, signed.id);
                let reshape = signed.signed(signed.plan(owner.wallet()).unwrap()).unwrap();
                let output =
                    Reshape::output_ids(devnet.network(), reshape.inputs(), reshape.outputs())
                        .as_slice()[0];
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
            let approved = pending(&owner).await.unwrap().signed.unwrap();
            assert_eq!(gate.approved.load(Ordering::SeqCst), 1);
            assert_eq!(gate.requests.load(Ordering::SeqCst), 1);
            // Intent and signature now belong to the same reservation.
            drop(owner);
            let owner = ClientOwner::new(approval.clone(), delegate(), &state).unwrap();
            let network = devnet.network();
            let first = sealing(
                &mut devnet,
                owner.fund_with_approval(&chain, provider(3), 200, controls(&gate)),
            )
            .await
            .unwrap();
            assert_eq!(
                pending(&owner).await.unwrap().signed.unwrap(),
                approved,
                "retry submits the identical durable approval"
            );
            assert_eq!(approval.count.load(Ordering::SeqCst), 2);
            assert_eq!(gate.approved.load(Ordering::SeqCst), 1);
            assert_eq!(gate.recovered.load(Ordering::SeqCst), 2);
            let split = pending(&owner).await.unwrap();
            let mut other = fixed::<16>(&split.id).unwrap();
            other[0] ^= 1;
            let mut replay = controls(&gate);
            replay.replay = Some(other);
            assert!(
                owner
                    .fund_with_approval(&chain, provider(3), 200, replay)
                    .await
                    .is_err()
            );
            assert_eq!(split.app.unwrap(), [7; 16]);
            assert_eq!(owner.chain().network(), network);
            assert_eq!(split.provider, provider(3).as_bytes());
            assert_eq!(split.approved.unwrap(), 200u64.to_be_bytes());
            assert_eq!(
                split.coin,
                first.get(hellas_kernel::Side::A).as_slice()[0].to_bytes()
            );
            // One real, signed reservation plus 4,095 other approvals.
            fill_tagged_capacity(&owner).await;
            let recovered = owner
                .recover_funding_intent(&chain, provider(3), [7; 16], controls(&gate))
                .await
                .unwrap();
            assert_eq!(recovered, first);
            assert_eq!(gate.approved.load(Ordering::SeqCst), 1);
            assert_eq!(gate.recovered.load(Ordering::SeqCst), 3);
            assert_eq!(approval.count.load(Ordering::SeqCst), 2);
            let (parallel_a, parallel_b) = tokio::join!(
                owner.fund_with_approval(&chain, provider(3), 200, controls(&gate)),
                owner.fund_with_approval(&chain, provider(3), 200, controls(&gate)),
            );
            assert_eq!(parallel_a.unwrap(), first);
            assert_eq!(parallel_b.unwrap(), first);
            assert_eq!(gate.approved.load(Ordering::SeqCst), 1);
            assert_eq!(gate.requests.load(Ordering::SeqCst), 1);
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

#[test]
fn competing_owner_spend_releases_conflicted_inputs_for_another_provider() {
    run(|runtime| {
        Box::pin(async move {
            let root = tempfile::tempdir().unwrap();
            let owner_spec = GenesisOwner {
                balance: 400,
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
            let state = crate::test_support::chain_dir_with_genesis(root.path(), devnet.genesis());
            devnet.seal().await;
            let chain =
                RemoteLightClient::connect(devnet.light_client_url(0), devnet.proof_verifier())
                    .await
                    .unwrap();
            let genesis =
                hellas_chain::test_support::devnet::genesis_coin(devnet.allocations(), OWNER.key());
            let inputs = List::take([genesis; hellas_kernel::MAX_EDGE_INPUTS], 1);
            let payouts = List::take([Payout::new(OWNER.key().into_kernel(), 200); 4], 2);
            let auth =
                owner_spec.authorize(Reshape::payload_hash(devnet.network(), &inputs, &payouts));
            let split = Reshape::new(inputs, payouts, auth);
            let ids = Reshape::output_ids(devnet.network(), split.inputs(), split.outputs());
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
            let pending_id = pending(&owner).await.unwrap().id;
            let competing = OwnerReshape::prepare(
                &chain,
                devnet.network(),
                OWNER.key().into_kernel(),
                &ids.as_slice()[..1],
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
                "missing inputs cannot imply successful funding: {funded:?}"
            );
            let mut db = owner.wallet().read().await.unwrap().unwrap();
            assert_eq!(
                Row::get(&mut db, &pending_id).await.unwrap().state,
                "Conflicted"
            );
            assert!(store::claims(&mut db).await.unwrap().is_empty());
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

async fn fill_tagged_capacity(owner: &ClientOwner) {
    let network = owner.chain().network();
    let wallet = owner.wallet();
    let mut db = wallet.open(true).await.unwrap();
    let mut tx = db.begin().await.unwrap();
    let plan = |n: u128| {
        let mut key = [0; 32];
        key[..16].copy_from_slice(&n.to_be_bytes());
        let node = iroh::SecretKey::from_bytes(&key).public();
        let plan = OwnerReshape::restore_split(
            network,
            &[CoinId::from_bytes(key)],
            Payout::delegated(owner.owner, Some(delegate()), u64::MAX),
            None,
            (u64::MAX, [6; 32]),
        )
        .unwrap();
        Row::new(node, Some(n.to_be_bytes()), &plan).unwrap()
    };
    for n in 1..4096 {
        plan(n).insert(&mut tx).await.unwrap();
    }
    let mut next = plan(4096);
    assert!(matches!(
        next.insert(&mut tx).await,
        Err(ClientOwnerError::Record("too many live funding intents"))
    ));
    next.app = None;
    next.insert(&mut tx).await.unwrap();
    tx.commit().await.unwrap();
    drop(db);
    let mut db = wallet.read().await.unwrap().unwrap();
    let held = Row::select(&mut db, None, Some(4095u128.to_be_bytes()), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.amount().unwrap(), u64::MAX);
    assert_eq!(
        held.plan(wallet).unwrap().floor(),
        Some((u64::MAX, [6; 32]))
    );
    assert_eq!(store::claims(&mut db).await.unwrap().len(), 8194);
}

fn test_owner(root: &std::path::Path) -> ClientOwner {
    let network = NetworkId::new("wallet-recovery").unwrap();
    let chain = crate::test_support::chain_dir_with_variant(root, network, 1);
    ClientOwner::new(Arc::new(Approval::new()), delegate(), &chain).unwrap()
}

#[tokio::test]
async fn wallet_recovers_a_crash_before_the_first_schema_transaction() {
    use sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};

    let root = tempfile::tempdir().unwrap();
    let owner = test_owner(root.path());
    let wallet = owner.wallet();
    let options = SqliteConnectOptions::new()
        .filename(wallet.root().join("wallet.sqlite"))
        .create_if_missing(true);
    SqliteConnection::connect_with(&options)
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
    let mut db = wallet.read().await.unwrap().unwrap();
    assert!(store::claims(&mut db).await.unwrap().is_empty());
    drop(db);
    drop(owner);
    // The recovered wallet is durably bound and needs no second repair.
    let reopened = test_owner(root.path());
    reopened.wallet().open(false).await.unwrap();

    // A non-wallet schema is never eligible for the interrupted-open repair.
    let other = test_owner(&root.path().join("populated"));
    let options = options.filename(other.wallet().root().join("wallet.sqlite"));
    let mut db = SqliteConnection::connect_with(&options).await.unwrap();
    #[expect(
        clippy::disallowed_methods,
        reason = "unrelated database for the negative recovery case"
    )]
    sqlx::raw_sql("CREATE TABLE foreign_data(value INTEGER)")
        .execute(&mut db)
        .await
        .unwrap();
    db.close().await.unwrap();
    assert!(matches!(
        other.wallet().read().await,
        Err(ClientOwnerError::Storage(
            hellas_channel::work_store::StorageError::Incompatible { .. }
        ))
    ));
}

#[tokio::test]
async fn distinct_plans_cannot_reserve_the_same_input() {
    let root = tempfile::tempdir().unwrap();
    let owner = test_owner(root.path());
    let input = CoinId::from_bytes([1; 32]);
    // A reshape's output ID commits to the inputs and owner. Give each
    // plan its own first input so only its second coin conflicts.
    let unique = |n| CoinId::from_bytes([n; 32]);
    let plan = |n: u8| {
        let amount = u64::from(n);
        let split = OwnerReshape::restore_split(
            owner.chain().network(),
            &[unique(n), input],
            Payout::delegated(owner.owner, Some(delegate()), amount),
            Some(100 - amount),
            (1, [6; 32]),
        )
        .unwrap();
        Row::new(provider(n), Some([n; 16]), &split).unwrap()
    };
    let first = plan(3);
    let other = plan(4);
    assert_ne!(first.coin, other.coin);
    let mut db = owner.wallet().open(true).await.unwrap();
    let mut tx = db.begin().await.unwrap();
    first.insert(&mut tx).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = db.begin().await.unwrap();
    assert!(matches!(
        other.insert(&mut tx).await,
        Err(ClientOwnerError::Sqlx(sqlx::Error::Database(error))) if error.is_unique_violation()
    ));
    tx.rollback().await.unwrap();
    let connection = db.connection().unwrap();
    assert!(
        Row::select(connection, Some(provider(4)), None, None)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store::claims(connection).await.unwrap(),
        BTreeSet::from([
            unique(3),
            input,
            CoinId::from_bytes(fixed(&first.coin).unwrap())
        ])
    );
}

#[tokio::test]
async fn expiry_releases_every_unsigned_split_but_no_signed_one() {
    let root = tempfile::tempdir().unwrap();
    let owner = test_owner(root.path());
    // An empty wallet has nothing to release.
    owner.release_expired(u64::MAX).await.unwrap();
    let mut db = owner.wallet().open(true).await.unwrap();
    let mut tx = db.begin().await.unwrap();
    let mut coins = Vec::new();
    let mut ids = Vec::new();
    for (n, delegation, signed) in [
        (3, scope(500), false),
        (4, scope(500), true),
        (5, scope(501), false),
        (6, CoinDelegation::Plain(delegate()), false),
    ] {
        let input = CoinId::from_bytes([n; 32]);
        let plan = OwnerReshape::restore_split(
            owner.chain().network(),
            &[input],
            Payout::with_delegation(owner.owner, delegation, 200),
            None,
            (1, [6; 32]),
        )
        .unwrap();
        let mut row = Row::new(provider(n), Some([n; 16]), &plan).unwrap();
        row.approved = Some(row.requested.clone());
        coins.push([input, plan.output_ids().as_slice()[0]]);
        if signed {
            let auth = OWNER.authorize(plan.payload_hash());
            let Tx::Owner(split) = plan.authorize(auth).unwrap() else {
                unreachable!()
            };
            row.signed = Some(encode_kernel(&split));
        }
        ids.push(fixed(&row.id).unwrap());
        row.insert(&mut tx).await.unwrap();
    }
    tx.commit().await.unwrap();
    drop(db);

    // Provider 3 expires first, then provider 5. The rest never do.
    let quoted = |n, height| {
        let owner = &owner;
        async move {
            pending_delegation(
                owner.chain(),
                owner.principal,
                delegate(),
                provider(n),
                height,
            )
            .await
            .unwrap()
        }
    };
    for (height, held) in [
        (499, vec![0, 1, 2, 3]),
        (500, vec![1, 2, 3]),
        (u64::MAX, vec![1, 3]),
    ] {
        // A passive quote ignores the expired scope before anything frees it.
        for (at, n) in [3, 4, 5, 6].into_iter().enumerate() {
            let quoted = quoted(n, Some(height)).await;
            assert_eq!(quoted.is_some(), held.contains(&at));
        }
        owner.release_expired(height).await.unwrap();
        let mut db = owner.wallet().read().await.unwrap().unwrap();
        let expected = held.iter().flat_map(|at| coins[*at]).collect();
        assert_eq!(store::claims(&mut db).await.unwrap(), expected);
    }

    // An operation bound to the released split cannot replay its replacement.
    let plan = OwnerReshape::restore_split(
        owner.chain().network(),
        &[coins[0][0]],
        Payout::with_delegation(owner.owner, scope(600), 200),
        None,
        (2, [6; 32]),
    )
    .unwrap();
    let mut db = owner.wallet().open(false).await.unwrap();
    let mut tx = db.begin().await.unwrap();
    let replacement = Row::new(provider(3), Some([3; 16]), &plan).unwrap();
    replacement.insert(&mut tx).await.unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        owner.check_replay(provider(3), ids[0], None).await,
        Err(ClientOwnerError::Record("funding reservation mismatch"))
    ));
}

#[test]
fn terms_that_lapse_during_approval_are_never_signed() {
    run(|runtime| {
        Box::pin(async move {
            let root = tempfile::tempdir().unwrap();
            let mut devnet = Devnet::start(
                runtime,
                DevnetConfig {
                    name: "client_wallet_expiry",
                    owners: vec![OWNER],
                    full_nodes: 0,
                },
            )
            .await;
            let state = crate::test_support::chain_dir_with_genesis(root.path(), devnet.genesis());
            devnet.seal().await;
            let chain =
                RemoteLightClient::connect(devnet.light_client_url(0), devnet.proof_verifier())
                    .await
                    .unwrap();
            let approval = Arc::new(Approval::new());
            let owner = ClientOwner::new(approval.clone(), delegate(), &state).unwrap();
            // The owner's one coin covers a single split at a time.
            let fund = |n, scope, cutoff, approval| {
                let mut controls = controls(&Deny);
                (controls.cutoff, controls.approval) = (cutoff, approval);
                Box::pin(owner.fund_scoped(&chain, provider(n), 600, scope, scope, controls))
            };
            // The last height that can sign confirms in the last block whose job
            // is still paid before the horizon.
            let timing = hellas_channel::test_support::channel::TEST_TIMING;
            let horizon = BlockHeight::new(devnet.height() + 193);
            let cutoff = funding_cutoff(timing, horizon);
            assert_eq!(cutoff, devnet.height() + 2);
            let job = |confirmed| timing.deadlines(BlockHeight::new(confirmed), horizon);
            assert!(job(cutoff).is_some() && job(cutoff + 1).is_none());
            let expiry = cutoff + 2;
            let (stale, fresh) = (scope(expiry), scope(expiry + 500));

            // The owner answers only once the quote, and then the delegation, lapses.
            // Sealing lets a wrongly signed split finish, not hang.
            for (cutoff, lapsed) in [(cutoff, cutoff), (u64::MAX, expiry)] {
                approval.pause.store(true, Ordering::SeqCst);
                let mut funding = fund(3, stale, cutoff, None);
                tokio::select! {
                    result = &mut funding => panic!("approval was not held: {result:?}"),
                    () = approval.entered.notified() => {}
                }
                devnet.seal_through(lapsed).await;
                approval.release.add_permits(1);
                assert!(matches!(
                    sealing(&mut devnet, funding).await,
                    Err(ClientOwnerError::TermsExpired)
                ));
                assert!(pending(&owner).await.unwrap().signed.is_none());
                assert!(!devnet.has_pending_transactions().await);
            }

            // Another provider frees the coin but reserves nothing. A retry
            // that still holds the old quote must not take it again.
            approval.pause.store(false, Ordering::SeqCst);
            assert!(matches!(
                fund(4, fresh, u64::MAX, Some(&Deny)).await,
                Err(ClientOwnerError::Record("application funding denied"))
            ));
            for (scope, cutoff) in [(stale, u64::MAX), (fresh, expiry)] {
                assert!(matches!(
                    sealing(&mut devnet, fund(3, scope, cutoff, None)).await,
                    Err(ClientOwnerError::TermsExpired)
                ));
                assert!(pending(&owner).await.is_none());
            }
            assert_eq!(approval.count.load(Ordering::SeqCst), 2);

            // A source stuck at the planning height cannot show the terms are
            // live. The signature waits until it certifies a recent block.
            let wait = |duration| async move {
                commonware_runtime::Clock::sleep(
                    &hellas_channel::test_support::context(),
                    duration,
                )
                .await;
            };
            approval.pause.store(true, Ordering::SeqCst);
            let mut funding = fund(3, fresh, u64::MAX, None);
            tokio::select! {
                result = &mut funding => panic!("approval was not held: {result:?}"),
                () = approval.entered.notified() => {}
            }
            wait(hellas_channel::work::OBSERVATION_MAX_AGE).await;
            approval.release.add_permits(1);
            tokio::select! {
                result = &mut funding => panic!("an old certificate was trusted: {result:?}"),
                () = wait(Duration::from_secs(1)) => {}
            }
            assert!(pending(&owner).await.unwrap().signed.is_none());
            assert!(!devnet.has_pending_transactions().await);
            sealing(&mut devnet, funding).await.unwrap();
            let split = pending(&owner).await.unwrap();
            assert!(split.signed.is_some() && split.delegation().unwrap() == fresh);
            assert_eq!(approval.count.load(Ordering::SeqCst), 3);
            devnet.shutdown().await;
        })
    });
}

#[tokio::test]
async fn expired_offers_transfer_one_signed_reservation_before_and_after_claim() {
    use hellas_chain::{LatestBlock, Verified, WorkChannelQuery, WorkChannelSnapshot};
    use hellas_channel::{
        model::{
            bundle::ChannelSetup,
            offer::{PaidOffer, SignedPaidOffer},
        },
        test_support::{channel as paid, software_enrollment},
    };
    use hellas_kernel::{Parties, PartyKeys, Side, SideTerms};

    let root = tempfile::tempdir().unwrap();
    let owner = test_owner(root.path());
    let network = owner.chain().network();
    let input = CoinId::from_bytes([1; 32]);
    let plan = OwnerReshape::restore_split(
        network,
        &[input],
        Payout::delegated(owner.owner, Some(delegate()), 200),
        None,
        (1, [6; 32]),
    )
    .unwrap();
    let coin = plan.output_ids().as_slice()[0];
    let mut reservation = Row::new(provider(3), Some([7; 16]), &plan).unwrap();
    let signature = OWNER.authorize(plan.payload_hash());
    let Tx::Owner(split) = plan.authorize(signature).unwrap() else {
        unreachable!()
    };
    reservation.approved = Some(reservation.requested.clone());
    reservation.signed = Some(encode_kernel(&split));
    let mut db = owner.wallet().open(true).await.unwrap();
    let mut tx = db.begin().await.unwrap();
    reservation.insert(&mut tx).await.unwrap();
    tx.commit().await.unwrap();
    drop(db);

    let enrollment = software_enrollment(0x22, *provider(3).as_bytes());
    let address = hellas_client::ProviderAddress::of(&enrollment).unwrap();
    let funding = Funding::new(
        List::take([coin; hellas_kernel::MAX_PARTY_INPUTS], 1),
        List::empty(coin),
    );
    let offer = |height| {
        let mut policy = paid::provider_policy();
        policy.network = network;
        let terms = policy.payment_terms(
            Parties::new(
                PartyKeys::new(owner.owner, delegate(), CoinDelegation::Plain(delegate())),
                PartyKeys::sole(paid::provider().party_key()),
            ),
            BlockHeight::new(height),
            [
                SideTerms {
                    cap: 200,
                    ..Default::default()
                },
                SideTerms {
                    job_price_max: paid::PRICE,
                    ..Default::default()
                },
            ],
            Side::A,
        );
        SignedPaidOffer::sign(
            PaidOffer {
                provider: enrollment.clone(),
                proposal: ChannelSetup::offer(network, funding.clone(), terms).unwrap(),
                policy,
                addresses: vec![],
            },
            &paid::provider(),
        )
        .unwrap()
    };
    let mut staged = offer(100);
    owner.stage(address, &staged).await.unwrap();
    for (height, claimed) in [(100, false), (200, true)] {
        let proposal = &staged.offer().proposal;
        if claimed {
            owner
                .claim(address, proposal.setup_id(), &funding)
                .await
                .unwrap();
        }
        let replacement = offer(height + 100);
        let snapshot = |at, edge, live| {
            Verified::assume_for_tests(
                WorkChannelSnapshot::new(
                    WorkChannelQuery {
                        edge: proposal.edge(),
                        funding: BTreeSet::from([coin]),
                    },
                    LatestBlock {
                        height: at,
                        payload: [0; 32].into(),
                        state_root: [0; 32].into(),
                        finalization: vec![],
                    },
                    paid::now_ms(),
                    edge,
                    None,
                    live,
                )
                .unwrap(),
            )
        };
        let live = BTreeSet::from([coin]);
        for invalid in [
            snapshot(height - 1, None, live.clone()),
            snapshot(height, Some(paid::payment_object()), live.clone()),
            snapshot(height, None, BTreeSet::new()),
        ] {
            assert!(owner.expire(address, &staged, &invalid).await.is_err());
            assert!(owner.stage(address, &replacement).await.is_err());
        }
        owner
            .expire(address, &staged, &snapshot(height, None, live))
            .await
            .unwrap();
        assert!(pending(&owner).await.unwrap() == reservation);
        owner.stage(address, &replacement).await.unwrap();
        let (active, floor) = active_duties(owner.chain(), owner.principal(), delegate(), address)
            .await
            .unwrap();
        assert_eq!(floor, Some(height));
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].setup, replacement.offer().proposal.setup_id());
        assert_eq!(active[0].reservation.as_ref(), Some(&reservation.id));
        staged = replacement;
    }
    let mut db = owner.wallet().read().await.unwrap().unwrap();
    assert_eq!(
        store::claims(&mut db).await.unwrap(),
        BTreeSet::from([input, coin])
    );
    drop(db);

    // Closed and expired heights share the same unsigned reconnect floor.
    let setup = staged.offer().proposal.setup_id();
    owner.claim(address, setup, &funding).await.unwrap();
    mark_funded(
        owner.chain(),
        owner.principal(),
        delegate(),
        address,
        setup,
        Digest::from_bytes([3; 32]),
        200,
    )
    .await
    .unwrap();
    close_duty(
        owner.chain(),
        owner.principal(),
        delegate(),
        address,
        setup,
        u64::MAX,
    )
    .await
    .unwrap();
    let (active, floor) = active_duties(owner.chain(), owner.principal(), delegate(), address)
        .await
        .unwrap();
    assert!(active.is_empty());
    assert_eq!(floor, Some(u64::MAX));
}
