use crate::HellasBlock;
use crate::domain::{ObjectId, PrivateKey, SettlementKey, Transaction, genesis_object_id};
use crate::execution::store::UtxoSyncTarget;
use commonware_consensus::{
    CertifiableBlock, Heightable,
    simplex::types::Context,
    types::{Epoch, Height, Round, View},
};
use commonware_cryptography::{Digest as _, Digestible, Signer as _, ed25519};
#[cfg(any(feature = "validator", feature = "full-node"))]
use commonware_runtime::{Runner as _, tokio};
use commonware_storage::{merkle::Location, mmr};
use commonware_utils::non_empty_range;
#[cfg(any(feature = "validator", feature = "full-node"))]
use core::future::Future;
use hellas_kernel::{
    Auth, BlockHeight, CloseKind, CoinId, EdgeId, Funding, List, MAX_EDGE_OUTPUTS,
    MAX_PARTY_INPUTS, Parties, PartyAuth, PartyKeys, Payout, Proof, ProtocolCode, SoftPasskey,
    SoftPasskeyError, Terms, Tx,
};

#[cfg(feature = "full-node")]
mod consensus;
#[cfg(feature = "full-node")]
pub(crate) use consensus::*;

// Drives a QMDB runtime for the app and indexed-node tests; the `indexer`-only
// build compiles neither.
#[cfg(any(feature = "validator", feature = "full-node"))]
pub(crate) fn run_qmdb<F, Fut, T>(test: F) -> T
where
    F: FnOnce(tokio::Context) -> Fut,
    Fut: Future<Output = T>,
{
    let directory = tempfile::tempdir().expect("QMDB tempdir");
    // A test's storage is its own home, with a home's default durability.
    let config = crate::chain_dir::runtime_config(&hellas_private::StoreLocation::from_home(
        directory.path(),
        hellas_private::Durability::default(),
    ));
    // Own the composed fixture on the heap before the runtime wraps/polls it.
    // Real-chain scenarios otherwise exhaust libtest's default debug stack.
    tokio::Runner::new(config).start(|context| Box::pin(test(context)))
}

#[cfg(all(test, feature = "full-node"))]
pub(crate) async fn fresh_batch(
    db: &super::store::UtxoDatabase<tokio::Context>,
) -> super::finalized::Batch<tokio::Context> {
    use commonware_glue::stateful::db::DatabaseSet as _;
    super::store::UtxoDatabase::<tokio::Context>::new_batches(&db.reader())
        .await
        .unwrap()
}

#[cfg(all(test, feature = "full-node"))]
pub(crate) async fn commit(
    database: super::store::UtxoDatabase<tokio::Context>,
    batch: crate::execution::finalized::Executed<tokio::Context>,
) -> super::store::UtxoDatabase<tokio::Context> {
    use commonware_glue::stateful::db::DatabaseSet as _;
    let (database, _, barrier) = database.apply(batch).await.finalize().await;
    assert!(barrier.durable().await);
    database
}

pub(crate) fn validator_key(seed: u64) -> PrivateKey {
    ed25519::PrivateKey::from_seed(seed)
}

/// A native owner for index and reshape fixtures, from a non-zero seed.
pub(crate) fn owner_signer(seed: u8) -> hellas_kernel::Secp256k1Signer {
    hellas_kernel::Secp256k1Signer::from_secret_scalar([seed; 32])
        .expect("a repeated non-zero byte is a valid secp256k1 scalar")
}

/// The settlement key [`owner_signer`] owns coins under.
pub(crate) fn owner_key(seed: u8) -> SettlementKey {
    SettlementKey::from(owner_signer(seed).party_key())
}

pub(crate) fn index_genesis() -> HellasBlock {
    let sync_target = UtxoSyncTarget {
        root: commonware_cryptography::sha256::Digest::EMPTY,
        range: non_empty_range!(
            Location::<mmr::Family>::new(0),
            Location::<mmr::Family>::new(1)
        ),
    };
    HellasBlock::genesis(
        validator_key(0).public_key(),
        commonware_cryptography::sha256::Digest::EMPTY,
        sync_target,
        commonware_cryptography::sha256::Digest::from([0; 32]),
    )
}

pub(crate) fn index_block(
    parent: &HellasBlock,
    state_root: commonware_cryptography::sha256::Digest,
    txs: Vec<Transaction>,
) -> HellasBlock {
    let height = parent.height().get() + 1;
    index_block_at(parent, state_root, txs, height * 1_000)
}

/// [`index_block`], stamped at `timestamp` rather than one second per
/// height.
pub(crate) fn index_block_at(
    parent: &HellasBlock,
    state_root: commonware_cryptography::sha256::Digest,
    txs: Vec<Transaction>,
    timestamp: u64,
) -> HellasBlock {
    let height = parent.height().get() + 1;
    let sync_target = UtxoSyncTarget {
        root: state_root,
        range: non_empty_range!(
            Location::<mmr::Family>::new(0),
            Location::<mmr::Family>::new(1)
        ),
    };
    HellasBlock::new(
        Context {
            round: Round::new(Epoch::zero(), View::new(height)),
            leader: validator_key(0).public_key(),
            parent: (parent.context().round.view(), parent.digest()),
        },
        parent.digest(),
        Height::new(height),
        timestamp,
        state_root,
        sync_target,
        txs,
    )
}

// `timeout_close`, `party_a_passkey` and `party_b_passkey` are read only by the
// kernel tests. `kernel_fixture` still builds them for every caller, so they
// cannot be `cfg`-ed out without splitting the constructor; scope the
// allowance to exactly the build where nothing reads them.
#[cfg_attr(
    not(any(feature = "validator", feature = "full-node")),
    allow(dead_code)
)]
pub(crate) struct KernelFixture {
    pub(crate) allocations: Vec<(SettlementKey, u64)>,
    pub(crate) party_a: SettlementKey,
    pub(crate) funding: Funding,
    pub(crate) terms: Terms,
    pub(crate) outputs: List<Payout, MAX_EDGE_OUTPUTS>,
    pub(crate) edge: EdgeId,
    pub(crate) open: Tx,
    pub(crate) mutual_close: Tx,
    pub(crate) timeout_close: Tx,
    party_a_passkey: SoftPasskey,
    party_b_passkey: SoftPasskey,
}

impl KernelFixture {
    pub(crate) fn payout_ids(&self) -> List<CoinId, MAX_EDGE_OUTPUTS> {
        Tx::close_output_ids(self.edge, &self.outputs)
    }

    // Read only by the kernel tests, and `kernel` is gated.
    #[cfg(any(feature = "validator", feature = "full-node"))]
    pub(crate) fn bad_auth_open(&self) -> Result<Tx, SoftPasskeyError> {
        let hash = Tx::open_hash(crate::domain::TEST_NETWORK, &self.funding, &self.terms);
        let wrong_hash = Tx::payload_hash(
            crate::domain::TEST_NETWORK,
            self.edge,
            CloseKind::Mutual,
            self.terms.hash(),
            &self.outputs,
        );
        Ok(Tx::open(
            self.funding.clone(),
            self.terms.clone(),
            PartyAuth::owner(Auth::webauthn(self.party_a_passkey.sign(wrong_hash)?)),
            PartyAuth::owner(Auth::webauthn(self.party_b_passkey.sign(hash)?)),
        ))
    }
}

fn coin_id(id: ObjectId) -> CoinId {
    CoinId::from_bytes(id.0)
}

pub(crate) fn kernel_fixture(timeout: u64) -> Result<KernelFixture, SoftPasskeyError> {
    kernel_fixture_at(timeout, 0, 7, 8)
}

pub(crate) fn kernel_fixture_at(
    timeout: u64,
    first_allocation: u16,
    party_a_secret: u8,
    party_b_secret: u8,
) -> Result<KernelFixture, SoftPasskeyError> {
    let party_a_passkey = SoftPasskey::from_secret_scalar([party_a_secret; 32])?;
    let party_b_passkey = SoftPasskey::from_secret_scalar([party_b_secret; 32])?;
    let party_a = SettlementKey::from(party_a_passkey.party_key());
    let party_b = SettlementKey::from(party_b_passkey.party_key());
    let party_b_allocation = first_allocation
        .checked_add(1)
        .expect("test fixture allocation index overflow");
    let party_a_inputs = List::take(
        [coin_id(genesis_object_id(first_allocation)); MAX_PARTY_INPUTS],
        1,
    );
    let party_b_inputs = List::take(
        [coin_id(genesis_object_id(party_b_allocation)); MAX_PARTY_INPUTS],
        1,
    );
    let funding = Funding::new(party_a_inputs, party_b_inputs);
    let mut payout_values = [Payout::default(); MAX_EDGE_OUTPUTS];
    if let Some(payout) = payout_values.first_mut() {
        *payout = Payout::new(party_a_passkey.party_key(), 40);
    }
    if let Some(payout) = payout_values.get_mut(1) {
        *payout = Payout::new(party_b_passkey.party_key(), 60);
    }
    let outputs = List::take(payout_values, 2);
    let terms = Terms::basic(
        ProtocolCode::new(1),
        Parties::new(
            PartyKeys::sole(party_a_passkey.party_key()),
            PartyKeys::sole(party_b_passkey.party_key()),
        ),
        BlockHeight::new(timeout),
        outputs.clone(),
    );
    let edge = Tx::edge_id_of(&funding, &terms);
    let open_hash = Tx::open_hash(crate::domain::TEST_NETWORK, &funding, &terms);
    let open = Tx::open(
        funding.clone(),
        terms.clone(),
        PartyAuth::owner(Auth::webauthn(party_a_passkey.sign(open_hash)?)),
        PartyAuth::owner(Auth::webauthn(party_b_passkey.sign(open_hash)?)),
    );
    let close_hash = Tx::payload_hash(
        crate::domain::TEST_NETWORK,
        edge,
        CloseKind::Mutual,
        terms.hash(),
        &outputs,
    );
    let mutual_close = Tx::close(
        edge,
        Proof::mutual(
            PartyAuth::owner(Auth::webauthn(party_a_passkey.sign(close_hash)?)),
            PartyAuth::owner(Auth::webauthn(party_b_passkey.sign(close_hash)?)),
        ),
        outputs.clone(),
    );
    let timeout_close =
        Tx::timeout_close(edge, &terms).expect("basic terms commit a timeout payout");

    Ok(KernelFixture {
        allocations: vec![(party_a, 40), (party_b, 60)],
        party_a,
        funding,
        terms,
        outputs,
        edge,
        open,
        mutual_close,
        timeout_close,
        party_a_passkey,
        party_b_passkey,
    })
}

/// An owner's reshape of `inputs` into `outputs`, signed by
/// [`owner_signer`]`(owner)`, and the ids of the coins it issues.
pub(crate) fn reshape(
    owner: u8,
    inputs: &[ObjectId],
    outputs: &[(SettlementKey, Option<SettlementKey>, u64)],
) -> (Transaction, Vec<ObjectId>) {
    reshape_authorized(inputs, outputs, |hash| {
        Auth::native(owner_signer(owner).sign(hash))
    })
}

/// The same consuming reshape for either supported owner authorization curve.
pub(crate) fn reshape_authorized(
    inputs: &[ObjectId],
    outputs: &[(SettlementKey, Option<SettlementKey>, u64)],
    authorize: impl FnOnce(hellas_kernel::PayloadHash) -> Auth,
) -> (Transaction, Vec<ObjectId>) {
    let mut input_ids = [CoinId::from_bytes([0; 32]); hellas_kernel::MAX_EDGE_INPUTS];
    for (slot, id) in input_ids.iter_mut().zip(inputs) {
        *slot = CoinId::from_bytes(id.0);
    }
    let inputs = List::take(input_ids, inputs.len());
    let mut payouts = [Payout::default(); MAX_EDGE_OUTPUTS];
    for (slot, (owner, delegate, value)) in payouts.iter_mut().zip(outputs) {
        *slot = Payout::delegated(
            owner.into_kernel(),
            delegate.map(SettlementKey::into_kernel),
            *value,
        );
    }
    let outputs = List::take(payouts, outputs.len());
    let hash = hellas_kernel::Reshape::payload_hash(crate::domain::TEST_NETWORK, &inputs, &outputs);
    let ids = hellas_kernel::Reshape::output_ids(crate::domain::TEST_NETWORK, &inputs, &outputs)
        .iter()
        .copied()
        .map(crate::domain::coin_object_id)
        .collect();
    let auth = authorize(hash);
    (
        Transaction::Kernel(Tx::Owner(hellas_kernel::Reshape::new(
            inputs, outputs, auth,
        ))),
        ids,
    )
}
