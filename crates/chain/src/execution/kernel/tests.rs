use super::*;
use crate::domain::{KERNEL_FEES, MAX_TXS_PER_BLOCK};
use crate::execution::{
    ChainVerifier,
    store::{UtxoDatabase, utxo_db_config},
    test_support::{
        commit, fresh_batch, index_block, index_genesis, kernel_fixture, kernel_fixture_at,
        owner_key, owner_signer, run_qmdb,
    },
};
use crate::owner_index::{ApplyOutcome, OwnerIndex};
use commonware_glue::stateful::db::{DatabaseSet, Merkleized as _, Unmerkleized as _};
use commonware_runtime::{Supervisor as _, tokio};
use hellas_kernel::{BlockHash, BlockHeight, InsertError, PartyAuth, PartyKeys};
use std::collections::{BTreeMap, BTreeSet};

fn context(height: u64) -> KernelContext {
    KernelContext::with_fees(
        crate::domain::TEST_NETWORK,
        BlockHeight::new(height),
        BlockHash::from_bytes([height.saturating_sub(1) as u8; BlockHash::LENGTH]),
        KERNEL_FEES,
    )
}

async fn database(context: tokio::Context, partition: &str) -> UtxoDatabase<tokio::Context> {
    let config = utxo_db_config(partition, 1024, 8);
    <UtxoDatabase<_> as DatabaseSet<_>>::init(context, config, None).await
}

async fn apply_and_finalize(
    database: UtxoDatabase<tokio::Context>,
    context: KernelContext,
    txs: &[Transaction],
    genesis_allocations: &[(SettlementKey, u64)],
) -> (
    UtxoDatabase<tokio::Context>,
    commonware_cryptography::sha256::Digest,
) {
    let batches = fresh_batch(&database).await;
    let batches = execute_all(
        context,
        &ChainVerifier::new(),
        txs,
        genesis_allocations,
        batches,
    )
    .await
    .expect("block executes");
    let merkleized = batches.merkleize().await.expect("block merkleizes");
    let root = merkleized.root();
    (commit(database, merkleized).await, root)
}

async fn read_objects(
    database: &UtxoDatabase<tokio::Context>,
    ids: &BTreeSet<ObjectId>,
) -> (
    BTreeMap<ObjectId, Coin>,
    BTreeMap<ObjectId, hellas_kernel::Edge>,
) {
    let handle = database.reader();
    let reader = handle.read().await.unwrap();
    let mut coins = BTreeMap::new();
    let mut edges = BTreeMap::new();
    for id in ids {
        match reader.get(id).await.expect("QMDB object read") {
            Some(Object::Coin(coin)) => {
                coins.insert(*id, coin);
            }
            Some(Object::Edge(edge)) => {
                edges.insert(*id, edge);
            }
            Some(Object::RegistryChunk(chunk)) => {
                panic!("kernel open/close scenarios store no registry chunk, found {chunk:?}");
            }
            Some(Object::OwnerData(_)) => panic!("object id collided with owner metadata"),
            None => {}
        }
    }
    (coins, edges)
}

async fn assert_index_matches_qmdb(
    database: &UtxoDatabase<tokio::Context>,
    index: &OwnerIndex,
    known_ids: &[ObjectId],
    known_edge_owners: &[SettlementKey],
) {
    let indexed_coins = index.all_coins_for_test();
    let indexed_edges = index.all_edges_for_test();
    // QMDB does not expose a full object iterator. Probe every id derived
    // from the applied transaction graph plus every id known to the index,
    // so index-only extras cannot hide from this state-set comparison.
    let mut probe_ids: BTreeSet<_> = known_ids.iter().copied().collect();
    probe_ids.extend(indexed_coins.keys().copied());
    probe_ids.extend(indexed_edges.keys().copied());

    let (coins, edges) = read_objects(database, &probe_ids).await;
    assert_eq!(indexed_coins, coins);
    assert_eq!(
        indexed_edges.keys().copied().collect::<BTreeSet<_>>(),
        edges.keys().copied().collect::<BTreeSet<_>>()
    );

    let mut edge_owners: BTreeSet<_> = known_edge_owners.iter().copied().collect();
    for (id, edge) in &edges {
        let indexed = edge.parties();
        assert_eq!(indexed_edges.get(id), Some(&indexed));
        edge_owners.extend(crate::owner_index::edge_keys(indexed));
    }
    for owner in edge_owners {
        let expected: Vec<_> = edges
            .iter()
            .filter_map(|(id, edge)| {
                let indexed = edge.parties();
                crate::owner_index::edge_keys(indexed)
                    .contains(&owner)
                    .then_some((*id, indexed))
            })
            .collect();
        assert_eq!(index.get_edges_by_owner(&owner), expected);
    }
}

#[test]
fn qmdb_genesis_open_mutual_close_lands_payouts_and_consumes_edge() {
    run_qmdb(|runtime| async move {
        let database = database(runtime, "mutual_close").await;
        let fixture = kernel_fixture(10).expect("kernel fixture");
        let (database, _) = apply_and_finalize(
            database,
            context(1),
            &[Transaction::Kernel(fixture.open.clone())],
            &fixture.allocations,
        )
        .await;

        let edge_id = edge_object_id(fixture.edge);
        assert!(matches!(
            database
                .reader()
                .read()
                .await
                .unwrap()
                .get(&edge_id)
                .await
                .expect("edge read"),
            Some(Object::Edge(_))
        ));

        let (database, _) = apply_and_finalize(
            database,
            context(2),
            &[Transaction::Kernel(fixture.mutual_close.clone())],
            &fixture.allocations,
        )
        .await;
        assert_eq!(
            database
                .reader()
                .read()
                .await
                .unwrap()
                .get(&edge_id)
                .await
                .expect("edge read"),
            None
        );
        for (id, payout) in fixture.payout_ids().iter().zip(&fixture.outputs) {
            assert_eq!(
                database
                    .reader()
                    .read()
                    .await
                    .unwrap()
                    .get(&coin_object_id(*id))
                    .await
                    .expect("payout read"),
                Some(Object::Coin(Coin::owned(
                    SettlementKey::from(payout.owner()),
                    payout.value(),
                )))
            );
        }
    });
}

#[test]
fn owner_index_matches_qmdb_across_reshape_and_channel_blocks() {
    run_qmdb(|runtime| async move {
        let database = database(runtime, "index_qmdb_agreement").await;
        let mutual = kernel_fixture(10).expect("mutual-close fixture");
        let timeout = kernel_fixture_at(4, 2, 9, 10).expect("timeout-close fixture");
        let mut allocations = mutual.allocations.clone();
        allocations.extend_from_slice(&timeout.allocations);
        allocations.push((owner_key(21), 90));

        let (reshape, reshape_ids) = crate::execution::test_support::reshape(
            21,
            &[genesis_object_id(4)],
            &[
                (owner_key(21), Some(owner_key(23)), 35),
                (owner_key(22), None, 55),
            ],
        );
        let (reshape_recipient, reshape_change) = (reshape_ids[0], reshape_ids[1]);
        let mutual_edge_id = edge_object_id(mutual.edge);
        let timeout_edge_id = edge_object_id(timeout.edge);
        let mutual_payout_ids: Vec<_> = mutual
            .payout_ids()
            .iter()
            .copied()
            .map(coin_object_id)
            .collect();
        let timeout_payout_ids: Vec<_> = timeout
            .payout_ids()
            .iter()
            .copied()
            .map(coin_object_id)
            .collect();
        let mut known_ids: Vec<_> = (0..=4).map(genesis_object_id).collect();
        known_ids.extend([
            reshape_recipient,
            reshape_change,
            mutual_edge_id,
            timeout_edge_id,
        ]);
        known_ids.extend_from_slice(&mutual_payout_ids);
        known_ids.extend_from_slice(&timeout_payout_ids);
        known_ids.sort_unstable();
        known_ids.dedup();
        let mutual_parties = mutual.terms.parties();
        let timeout_parties = timeout.terms.parties();
        let known_edge_owners = [
            SettlementKey::from(mutual_parties.get(hellas_kernel::Side::A).owner()),
            SettlementKey::from(mutual_parties.get(hellas_kernel::Side::B).owner()),
            SettlementKey::from(timeout_parties.get(hellas_kernel::Side::A).owner()),
            SettlementKey::from(timeout_parties.get(hellas_kernel::Side::B).owner()),
        ];
        let genesis = index_genesis();
        let index = OwnerIndex::new(crate::domain::TEST_NETWORK, &genesis, allocations.clone());
        let first_txs = vec![
            reshape,
            Transaction::Kernel(mutual.open.clone()),
            Transaction::Kernel(timeout.open.clone()),
        ];
        let (database, first_root) =
            apply_and_finalize(database, context(1), &first_txs, &allocations).await;
        let first_block = index_block(&genesis, first_root, first_txs);
        assert_eq!(
            index.apply_finalized(&first_block),
            Ok(ApplyOutcome::Applied)
        );
        assert_index_matches_qmdb(&database, &index, &known_ids, &known_edge_owners).await;

        let second_txs = vec![Transaction::Kernel(mutual.mutual_close.clone())];
        let (database, second_root) =
            apply_and_finalize(database, context(2), &second_txs, &allocations).await;
        let second_block = index_block(&first_block, second_root, second_txs);
        assert_eq!(
            index.apply_finalized(&second_block),
            Ok(ApplyOutcome::Applied)
        );
        assert_index_matches_qmdb(&database, &index, &known_ids, &known_edge_owners).await;

        let third_txs = Vec::new();
        let (database, third_root) =
            apply_and_finalize(database, context(3), &third_txs, &allocations).await;
        let third_block = index_block(&second_block, third_root, third_txs);
        assert_eq!(
            index.apply_finalized(&third_block),
            Ok(ApplyOutcome::Applied)
        );
        assert_index_matches_qmdb(&database, &index, &known_ids, &known_edge_owners).await;

        let fourth_txs = vec![Transaction::Kernel(timeout.timeout_close.clone())];
        let (database, fourth_root) =
            apply_and_finalize(database, context(4), &fourth_txs, &allocations).await;
        let fourth_block = index_block(&third_block, fourth_root, fourth_txs);
        assert_eq!(
            index.apply_finalized(&fourth_block),
            Ok(ApplyOutcome::Applied)
        );
        assert_index_matches_qmdb(&database, &index, &known_ids, &known_edge_owners).await;
    });
}

#[test]
fn qmdb_timeout_close_succeeds_after_height_advance() {
    run_qmdb(|runtime| async move {
        let database = database(runtime, "timeout_close").await;
        let fixture = kernel_fixture(3).expect("kernel fixture");
        let (database, _) = apply_and_finalize(
            database,
            context(1),
            &[Transaction::Kernel(fixture.open.clone())],
            &fixture.allocations,
        )
        .await;
        let (database, _) =
            apply_and_finalize(database, context(2), &[], &fixture.allocations).await;
        let (database, _) = apply_and_finalize(
            database,
            context(3),
            &[Transaction::Kernel(fixture.timeout_close.clone())],
            &fixture.allocations,
        )
        .await;

        assert_eq!(
            database
                .reader()
                .read()
                .await
                .unwrap()
                .get(&edge_object_id(fixture.edge))
                .await
                .expect("edge read"),
            None
        );
        for id in fixture.payout_ids().iter() {
            assert!(matches!(
                database
                    .reader()
                    .read()
                    .await
                    .unwrap()
                    .get(&coin_object_id(*id))
                    .await
                    .expect("payout read"),
                Some(Object::Coin(_))
            ));
        }
    });
}

#[test]
fn identical_kernel_block_has_identical_qmdb_root() {
    run_qmdb(|runtime| async move {
        let first = database(runtime.child("determinism_a"), "determinism_a").await;
        let second = database(runtime.child("determinism_b"), "determinism_b").await;
        let fixture = kernel_fixture(10).expect("kernel fixture");
        let txs = [Transaction::Kernel(fixture.open.clone())];
        let (_, first_root) =
            apply_and_finalize(first, context(1), &txs, &fixture.allocations).await;
        let (_, second_root) =
            apply_and_finalize(second, context(1), &txs, &fixture.allocations).await;
        assert_eq!(first_root, second_root);
    });
}

#[test]
fn kernel_error_taxonomy_distinguishes_transient_drop_and_fatal() {
    run_qmdb(|runtime| async move {
        let fixture = kernel_fixture(10).expect("kernel fixture");

        let missing_database = database(runtime.child("missing"), "missing_taxonomy").await;
        let missing_batches = fresh_batch(&missing_database).await;
        let (_, included, retained) = execute_proposal(
            context(1),
            &ChainVerifier::new(),
            vec![Transaction::Kernel(fixture.open.clone())],
            &[],
            MAX_TXS_PER_BLOCK,
            usize::MAX,
            missing_batches,
        )
        .await
        .expect("missing input is not fatal");
        assert!(included.is_empty());
        assert_eq!(retained.len(), 1);

        let bad_auth_database = database(runtime.child("bad_auth"), "bad_auth_taxonomy").await;
        let bad_auth_batches = fresh_batch(&bad_auth_database).await;
        let (_, included, retained) = execute_proposal(
            context(1),
            &ChainVerifier::new(),
            vec![Transaction::Kernel(
                fixture.bad_auth_open().expect("bad-auth fixture"),
            )],
            &fixture.allocations,
            MAX_TXS_PER_BLOCK,
            usize::MAX,
            bad_auth_batches,
        )
        .await
        .expect("bad auth is a non-fatal drop");
        assert!(included.is_empty());
        assert!(retained.is_empty());

        let contract_database = database(runtime.child("contract"), "contract_taxonomy").await;
        let contract_batches = fresh_batch(&contract_database).await;
        let contract_batches = execute_all(
            context(1),
            &ChainVerifier::new(),
            &[],
            &fixture.allocations,
            contract_batches,
        )
        .await
        .expect("genesis seed");
        let working = load_kernel_slots(&contract_batches, context(1), &fixture.open)
            .await
            .expect("preload funded slots");
        let input = fixture
            .funding
            .get(hellas_kernel::Side::A)
            .iter()
            .next()
            .copied()
            .expect("party_a input");
        let fatal = classify_kernel_error(&working, ApplyError::MissingCoin { id: input });
        assert!(fatal.is_fatal_storage());
        assert_eq!(
            fatal,
            ExecutionError::KernelHostContract {
                error: ApplyError::MissingCoin { id: input },
            }
        );
        assert!(
            ExecutionError::KernelHostContract {
                error: ApplyError::CoinInsertRejected {
                    id: input,
                    reason: InsertError::Unavailable,
                },
            }
            .is_fatal_storage()
        );
    });
}

#[test]
fn response_with_removed_edge_is_dropped_from_proposals() {
    run_qmdb(|runtime| async move {
        let database = database(runtime, "removed_response_edge").await;
        let channel = crate::domain::test_channel::TestChannel::new(0);
        let response =
            channel.response(hellas_kernel::StartId::default(), hellas_kernel::Side::A, 7);
        let (_, included, retained) = execute_proposal(
            context(1),
            &ChainVerifier::new(),
            vec![Transaction::Kernel(KernelTx::move_action(response))],
            &[],
            MAX_TXS_PER_BLOCK,
            usize::MAX,
            fresh_batch(&database).await,
        )
        .await
        .expect("a removed response edge is a non-fatal drop");
        assert!(included.is_empty());
        assert!(retained.is_empty());
    });
}

/// The lifetime cap covers every open, not just paid channels.
///
/// It once sat behind the paid-channel early return, so a
/// basic edge could commit a `u64::MAX` timeout — permanent under
/// exactly the justification the cap exists for, since zero
/// lifetime fees price the span at nothing either way.
#[test]
fn basic_opens_are_bounded_by_the_lifetime_cap() {
    use hellas_kernel::{
        Auth, BlockHeight as KernelHeight, Funding, Key as KernelKey, List,
        MAX_EDGE_OUTPUTS as OUTPUTS, MAX_PARTY_INPUTS as INPUTS, Parties, Payout as KernelPayout,
        ProtocolCode, Sig, Terms as KernelTerms,
    };
    run_qmdb(|runtime| async move {
        let database = database(runtime, "basic_lifetime_cap").await;
        let batches = fresh_batch(&database).await;
        let basic_open = |timeout: u64| {
            let terms = KernelTerms::basic(
                ProtocolCode::new(1),
                Parties::new(
                    PartyKeys::sole(KernelKey::from_bytes([2; KernelKey::LENGTH])),
                    PartyKeys::sole(KernelKey::from_bytes([3; KernelKey::LENGTH])),
                ),
                KernelHeight::new(timeout),
                List::take([KernelPayout::default(); OUTPUTS], 0),
            );
            let zero = CoinId::from_bytes([0; CoinId::LENGTH]);
            let empty = List::take([zero; INPUTS], 0);
            let garbage = Auth::native(Sig::from_bytes([0; 64]));
            Transaction::Kernel(KernelTx::open(
                Funding::new(empty.clone(), empty),
                terms,
                PartyAuth::owner(garbage.clone()),
                PartyAuth::owner(garbage),
            ))
        };
        let over = 1 + crate::domain::MAX_EDGE_LIFETIME_BLOCKS + 1;
        let (batches, error) = *apply_transaction(
            batches,
            context(1),
            &ChainVerifier::new(),
            &basic_open(over),
        )
        .await
        .err()
        .expect("an unbounded basic open is refused");
        assert_eq!(
            error,
            ExecutionError::EdgeLifetimeExceeded {
                blocks: crate::domain::MAX_EDGE_LIFETIME_BLOCKS + 1,
                max: crate::domain::MAX_EDGE_LIFETIME_BLOCKS,
            }
        );

        // In-cap, the gate falls through to ordinary kernel
        // validation — proof the cap is what refused the first one.
        let (_batches, error) =
            *apply_transaction(batches, context(1), &ChainVerifier::new(), &basic_open(50))
                .await
                .err()
                .expect("kernel still validates admitted opens");
        assert!(matches!(error, ExecutionError::KernelApply { .. }));
    });
}

/// The database host loads a channel's edge and one contest slot for each
/// move, including a second move against the first one's newly written record.
#[test]
fn bilateral_channel_settles_from_authenticated_database_state() {
    use hellas_kernel::{
        ChannelAction, Proof, Side, Tx, channel_record_slot, contest_digest, parse_channel_record,
        settle,
    };
    run_qmdb(|runtime| async move {
        let database = database(runtime, "bilateral_paid_channel").await;
        let channel = crate::domain::test_channel::TestChannel::new(0);
        let allocations = &channel.allocations;
        let (database, _) =
            apply_and_finalize(database, context(1), &[channel.open()], allocations).await;
        let movement = |a| Transaction::Kernel(Tx::move_action(a));
        let (database, _) = apply_and_finalize(
            database,
            context(2),
            &[movement(channel.movement(ChannelAction::Expire))],
            allocations,
        )
        .await;
        let slot = channel_record_slot(crate::domain::TEST_NETWORK, channel.edge);
        let handle = database.reader();
        let read = || async {
            let reader = handle.read().await.unwrap();
            let Some(Object::RegistryChunk(chunk)) =
                reader.get(&registry_chunk_object_id(slot)).await.unwrap()
            else {
                return None;
            };
            parse_channel_record(Some(chunk), channel.edge).unwrap()
        };
        let opened = read().await.unwrap();
        let turns = [
            movement(channel.response(opened.start_id, Side::A, 7)),
            movement(channel.response(opened.start_id, Side::B, 12)),
        ];
        let (database, _) = apply_and_finalize(database, context(3), &turns, allocations).await;
        let record = read().await.unwrap();
        assert_eq!(record.lanes, [12, 7]);
        assert_eq!(record.spoke, [true, true]);
        let handle = database.reader();
        let reader = handle.read().await.unwrap();
        let Some(Object::Edge(edge)) = reader.get(&edge_object_id(channel.edge)).await.unwrap()
        else {
            panic!("live edge")
        };
        drop(reader);
        let hellas_kernel::TermsProfile::Channel(terms) = channel.terms.profile() else {
            panic!("paid terms")
        };
        let height = BlockHeight::new(
            record.start_height + terms.timing.response.max(terms.timing.evidence),
        );
        let commitment = contest_digest(
            crate::domain::TEST_NETWORK,
            channel.edge,
            channel.terms.hash(),
            Some(&record),
            height,
            terms.timing.response,
        );
        let outputs = settle(
            terms,
            edge.values(),
            Some(&record),
            height,
            record.lanes,
            None,
        )
        .unwrap();
        let close = Tx::close(
            channel.edge,
            Proof::Contested {
                terms: channel.terms.clone(),
                contest: commitment,
            },
            outputs.clone(),
        );
        let (database, _) = apply_and_finalize(
            database,
            context(height.get()),
            &[Transaction::Kernel(close)],
            allocations,
        )
        .await;
        assert_eq!(read().await, None);
        let handle = database.reader();
        let reader = handle.read().await.unwrap();
        assert_eq!(
            reader.get(&edge_object_id(channel.edge)).await.unwrap(),
            None
        );
        for ((id, value), side) in Tx::close_output_ids(channel.edge, &outputs)
            .iter()
            .zip([97, 107])
            .zip(Side::ALL)
        {
            let Some(Object::Coin(coin)) = reader.get(&coin_object_id(*id)).await.unwrap() else {
                panic!("payout missing")
            };
            assert_eq!(coin.owner, allocations[side.index()].0);
            assert_eq!(coin.value, value);
        }
    });
}

#[test]
fn timeout_not_reached_is_retained_but_proof_expired_is_dropped() {
    let input = EdgeId::from_bytes([0x55; EdgeId::LENGTH]);
    let working = BlockWorkingSet::new();
    let timeout_not_reached = classify_kernel_error(
        &working,
        ApplyError::InvalidProof {
            input,
            reason: InvalidProofReason::TimeoutNotReached,
        },
    );
    assert_eq!(
        timeout_not_reached,
        ExecutionError::KernelApply {
            error: ApplyError::InvalidProof {
                input,
                reason: InvalidProofReason::TimeoutNotReached,
            },
        }
    );
    assert!(timeout_not_reached.is_transient_for_mempool());

    let proof_expired = classify_kernel_error(
        &working,
        ApplyError::InvalidProof {
            input,
            reason: InvalidProofReason::ProofExpired,
        },
    );
    assert_eq!(
        proof_expired,
        ExecutionError::KernelApply {
            error: ApplyError::InvalidProof {
                input,
                reason: InvalidProofReason::ProofExpired,
            },
        }
    );
    assert!(!proof_expired.is_transient_for_mempool());
}

#[test]
fn open_edge_id_collision_with_coin_is_wrong_kind_drop_and_preserves_state() {
    run_qmdb(|runtime| async move {
        let database = database(runtime, "open_coin_collision").await;
        let fixture = kernel_fixture(10).expect("kernel fixture");
        let batches = fresh_batch(&database).await;
        let batches = execute_all(
            context(1),
            &ChainVerifier::new(),
            &[],
            &fixture.allocations,
            batches,
        )
        .await
        .expect("genesis seed");
        let collision_id = edge_object_id(fixture.edge);
        let collision = Object::Coin(Coin::owned(fixture.party_a, 7));
        let batches = batches.write(collision_id, Some(collision));
        let verifier = ChainVerifier::new();
        let (batches, error) = *apply_transaction(
            batches,
            context(1),
            &verifier,
            &Transaction::Kernel(fixture.open.clone()),
        )
        .await
        .err()
        .expect("coin collision rejects open");
        assert_eq!(
            error,
            ExecutionError::WrongObjectKind {
                id: collision_id,
                expected: ObjectKind::Edge,
                actual: ObjectKind::Coin,
            }
        );
        assert!(!error.is_transient_for_mempool());

        let (batches, included, retained) = execute_proposal(
            context(1),
            &ChainVerifier::new(),
            vec![Transaction::Kernel(fixture.open.clone())],
            &[],
            MAX_TXS_PER_BLOCK,
            usize::MAX,
            batches,
        )
        .await
        .expect("wrong-kind candidate is a non-fatal proposal drop");
        assert!(included.is_empty());
        assert!(retained.is_empty());
        let batches = execute_all(context(1), &ChainVerifier::new(), &included, &[], batches)
            .await
            .expect("block without dropped open replays");
        assert_eq!(
            batches.get(&collision_id).await.expect("collision read"),
            Some(collision)
        );
        for (index, (owner, value)) in fixture.allocations.iter().enumerate() {
            let id = genesis_object_id(u16::try_from(index).expect("fixture index"));
            assert_eq!(
                batches.get(&id).await.expect("funding read"),
                Some(Object::Coin(Coin::owned(*owner, *value)))
            );
        }
    });
}

#[test]
fn open_edge_id_collision_with_edge_is_edge_exists_drop_and_preserves_state() {
    run_qmdb(|runtime| async move {
        let database = database(runtime, "open_edge_collision").await;
        let fixture = kernel_fixture(10).expect("kernel fixture");
        let batches = fresh_batch(&database).await;
        let batches = execute_all(
            context(1),
            &ChainVerifier::new(),
            &[],
            &fixture.allocations,
            batches,
        )
        .await
        .expect("genesis seed");
        let collision_id = edge_object_id(fixture.edge);
        let collision = Object::Edge(crate::domain::test_edge());
        let batches = batches.write(collision_id, Some(collision));
        let verifier = ChainVerifier::new();
        let (batches, error) = *apply_transaction(
            batches,
            context(1),
            &verifier,
            &Transaction::Kernel(fixture.open.clone()),
        )
        .await
        .err()
        .expect("edge collision rejects open");
        assert_eq!(
            error,
            ExecutionError::KernelApply {
                error: ApplyError::EdgeExists { id: fixture.edge },
            }
        );
        assert!(!error.is_transient_for_mempool());

        let (batches, included, retained) = execute_proposal(
            context(1),
            &ChainVerifier::new(),
            vec![Transaction::Kernel(fixture.open.clone())],
            &[],
            MAX_TXS_PER_BLOCK,
            usize::MAX,
            batches,
        )
        .await
        .expect("edge-exists candidate is a non-fatal proposal drop");
        assert!(included.is_empty());
        assert!(retained.is_empty());
        let batches = execute_all(context(1), &ChainVerifier::new(), &included, &[], batches)
            .await
            .expect("block without dropped open replays");
        assert_eq!(
            batches.get(&collision_id).await.expect("collision read"),
            Some(collision)
        );
        for (index, (owner, value)) in fixture.allocations.iter().enumerate() {
            let id = genesis_object_id(u16::try_from(index).expect("fixture index"));
            assert_eq!(
                batches.get(&id).await.expect("funding read"),
                Some(Object::Coin(Coin::owned(*owner, *value)))
            );
        }
    });
}

#[test]
fn registry_chunk_slots_load_from_the_authenticated_database() {
    run_qmdb(|runtime| async move {
        let database = database(runtime, "registry_slots").await;
        let chunk = crate::domain::test_registry_chunk();
        let stored = hellas_kernel::RegistryChunkId::derive(
            crate::domain::TEST_NETWORK,
            hellas_kernel::RegistryNamespace::Channel,
            [0x33; 32],
            0,
        );
        let absent = hellas_kernel::RegistryChunkId::derive(
            crate::domain::TEST_NETWORK,
            hellas_kernel::RegistryNamespace::Channel,
            [0x33; 32],
            1,
        );
        // A chunk id whose slot is occupied by another object kind.
        let occupied = hellas_kernel::RegistryChunkId::derive(
            crate::domain::TEST_NETWORK,
            hellas_kernel::RegistryNamespace::Channel,
            [0x44; 32],
            0,
        );

        let batches = fresh_batch(&database).await;
        let batches = batches.write(
            registry_chunk_object_id(stored),
            Some(Object::RegistryChunk(chunk)),
        );
        let batches = batches.write(
            registry_chunk_object_id(occupied),
            Some(Object::Coin(Coin::owned(
                SettlementKey::from_bytes([0x42; SettlementKey::LENGTH]),
                5,
            ))),
        );

        // The chunk survives the object codec's fixed-size padding
        // and comes back byte-identical.
        let mut working = BlockWorkingSet::new();
        load_registry_chunk_slot(&batches, &mut working, stored)
            .await
            .expect("stored chunk loads");
        assert_eq!(working.registry_chunk(stored), Some(chunk));

        // An empty slot is declared, not skipped: the kernel may
        // still write it, and a write to an undeclared slot fails.
        load_registry_chunk_slot(&batches, &mut working, absent)
            .await
            .expect("absent chunk loads as an empty slot");
        assert_eq!(working.registry_chunk(absent), None);

        assert_eq!(
            load_registry_chunk_slot(&batches, &mut working, occupied).await,
            Err(ExecutionError::WrongObjectKind {
                id: registry_chunk_object_id(occupied),
                expected: ObjectKind::RegistryChunk,
                actual: ObjectKind::Coin,
            }),
        );

        let undeclared = hellas_kernel::RegistryChunkId::derive(
            crate::domain::TEST_NETWORK,
            hellas_kernel::RegistryNamespace::Channel,
            [0x55; 32],
            0,
        );
        let mut batch = hellas_kernel::Store::begin(&mut working);
        assert_eq!(
            hellas_kernel::Batch::insert_registry_chunk(&mut batch, undeclared, chunk),
            Err(InsertError::Unavailable),
        );
        assert_eq!(
            hellas_kernel::Batch::insert_registry_chunk(&mut batch, absent, chunk),
            Ok(())
        );
        hellas_kernel::Batch::commit(batch);
        assert_eq!(working.registry_chunk(absent), Some(chunk));
    });
}

/// Two transitions in one block may write and delete separate registry slots.
#[test]
fn registry_writes_and_deletes_replay_into_the_block_batch() {
    run_qmdb(|runtime| async move {
        let database = database(runtime, "registry_replay").await;
        let chunk = crate::domain::test_registry_chunk();
        let created = hellas_kernel::RegistryChunkId::derive(
            crate::domain::TEST_NETWORK,
            hellas_kernel::RegistryNamespace::Channel,
            [0x61; 32],
            0,
        );
        let removed = hellas_kernel::RegistryChunkId::derive(
            crate::domain::TEST_NETWORK,
            hellas_kernel::RegistryNamespace::Channel,
            [0x61; 32],
            1,
        );

        // `removed` is durable before the block; `created` is not.
        let batches = fresh_batch(&database).await;
        let batches = batches.write(
            registry_chunk_object_id(removed),
            Some(Object::RegistryChunk(chunk)),
        );

        // The post-apply working set: the kernel filled one slot
        // and emptied the other.
        let mut working = BlockWorkingSet::new();
        working.insert_registry_chunk_slot(created, Some(chunk));
        working.insert_registry_chunk_slot(removed, None);

        let mut batches = batches;
        for mutation in [
            hellas_kernel::RegistryMutation::write(created, chunk),
            hellas_kernel::RegistryMutation::delete(removed),
        ] {
            let diff = hellas_kernel::RegistryDiff::from(Some(mutation));
            let error;
            (batches, error) = replay_kernel_registry(batches, &working, &diff);
            assert_eq!(error, None);
        }
        let merkleized = batches.merkleize().await.expect("block merkleizes");
        let database = commit(database, merkleized).await;

        let handle = database.reader();
        let reader = handle.read().await.unwrap();
        assert_eq!(
            reader
                .get(&registry_chunk_object_id(created))
                .await
                .expect("QMDB read"),
            Some(Object::RegistryChunk(chunk)),
            "a written slot is durable",
        );
        assert_eq!(
            reader
                .get(&registry_chunk_object_id(removed))
                .await
                .expect("QMDB read"),
            None,
            "a deleted slot is gone",
        );
    });
}

/// The working set is the store the kernel just wrote through, so a
/// slot that does not hold what the diff says it holds means the
/// host's `Batch` is not that store. Replaying it anyway would
/// commit a state no kernel produced.
#[test]
fn registry_replay_refuses_a_working_set_that_disagrees_with_the_diff() {
    run_qmdb(|runtime| async move {
        let database = database(runtime, "registry_replay_disagrees").await;
        let chunk = crate::domain::test_registry_chunk();
        let id = hellas_kernel::RegistryChunkId::derive(
            crate::domain::TEST_NETWORK,
            hellas_kernel::RegistryNamespace::Channel,
            [0x62; 32],
            0,
        );
        let expected = Some(ExecutionError::KernelHostContract {
            error: ApplyError::RegistryChunkChanged { id },
        });

        // A write the working set does not reflect.
        let mut absent = BlockWorkingSet::new();
        absent.insert_registry_chunk_slot(id, None);
        let write = hellas_kernel::RegistryDiff::from(Some(
            hellas_kernel::RegistryMutation::write(id, chunk),
        ));
        let (batches, error) =
            replay_kernel_registry(fresh_batch(&database).await, &absent, &write);
        assert_eq!(error, expected);

        // A delete the working set did not perform.
        let mut present = BlockWorkingSet::new();
        present.insert_registry_chunk_slot(id, Some(chunk));
        let delete =
            hellas_kernel::RegistryDiff::from(Some(hellas_kernel::RegistryMutation::delete(id)));
        let (batches, error) = replay_kernel_registry(batches, &present, &delete);
        assert_eq!(error, expected);

        // Neither refusal wrote the slot.
        let merkleized = batches.merkleize().await.expect("block merkleizes");
        let database = commit(database, merkleized).await;
        let handle = database.reader();
        let reader = handle.read().await.unwrap();
        assert_eq!(
            reader
                .get(&registry_chunk_object_id(id))
                .await
                .expect("QMDB read"),
            None,
        );
    });
}

#[test]
fn registry_host_contract_failures_classify_like_coin_and_edge_ones() {
    let working = BlockWorkingSet::new();
    let id = hellas_kernel::RegistryChunkId::derive(
        crate::domain::TEST_NETWORK,
        hellas_kernel::RegistryNamespace::Channel,
        [0x11; 32],
        0,
    );

    // Undeclared slot: the value the transaction named is not live,
    // which is user error and transient for the mempool.
    let missing = classify_kernel_error(&working, ApplyError::MissingRegistryChunk { id });
    assert_eq!(
        missing,
        ExecutionError::ObjectNotFound {
            id: registry_chunk_object_id(id),
        }
    );
    assert!(missing.is_transient_for_mempool());

    // A chunk that moved under the kernel, or an insert the store
    // refused, is the host breaking the Batch contract.
    for error in [
        ApplyError::RegistryChunkChanged { id },
        ApplyError::RegistryChunkInsertRejected {
            id,
            reason: InsertError::Exists,
        },
    ] {
        let classified = classify_kernel_error(&working, error);
        assert_eq!(classified, ExecutionError::KernelHostContract { error });
        assert!(classified.is_fatal_storage());
    }
}

#[test]
fn proposal_byte_budget_stops_admission_and_retains_the_tail() {
    run_qmdb(|runtime| async move {
        let database = database(runtime, "byte_budget").await;
        let fixture = kernel_fixture(10).expect("kernel fixture");
        let open = Transaction::Kernel(fixture.open.clone());
        let close = Transaction::Kernel(fixture.mutual_close.clone());
        let budget = open.encode_size();
        let batches = fresh_batch(&database).await;
        let (batches, included, retained) = execute_proposal(
            context(1),
            &ChainVerifier::new(),
            vec![open, close.clone(), close],
            &fixture.allocations,
            MAX_TXS_PER_BLOCK,
            budget,
            batches,
        )
        .await
        .expect("proposal execution");

        assert_eq!(included.len(), 1);
        assert_eq!(retained.len(), 2);
        assert!(matches!(included.first(), Some(Transaction::Kernel(tx)) if tx == &fixture.open));
        assert!(
            retained
                .iter()
                .all(|tx| matches!(tx, Transaction::Kernel(tx) if tx == &fixture.mutual_close))
        );
        assert!(matches!(
            batches
                .get(&edge_object_id(fixture.edge))
                .await
                .expect("edge read"),
            Some(Object::Edge(_))
        ));
    });
}

#[test]
fn owner_commitments_are_speculative_replayable_and_match_native_reconstruction() {
    run_qmdb(|runtime| async move {
        let mut first = database(runtime.child("owner_first"), "owner-first").await;
        let mut replay = database(runtime.child("owner_replay"), "owner-replay").await;
        let party_a = owner_signer(25);
        let party_b = owner_signer(26);
        let allocations = vec![(owner_key(25), 40), (owner_key(26), 60)];
        // Owners, signers and payout delegates differ. Reconstructing the
        // authenticated tree from the native index must retain all six keys.
        let parties = hellas_kernel::Parties::new(
            hellas_kernel::PartyKeys::new(
                party_a.party_key(),
                owner_key(21).into_kernel(),
                hellas_kernel::CoinDelegation::Plain(owner_key(22).into_kernel()),
            ),
            hellas_kernel::PartyKeys::new(
                party_b.party_key(),
                owner_key(23).into_kernel(),
                hellas_kernel::CoinDelegation::Plain(owner_key(24).into_kernel()),
            ),
        );
        let payouts = hellas_kernel::List::take(
            [
                parties.get(hellas_kernel::Side::A).payout(40, false),
                parties.get(hellas_kernel::Side::B).payout(60, false),
                hellas_kernel::Payout::default(),
                hellas_kernel::Payout::default(),
            ],
            2,
        );
        let funding = hellas_kernel::Funding::new(
            hellas_kernel::List::take(
                [hellas_kernel::CoinId::from_bytes(genesis_object_id(0).0);
                    hellas_kernel::MAX_PARTY_INPUTS],
                1,
            ),
            hellas_kernel::List::take(
                [hellas_kernel::CoinId::from_bytes(genesis_object_id(1).0);
                    hellas_kernel::MAX_PARTY_INPUTS],
                1,
            ),
        );
        let terms = hellas_kernel::Terms::basic(
            hellas_kernel::ProtocolCode::new(1),
            parties,
            hellas_kernel::BlockHeight::new(2),
            payouts,
        );
        let edge = hellas_kernel::Tx::edge_id_of(&funding, &terms);
        let hash = hellas_kernel::Tx::open_hash(crate::domain::TEST_NETWORK, &funding, &terms);
        let open = hellas_kernel::Tx::open(
            funding,
            terms.clone(),
            hellas_kernel::PartyAuth::owner(party_a.sign(hash)),
            hellas_kernel::PartyAuth::owner(party_b.sign(hash)),
        );
        let close = hellas_kernel::Tx::timeout_close(edge, &terms).unwrap();
        let genesis = index_genesis();
        let owners = OwnerIndex::new(crate::domain::TEST_NETWORK, &genesis, allocations.clone());
        let mut parent = genesis;
        for (height, tx) in [(1, open), (2, close)] {
            let before = super::super::owner_tree::root(&fresh_batch(&first).await)
                .await
                .unwrap();
            let batches = execute_all(
                context(height),
                &ChainVerifier::new(),
                &[Transaction::Kernel(tx.clone())],
                &allocations,
                fresh_batch(&first).await,
            )
            .await
            .unwrap();
            let expected = super::super::owner_tree::root(&batches).await.unwrap();
            // A competing/discarded speculative branch must not mutate the committed root.
            assert_eq!(
                super::super::owner_tree::root(&fresh_batch(&first).await)
                    .await
                    .unwrap(),
                before
            );
            let merkleized = batches.merkleize().await.unwrap();
            let state_root = merkleized.root();
            first = commit(first, merkleized).await;
            let replay_batches = execute_all(
                context(height),
                &ChainVerifier::new(),
                &[Transaction::Kernel(tx.clone())],
                &allocations,
                fresh_batch(&replay).await,
            )
            .await
            .unwrap();
            assert_eq!(
                super::super::owner_tree::root(&replay_batches)
                    .await
                    .unwrap(),
                expected
            );
            let replay_merkleized = replay_batches.merkleize().await.unwrap();
            assert_eq!(replay_merkleized.root(), state_root);
            replay = commit(replay, replay_merkleized).await;
            let block = index_block(&parent, state_root, vec![Transaction::Kernel(tx)])
                .with_owner_root(expected);
            owners.apply_finalized(&block).unwrap();
            let mut rebuilt = crate::owner_proof::MemoryOwnerTree::default();
            for (id, coin) in owners.all_coins_for_test() {
                crate::owner_proof::update_holding(
                    &mut rebuilt,
                    coin.owner,
                    id,
                    Some((0, coin.value)),
                )
                .await
                .unwrap();
                if let Some(delegate) = coin.delegate().filter(|key| *key != coin.owner) {
                    crate::owner_proof::update_holding(&mut rebuilt, delegate, id, Some((2, 0)))
                        .await
                        .unwrap();
                }
            }
            for (id, edge) in owners.all_edges_for_test() {
                for key in crate::owner_index::edge_keys(edge) {
                    crate::owner_proof::update_holding(&mut rebuilt, key, id, Some((1, 0)))
                        .await
                        .unwrap();
                }
            }
            assert_eq!(
                crate::owner_proof::owner_root(&rebuilt).await.unwrap(),
                expected
            );
            let page = crate::owner_proof::prove_owner_page(
                &rebuilt,
                owner_key(25),
                0,
                crate::owner_proof::OWNER_PAGE_LIMIT,
            )
            .await
            .unwrap();
            crate::owner_proof::verify_owner_page(
                expected,
                owner_key(25),
                0,
                crate::owner_proof::OWNER_PAGE_LIMIT,
                &page,
            )
            .unwrap();
            parent = block;
        }
    });
}

#[test]
fn genesis_allocation_ids_stop_at_the_validator_index_boundary() {
    let owner = SettlementKey::from_bytes([2; 33]);
    let allocations: Vec<_> = (0..=u16::MAX as u64 + 1)
        .map(|value| (owner, value))
        .collect();
    let coins: Vec<_> = genesis_coins(&allocations).collect();
    assert_eq!(coins.len(), u16::MAX as usize + 1);
    assert_eq!(coins[0], (genesis_object_id(0), Coin::owned(owner, 0)));
    assert_eq!(
        coins.last(),
        Some(&(
            genesis_object_id(u16::MAX),
            Coin::owned(owner, u16::MAX as u64)
        ))
    );
}

mod channel_payment;
