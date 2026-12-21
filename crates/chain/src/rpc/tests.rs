use super::*;
use crate::execution::store::UtxoDatabase;
use crate::{
    config::Config,
    domain::{KERNEL_FEES, ObjectKey, Transaction, genesis_object_id},
    execution::{
        ChainVerifier, execute_all,
        store::utxo_db_config,
        test_support::{
            consensus_fixture, finality_envelope, index_block, index_genesis, owner_key, run_qmdb,
        },
    },
    indexer::fixtures::spawn_archive,
    owner_index::ApplyOutcome,
};
use commonware_codec::Encode as _;
use commonware_cryptography::Digestible as _;
use commonware_glue::stateful::db::{DatabaseSet, Merkleized as _, Unmerkleized as _};
use commonware_runtime::{Handle, Supervisor as _};
use hellas_channel::test_support::context;
use hellas_kernel::{BlockHash, BlockHeight, Context as KernelContext, PartyAuth};
use std::collections::BTreeSet;

#[cfg(feature = "client")]
mod witness;

struct ResponseFixture {
    client: LocalLightClient,
    database: Option<UtxoDatabase<commonware_runtime::tokio::Context>>,
    owner_index: OwnerIndex,
    chain_indexer: crate::indexer::fixtures::ArchiveSource,
    allocations: Vec<(SettlementKey, u64)>,
    contest: crate::HellasBlock,
    cases: Box<ResponseCases>,
    valid_responses: Vec<hellas_kernel::Move>,
    _indexer: Handle<()>,
}

struct ResponseCases {
    valid: hellas_kernel::Move,
    opposite: hellas_kernel::Move,
    second: hellas_kernel::Move,
    bad_action: hellas_kernel::Move,
    absent: hellas_kernel::Move,
}

fn response_cases(
    channel: &crate::domain::test_channel::TestChannel,
    start_id: hellas_kernel::StartId,
    valid: &hellas_kernel::Move,
) -> Box<ResponseCases> {
    use hellas_kernel::{ChannelAction, Move, Side, Sig};
    let mut bad_action = channel.response(start_id, Side::B, 62);
    if let ChannelAction::Raise { auth, .. } = &mut bad_action.action {
        *auth = PartyAuth::owner(Sig::from_bytes([0; 64]));
    }
    Box::new(ResponseCases {
        valid: valid.clone(),
        opposite: channel.response(start_id, Side::A, 1),
        second: channel.response(start_id, Side::B, 61),
        bad_action,
        absent: Move {
            edge: EdgeId::from_bytes([0xa8; 32]),
            ..valid.clone()
        },
    })
}

async fn response_fixture(
    runtime: commonware_runtime::tokio::Context,
    partition: &'static str,
) -> Box<ResponseFixture> {
    response_fixture_with_contests(runtime, partition, 1).await
}

async fn response_fixture_with_contests(
    runtime: commonware_runtime::tokio::Context,
    partition: &'static str,
    contest_count: usize,
) -> Box<ResponseFixture> {
    response_fixture_at(runtime, partition, contest_count, None).await
}

async fn response_fixture_at(
    runtime: commonware_runtime::tokio::Context,
    partition: &'static str,
    contest_count: usize,
    tip_height: Option<u64>,
) -> Box<ResponseFixture> {
    use crate::domain::test_channel::TestChannel;
    use hellas_kernel::{ChannelAction, Side, Tx, channel_record_slot, parse_channel_record};
    let channels: Vec<_> = (0..contest_count).map(TestChannel::new).collect();
    let allocations: Vec<_> = channels.iter().flat_map(|c| c.allocations).collect();
    let network = crate::domain::TEST_NETWORK;
    let config = utxo_db_config(partition, 1024, 8);
    let mut database = Some(
        <UtxoDatabase<_> as DatabaseSet<_>>::init(runtime.child("response_database"), config, None)
            .await,
    );
    let genesis = index_genesis();
    let opens: Vec<_> = channels.iter().map(TestChannel::open).collect();
    let floor_root = apply(&mut database, &allocations, 1, &opens).await;
    let floor = index_block(&genesis, floor_root, opens);
    let actions: Vec<_> = channels
        .iter()
        .map(|c| Transaction::Kernel(Tx::move_action(c.movement(ChannelAction::Expire))))
        .collect();
    let root = apply(&mut database, &allocations, 2, &actions).await;
    let contest = index_block(&floor, root, actions);
    let db = database.as_ref().unwrap().reader();
    let reader = db.read().await.unwrap();
    let mut valid_responses = Vec::new();
    let mut first = None;
    for ch in &channels {
        let id = registry_chunk_object_id(channel_record_slot(network, ch.edge));
        let Some(Object::RegistryChunk(chunk)) = reader.get(&id).await.unwrap() else {
            panic!("missing expiry record")
        };
        let record = parse_channel_record(Some(chunk), ch.edge).unwrap().unwrap();
        let valid = ch.response(record.start_id, Side::B, 60);
        if first.is_none() {
            first = Some(response_cases(ch, record.start_id, &valid));
        }
        valid_responses.push(valid);
    }
    drop(reader);
    let mut finalized = vec![floor, contest.clone()];
    for h in 3..=tip_height.unwrap_or(2) {
        let root = apply(&mut database, &allocations, h, &[]).await;
        let block = index_block(finalized.last().unwrap(), root, vec![]);
        finalized.push(block);
    }
    let consensus = consensus_fixture(95);
    let (chain_indexer, handle) = spawn_archive(
        runtime,
        partition,
        Config {
            mailbox_size: 32,
            replay_buffer: 32,
            write_buffer: 32,
            page_cache_size: 1024,
            page_cache_count: 8,
            ..Config::default()
        },
        consensus.verifier.clone(),
        genesis.clone(),
    )
    .await
    .expect("chain indexer");
    for block in &finalized {
        chain_indexer
            .publish_proof(block.clone(), &finality_envelope(&consensus, block))
            .await
            .expect("finalized ingest");
    }
    let owner_index = OwnerIndex::new(network, &genesis, allocations.clone());
    for block in &finalized {
        assert_eq!(
            owner_index.apply_finalized(block),
            Ok(ApplyOutcome::Applied)
        );
    }
    let client = LocalLightClient::new(
        database.as_ref().unwrap().reader(),
        owner_index.clone(),
        Mempool::default(),
        chain_indexer.archive.clone(),
        ConsensusInfo {
            validators: Vec::new(),
            threshold_identity: Vec::new(),
            network_id: network.as_str().to_string(),
        },
    );
    Box::new(ResponseFixture {
        client,
        database,
        owner_index,
        chain_indexer,
        allocations,
        contest,
        cases: first.expect("a response fixture needs a contest"),
        valid_responses,
        _indexer: handle,
    })
}

/// Admission validates the next inclusion height against the turn deadline.
#[test]
fn answer_at_the_next_blocks_deadline_is_refused() {
    use hellas_kernel::Encode as _;
    use hellas_rpc::pb::{
        chain::{SubmitTxOutcome as ProtoOutcome, SubmitWorkResponseRequest},
        services::light_client::LightClientHandler,
    };
    for (tip, admitted) in [(3, true), (4, false)] {
        run_qmdb(move |runtime| async move {
            let fixture = response_fixture_at(runtime, "response_deadline", 1, Some(tip)).await;
            let (activity_tx, _activity_rx) = tokio::sync::broadcast::channel(1);
            let rpc =
                crate::server::LightClientRpc::new(fixture.client.clone(), activity_tx, context());
            let mut bytes = vec![0; hellas_kernel::Move::MAX_ENCODED_SIZE];
            let written = fixture.cases.valid.write_to(&mut bytes);
            bytes.truncate(written);
            let outcome = LightClientHandler::submit_work_response(
                &rpc,
                SubmitWorkResponseRequest { response: bytes },
                hellas_wire::TransportContext::default(),
            )
            .await
            .map(|response| response.outcome);
            if admitted {
                assert_eq!(outcome.ok(), Some(ProtoOutcome::Enqueued as i32));
            } else {
                assert_ne!(
                    outcome.ok(),
                    Some(ProtoOutcome::Enqueued as i32),
                    "a response included at its deadline is late",
                );
                assert!(
                    fixture
                        .client
                        .mempool()
                        .inner
                        .lock()
                        .await
                        .channel_moves
                        .is_empty()
                );
            }
        });
    }
}

fn response_transaction(response: &hellas_kernel::Move) -> Transaction {
    Transaction::Kernel(hellas_kernel::Tx::move_action(response.clone()))
}

#[test]
fn round7_general_ids_cannot_block_response() {
    use hellas_kernel::Encode as _;
    use hellas_rpc::pb::{
        chain::{
            SubmitTxOutcome as ProtoOutcome, SubmitTxRequest, SubmitWorkResponseRequest,
            submit_tx_request,
        },
        services::light_client::LightClientHandler,
    };
    use hellas_wire::{PeerIdentity, TransportContext};

    run_qmdb(|runtime| async move {
        let fixture = response_fixture(runtime, "round7_response_source_isolation").await;
        let (activity_tx, _activity_rx) = tokio::sync::broadcast::channel(1);
        let rpc =
            crate::server::LightClientRpc::new(fixture.client.clone(), activity_tx, context());
        let general = hellas_kernel::test_support::valid_open_tx().expect("general tx fixture");
        let mut general_bytes = vec![0; hellas_kernel::Tx::MAX_ENCODED_SIZE];
        let written = general.write_to(&mut general_bytes);
        general_bytes.truncate(written);
        let request = SubmitTxRequest {
            tx: Some(submit_tx_request::Tx::KernelTx(general_bytes)),
        };

        for identity in 0_u16..256 {
            let mut bytes = [0_u8; 32];
            bytes[..2].copy_from_slice(&identity.to_be_bytes());
            let response = LightClientHandler::submit_tx(
                &rpc,
                request.clone(),
                TransportContext {
                    peer: Some(PeerIdentity(bytes)),
                    auth_level: hellas_wire::AuthLevel::Vouched,
                    ..TransportContext::default()
                },
            )
            .await
            .expect("general submission has an honest outcome");
            assert!(matches!(
                ProtoOutcome::try_from(response.outcome),
                Ok(ProtoOutcome::Enqueued | ProtoOutcome::Duplicate)
            ));
        }
        let response = LightClientHandler::submit_tx(
            &rpc,
            request,
            TransportContext {
                peer: Some(PeerIdentity([0xff; 32])),
                auth_level: hellas_wire::AuthLevel::Vouched,
                ..TransportContext::default()
            },
        )
        .await
        .expect("a saturated source table returns an outcome");
        assert_eq!(response.outcome, ProtoOutcome::Full as i32);

        let mut response_bytes = vec![0; hellas_kernel::Move::MAX_ENCODED_SIZE];
        let written = fixture.cases.valid.write_to(&mut response_bytes);
        response_bytes.truncate(written);
        let response = LightClientHandler::submit_work_response(
            &rpc,
            SubmitWorkResponseRequest {
                response: response_bytes,
            },
            TransportContext::default(),
        )
        .await
        .expect("response route is independent of general identities");
        assert_eq!(response.outcome, ProtoOutcome::Enqueued as i32);
        let mempool = fixture.client.mempool().inner.lock().await;
        assert_eq!(mempool.general.len(), 1);
        assert_eq!(mempool.channel_moves.len(), 1);
    });
}

#[test]
fn round3_certificate_only_response_is_rejected_and_one_slot_per_finalized_contest() {
    use hellas_kernel::Encode as _;
    use hellas_rpc::pb::{
        chain::{SubmitTxRequest, submit_tx_request},
        services::light_client::LightClientHandler,
    };
    use hellas_wire::TransportContext;

    run_qmdb(|runtime| async move {
        let fixture = response_fixture(runtime, "response_finalized_slot").await;
        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fixture.cases.absent))
                .await
                .expect("absent contest is an admission outcome"),
            SubmitTxOutcome::ValidationRejected,
        );
        assert!(
            fixture
                .client
                .mempool()
                .inner
                .lock()
                .await
                .channel_moves
                .is_empty()
        );

        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fixture.cases.bad_action))
                .await
                .expect("bad action is an admission outcome"),
            SubmitTxOutcome::ValidationRejected,
        );
        assert!(
            fixture
                .client
                .mempool()
                .inner
                .lock()
                .await
                .channel_moves
                .is_empty()
        );

        let hellas_kernel::ChannelAction::Raise { start_id, side, .. } =
            &fixture.cases.valid.action
        else {
            panic!("expected a certified raise");
        };
        let concession = crate::domain::test_channel::TestChannel::new(0).concede(*start_id, *side);
        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&concession))
                .await
                .unwrap(),
            SubmitTxOutcome::Enqueued,
        );
        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fixture.cases.valid))
                .await
                .expect("valid response admission"),
            SubmitTxOutcome::Enqueued,
        );
        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fixture.cases.valid))
                .await
                .expect("exact resident admission"),
            SubmitTxOutcome::Duplicate,
        );
        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fixture.cases.second))
                .await
                .expect("higher certificate replaces the resident"),
            SubmitTxOutcome::Enqueued,
        );
        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fixture.cases.valid))
                .await
                .unwrap(),
            SubmitTxOutcome::Full,
            "a lower certificate cannot displace the higher pending floor",
        );
        let mempool = fixture.client.mempool().inner.lock().await;
        assert_eq!(mempool.channel_moves.len(), 1);
        assert_eq!(
            mempool
                .channel_moves
                .values()
                .next()
                .unwrap()
                .transaction
                .response(),
            Some(&fixture.cases.second),
        );
        drop(mempool);
        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fixture.cases.opposite))
                .await
                .unwrap(),
            SubmitTxOutcome::Enqueued
        );
        assert_eq!(
            fixture
                .client
                .mempool()
                .inner
                .lock()
                .await
                .channel_moves
                .len(),
            2
        );

        // The general wire method cannot smuggle the response into the
        // general queue; the dedicated method is the only wire spelling.
        let tx = hellas_kernel::Tx::move_action(fixture.cases.valid);
        let mut bytes = vec![0; hellas_kernel::Tx::MAX_ENCODED_SIZE];
        let written = tx.write_to(&mut bytes);
        bytes.truncate(written);
        let (activity_tx, _activity_rx) = tokio::sync::broadcast::channel(1);
        let rpc = crate::server::LightClientRpc::new(fixture.client, activity_tx, context());
        let error = LightClientHandler::submit_tx(
            &rpc,
            SubmitTxRequest {
                tx: Some(submit_tx_request::Tx::KernelTx(bytes)),
            },
            TransportContext::default(),
        )
        .await
        .expect_err("SubmitTx rejects hellas_kernel::Move");
        assert_eq!(error.code(), hellas_wire::WireCode::InvalidArgument);
    });
}

#[test]
fn resident_invalidated_by_finality_is_dropped_before_full() {
    run_qmdb(|runtime| async move {
        let mut fixture =
            response_fixture_with_contests(runtime, "response_finality_sweep", 2).await;
        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fixture.cases.valid))
                .await
                .expect("valid response admission"),
            SubmitTxOutcome::Enqueued,
        );

        // Consensus executes the same response authoritatively. Once that
        // block finalizes, the old resident is no longer valid because
        // the contest record is answered.
        let transactions = vec![response_transaction(&fixture.cases.valid)];
        let root = apply(
            &mut fixture.database,
            &fixture.allocations,
            3,
            &transactions,
        )
        .await;
        let answered = index_block(&fixture.contest, root, transactions);
        let consensus = consensus_fixture(95);
        fixture
            .chain_indexer
            .publish_proof(answered.clone(), &finality_envelope(&consensus, &answered))
            .await
            .expect("answered block finalizes");
        assert_eq!(
            fixture.owner_index.apply_finalized(&answered),
            Ok(ApplyOutcome::Applied)
        );

        let fresh = fixture.valid_responses[1].clone();
        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fresh))
                .await
                .expect("fresh finalized contest is admitted"),
            SubmitTxOutcome::Enqueued,
        );
        let mempool = fixture.client.mempool().inner.lock().await;
        assert_eq!(
            mempool.channel_moves.len(),
            1,
            "the finalized-invalid resident is removed before insertion",
        );
        assert!(
            mempool
                .channel_moves
                .contains_key(&response_transaction(&fresh).channel_move().unwrap().1),
            "the freed response slot is reusable",
        );
    });
}

#[test]
fn invalid_incoming_response_does_not_sweep_residents() {
    run_qmdb(|runtime| async move {
        let fixture = response_fixture(runtime, "response_auth_before_sweep").await;
        let resident = MempoolEntry::new(response_transaction(&fixture.cases.bad_action));
        let resident_digest = resident.digest;
        fixture
            .client
            .mempool()
            .inner
            .lock()
            .await
            .channel_moves
            .insert(resident.transaction.channel_move().unwrap().1, resident);

        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fixture.cases.bad_action))
                .await
                .expect("bad action is an admission outcome"),
            SubmitTxOutcome::ValidationRejected,
        );
        let mempool = fixture.client.mempool().inner.lock().await;
        assert_eq!(mempool.channel_moves.len(), 1);
        assert_eq!(
            mempool
                .channel_moves
                .values()
                .next()
                .map(|entry| entry.digest),
            Some(resident_digest),
            "an unauthenticated newcomer never reaches the resident sweep",
        );
    });
}

#[test]
fn full_response_mempool_reuses_slot_invalidated_by_finality() {
    run_qmdb(|runtime| async move {
        let mut fixture = response_fixture_with_contests(
            runtime,
            "response_full_finality_sweep",
            CHANNEL_MEMPOOL_CAPACITY + 1,
        )
        .await;
        let hellas_kernel::ChannelAction::Raise { start_id, side, .. } = fixture.cases.valid.action
        else {
            panic!("fixture answer")
        };
        let exit = crate::domain::test_channel::TestChannel::new(0).exit(start_id, side.other());
        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&exit))
                .await
                .unwrap(),
            SubmitTxOutcome::Enqueued
        );
        for response in fixture
            .valid_responses
            .iter()
            .take(CHANNEL_MEMPOOL_CAPACITY)
        {
            assert_eq!(
                fixture
                    .client
                    .submit_tx(response_transaction(response))
                    .await
                    .expect("live response admission"),
                SubmitTxOutcome::Enqueued,
            );
        }
        assert_eq!(
            fixture
                .client
                .mempool()
                .inner
                .lock()
                .await
                .channel_moves
                .len(),
            CHANNEL_MEMPOOL_CAPACITY + 1,
        );

        let invalidated = fixture.valid_responses[0].clone();
        let transactions = vec![response_transaction(&invalidated)];
        let root = apply(
            &mut fixture.database,
            &fixture.allocations,
            3,
            &transactions,
        )
        .await;
        let answered = index_block(&fixture.contest, root, transactions);
        let consensus = consensus_fixture(95);
        fixture
            .chain_indexer
            .publish_proof(answered.clone(), &finality_envelope(&consensus, &answered))
            .await
            .expect("answered block finalizes");
        assert_eq!(
            fixture.owner_index.apply_finalized(&answered),
            Ok(ApplyOutcome::Applied)
        );

        let fresh = fixture.valid_responses[CHANNEL_MEMPOOL_CAPACITY].clone();
        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fresh))
                .await
                .expect("fresh contest admission"),
            SubmitTxOutcome::Enqueued,
            "the finalized-invalid resident is swept before the capacity decision",
        );
        let mempool = fixture.client.mempool().inner.lock().await;
        assert_eq!(mempool.channel_moves.len(), CHANNEL_MEMPOOL_CAPACITY + 1);
        assert!(
            mempool
                .channel_moves
                .contains_key(&response_transaction(&fresh).channel_move().unwrap().1)
        );
    });
}

async fn finalized_payload_indexer(
    context: commonware_runtime::tokio::Context,
    genesis: crate::HellasBlock,
    finalized: crate::HellasBlock,
) -> (crate::indexer::fixtures::ArchiveSource, Handle<()>) {
    let fixture = consensus_fixture(91);
    let config = Config {
        mailbox_size: 32,
        replay_buffer: 32,
        write_buffer: 32,
        page_cache_size: 1024,
        page_cache_count: 8,
        ..Config::default()
    };
    let (indexer, handle) = spawn_archive(
        context,
        "rpc_finalized_floor",
        config,
        fixture.verifier.clone(),
        genesis,
    )
    .await
    .expect("chain indexer");
    indexer
        .publish_proof(finalized.clone(), &finality_envelope(&fixture, &finalized))
        .await
        .expect("finalized floor ingest");
    (indexer, handle)
}

#[test]
fn work_channel_snapshot_reads_every_object_at_one_finalized_block() {
    run_qmdb(|runtime| async move {
        let f = response_fixture(runtime, "channel_snapshot").await;
        let edge = f.cases.valid.edge;
        let funding = BTreeSet::from([CoinId::from_bytes(genesis_object_id(0).into())]);
        let query = WorkChannelQuery { edge, funding };
        let snapshot = f
            .client
            .work_channel_snapshot(query.clone())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.block().payload, f.contest.digest());
        assert_eq!(snapshot.query(), &query);
        assert_eq!(snapshot.edge().unwrap().terms(), f.cases.valid.terms.hash());
        assert_eq!(snapshot.record().unwrap().edge, edge);
        assert!(snapshot.live_funding().is_empty());
        let absent = WorkChannelQuery {
            edge: EdgeId::from_bytes([0xaa; 32]),
            funding: query.funding,
        };
        let other = f
            .client
            .work_channel_snapshot(absent)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(other.record(), None);
        assert_eq!(other.edge(), None);
    });
}

async fn apply(
    database: &mut Option<UtxoDatabase<commonware_runtime::tokio::Context>>,
    allocations: &[(SettlementKey, u64)],
    height: u64,
    transactions: &[Transaction],
) -> Digest {
    let writer = database.take().unwrap();
    let batches = crate::execution::test_support::fresh_batch(&writer).await;
    let batches = execute_all(
        KernelContext::with_fees(
            crate::domain::TEST_NETWORK,
            BlockHeight::new(height),
            BlockHash::from_bytes([0; BlockHash::LENGTH]),
            KERNEL_FEES,
        ),
        &ChainVerifier::new(),
        transactions,
        allocations,
        batches,
    )
    .await
    .expect("block executes");
    let merkleized = batches.merkleize().await.expect("state merkleizes");
    let root = merkleized.root();
    *database = Some(crate::execution::test_support::commit(writer, merkleized).await);
    root
}

/// The extracted validator is sampled for every response it judged,
/// and for nothing it did not judge.
///
/// An admitted response and a rejected one both paid for validation, so
/// both are samples, and the `admissible` field lets a reader separate
/// them without a second seam.
/// General traffic reaches no validator here and emits nothing.
#[test]
fn every_judged_response_is_one_validation_sample() {
    use hellas_rpc::observe::Samples;
    use tracing::instrument::WithSubscriber as _;

    run_qmdb(|runtime| async move {
        let fixture = response_fixture(runtime, "validation_seam").await;
        let samples = std::sync::Arc::new(Samples::new());

        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fixture.cases.valid))
                .with_subscriber(samples.clone())
                .await
                .expect("a live response is an admission outcome"),
            SubmitTxOutcome::Enqueued,
        );
        assert_eq!(
            fixture
                .client
                .submit_tx(response_transaction(&fixture.cases.bad_action))
                .with_subscriber(samples.clone())
                .await
                .expect("a bad action signature is an admission outcome"),
            SubmitTxOutcome::ValidationRejected,
        );
        let general = Transaction::Kernel(
            hellas_kernel::test_support::valid_open_tx().expect("general tx fixture"),
        );
        assert_eq!(
            fixture
                .client
                .submit_tx(general)
                .with_subscriber(samples.clone())
                .await
                .expect("general submission has an outcome"),
            SubmitTxOutcome::Enqueued,
        );

        let judged = samples.of("validation_ms");
        assert_eq!(
            judged.len(),
            2,
            "two responses were judged; general traffic is judged by nothing here",
        );
        assert_eq!(judged[0].field("admissible"), Some("true"));
        assert_eq!(judged[1].field("admissible"), Some("false"));
        assert_ne!(
            judged[0].field("start_id"),
            None,
            "each sample names the contest it judged",
        );
        assert!(
            judged.iter().all(|sample| sample.ms >= 0.0),
            "every sample carries the duration it is a sample of",
        );
    });
}

#[test]
fn finalized_reads_inside_the_commit_before_publish_window_use_the_committed_block() {
    run_qmdb(|runtime| async move {
        let indexer_context = runtime.child("publication_indexer");
        let config = utxo_db_config("publication_rpc", 1024, 8);
        let mut database =
            Some(<UtxoDatabase<_> as DatabaseSet<_>>::init(runtime, config, None).await);
        let owner = owner_key(41);
        let allocations = vec![(owner, 100)];
        let genesis = index_genesis();
        let root = apply(&mut database, &allocations, 1, &[]).await;
        let floor = index_block(&genesis, root, vec![]);
        let (chain_indexer, _handle) =
            finalized_payload_indexer(indexer_context, genesis.clone(), floor.clone()).await;
        let index = OwnerIndex::new(crate::domain::TEST_NETWORK, &genesis, allocations.clone());
        index.apply_finalized(&floor).unwrap();
        let local = LocalLightClient::new(
            database.as_ref().unwrap().reader(),
            index.clone(),
            Mempool::default(),
            chain_indexer.archive.clone(),
            ConsensusInfo {
                validators: vec![],
                threshold_identity: vec![],
                network_id: crate::domain::TEST_NETWORK.as_str().into(),
            },
        );
        let (reshape, ids) = crate::execution::test_support::reshape(
            41,
            &[genesis_object_id(0)],
            &[(owner, None, 100)],
        );
        // Commit the real database but deliberately stop before App::finalized's
        // cursor publication. All reads below run inside that exact window.
        let root = apply(
            &mut database,
            &allocations,
            2,
            std::slice::from_ref(&reshape),
        )
        .await;
        let next = index_block(&floor, root, vec![reshape]);
        chain_indexer
            .publish_proof(
                next.clone(),
                &finality_envelope(&consensus_fixture(91), &next),
            )
            .await
            .unwrap();
        assert_ne!(index.cursor().state_root, root);
        let edge = EdgeId::from_bytes([71; 32]);
        let query = WorkChannelQuery {
            edge,
            funding: BTreeSet::new(),
        };
        // Every read resolves at once against the committed block; none waits
        // for the cursor, and nothing is published below.
        let coin = hellas_kernel::CoinId::from_bytes(ids[0].0);
        let (objects, held, snapshot) = async {
            tokio::join!(
                local.get_objects(vec![ObjectKey::Coin(coin), ObjectKey::Edge(edge)]),
                local.get_holdings(owner, None),
                local.work_channel_snapshot(query.clone()),
            )
        }
        .await;
        assert_eq!(index.cursor().payload, floor.digest());
        let objects = objects.unwrap().unwrap();
        assert_eq!(objects.block.state_root, root);
        assert_eq!(objects.coin(coin).unwrap().unwrap().value, 100);
        assert_eq!(objects.edge(edge).unwrap(), None);
        let held = held.unwrap().unwrap();
        assert_eq!(held.block.payload, next.digest());
        assert_eq!(held.block.state_root, root);
        let coins: Vec<_> = held
            .owned_coins(owner)
            .into_iter()
            .map(|(id, coin)| (id, coin.value))
            .collect();
        assert_eq!(coins, vec![(CoinId::from_bytes(ids[0].0), 100)]);
        assert_eq!(snapshot.unwrap().unwrap().block().payload, next.digest());

        // State that is not the next finalized block is refused at once, rather
        // than served at a block it was not read at.
        let (spend, _) =
            crate::execution::test_support::reshape(41, &[ids[0]], &[(owner, None, 100)]);
        apply(&mut database, &allocations, 3, &[spend]).await;
        for result in [
            local.get_holdings(owner, None).await.map(|_| ()),
            local.work_channel_snapshot(query).await.map(|_| ()),
        ] {
            assert!(matches!(result, Err(QueryError::StateUnavailable(message))
                if message == "database state is not a finalized block"));
        }
    });
}
