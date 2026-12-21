use super::*;
use crate::LightClient as _;
use crate::execution::{
    ChainVerifier,
    store::{UtxoDatabase, empty_state, utxo_db_config},
};
use crate::{
    domain::{self, SettlementKey},
    execution::test_support::{ConsensusFixture, consensus_fixture, finality_envelope, run_qmdb},
};
use commonware_codec::Decode as _;
use commonware_consensus::{Block as _, Heightable as _, Reporter};
use commonware_consensus::{
    simplex::types::Context,
    types::{Epoch, Height, Round, View},
};
use commonware_glue::stateful::db::DatabaseSet;
use commonware_glue::stateful::db::{Merkleized as _, Unmerkleized as _};
use hellas_private::Durability::Crash;
use std::time::Duration;

struct Fixture {
    committee: ConsensusFixture,
    database: Option<UtxoDatabase<runtime::Context>>,
    head: HellasBlock,
    config: Config,
    allocations: Vec<(SettlementKey, u64)>,
}

impl Fixture {
    async fn new(runtime: runtime::Context, directory: &std::path::Path) -> Self {
        Self::new_in(runtime, directory, domain::TEST_NETWORK, 5000).await
    }
    async fn new_in(
        runtime: runtime::Context,
        directory: &std::path::Path,
        network: hellas_kernel::NetworkId,
        balance: u64,
    ) -> Self {
        let committee = consensus_fixture(97521);
        let signer = hellas_kernel::Secp256k1Signer::from_secret_scalar([17; 32]).unwrap();
        let allocations = vec![(SettlementKey::from(signer.party_key()), balance)];
        let genesis = hellas_genesis::Genesis {
            schema_version: 1,
            network_id: network.as_str().into(),
            validators: committee
                .leaders
                .iter()
                .rev()
                .enumerate()
                .map(|(i, key)| hellas_genesis::GenesisValidator {
                    public_key: hex::encode(key.encode()),
                    label: format!("validator-{i}"),
                })
                .collect(),
            allocations: allocations
                .iter()
                .map(|(key, balance)| hellas_genesis::GenesisAllocation {
                    address: key.to_string(),
                    balance: *balance,
                })
                .collect(),
        };
        let committee = crate::execution::test_support::consensus_fixture_in(
            97521,
            4,
            network,
            crate::genesis_digest(&genesis),
        );
        let (root, target) =
            empty_state(runtime.child("producer_genesis"), "producer", 4096, 128).await;
        let head = HellasBlock::genesis(
            committee.leaders.iter().min().unwrap().clone(),
            root,
            target,
            crate::genesis_digest(&genesis),
        );
        use commonware_cryptography::{Hasher as _, Sha256};
        let genesis_json = serde_json::to_string(&genesis).unwrap();
        let mut trust = hellas_genesis::ChainProfile::known(hellas_genesis::Chain::Devnet)
            .trust()
            .clone();
        trust.network_id = genesis.network_id.clone();
        trust.genesis_sha256 = hex::encode(Sha256::hash(&[genesis_json.as_bytes()]));
        trust.epochs[0].threshold_identity = hex::encode(committee.assembler.identity().encode());
        let profile = hellas_genesis::ChainProfile::custom(hellas_genesis::CustomChainFile {
            trust,
            validators: vec!["ws://unused.invalid".into()],
            genesis_json,
        })
        .unwrap();
        let mut config = Config::for_profile(
            crate::chain_dir::ChainDir::open(
                &hellas_private::StoreLocation::from_home(directory, Crash),
                &profile,
            )
            .unwrap(),
            vec![],
            None,
        )
        .unwrap();
        config.validators.clear();
        let database = <UtxoDatabase<_> as DatabaseSet<_>>::init(
            runtime.child("producer"),
            utxo_db_config(
                &format!("producer-{}", hex::encode(crate::genesis_digest(&genesis))),
                4096,
                128,
            ),
            None,
        )
        .await;
        Self {
            committee,
            database: Some(database),
            head,
            config,
            allocations,
        }
    }
    async fn next(&mut self) -> FinalizedBlock {
        let database = self.database.take().unwrap();
        let height = self.head.height().get() + 1;
        let batch = crate::execution::execute_all(
            hellas_kernel::Context::with_fees(
                crate::domain::network_id(self.config.genesis()).unwrap(),
                hellas_kernel::BlockHeight::new(height),
                hellas_kernel::BlockHash::from_bytes(self.head.digest().0),
                domain::KERNEL_FEES,
            ),
            &ChainVerifier::new(),
            &[],
            &self.allocations,
            crate::execution::test_support::fresh_batch(&database).await,
        )
        .await
        .unwrap();
        let owner_root = crate::execution::owner_tree::root(&batch).await.unwrap();
        let executed = batch.merkleize().await.unwrap();
        let block = HellasBlock::new(
            Context {
                round: Round::new(Epoch::zero(), View::new(height)),
                leader: self.committee.leaders[0].clone(),
                parent: (self.head.context().round.view(), self.head.digest()),
            },
            self.head.digest(),
            Height::new(height),
            height,
            executed.root(),
            executed.target(),
            vec![],
        )
        .with_owner_root(owner_root);
        self.database = Some(crate::execution::test_support::commit(database, executed).await);
        self.head = block.clone();
        self.certify(block)
    }
    fn certify(&self, block: HellasBlock) -> FinalizedBlock {
        FinalizedBlock {
            snapshot: crate::LatestBlock {
                height: block.height().get(),
                payload: block.digest(),
                state_root: block.state_root(),
                finalization: finality_envelope(&self.committee, &block),
            },
            block: block.encode().to_vec(),
        }
    }
}

#[test]
fn recovery_finds_the_first_committed_block_before_its_archive_acknowledgment() {
    use commonware_actor::Feedback;
    use commonware_consensus::{
        simplex::marshal::{Start, Update, resolver::handler},
        types::FixedEpocher,
    };
    use commonware_utils::NZUsize;
    #[derive(Clone)]
    struct HoldAcknowledgment(tokio::sync::mpsc::UnboundedSender<Update<HellasBlock>>);
    impl Reporter for HoldAcknowledgment {
        type Activity = Update<HellasBlock>;
        fn report(&mut self, update: Self::Activity) -> Feedback {
            self.0.send(update).unwrap();
            Feedback::Ok
        }
    }
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime.child("producer"), directory.path()).await;
        let genesis = fixture.head.clone();
        let owner = crate::owner_index::OwnerIndex::new(
            domain::TEST_NETWORK,
            &genesis,
            fixture.allocations.clone(),
        );
        let trust = Trust::Genesis(Arc::new(fixture.committee.verifier.clone()));
        let (actor, archive, _) = crate::indexer::init(
            runtime.child("archive"),
            "unacknowledged",
            &ArchiveConfig::default(),
            Start::Genesis(
                commonware_cryptography::Digested::compute(
                    genesis.clone(),
                    &commonware_parallel::Sequential,
                )
                .await,
            ),
            trust.clone(),
            FixedEpocher::new(NonZeroU64::new(u64::MAX).unwrap()),
            #[cfg(feature = "indexer-api")]
            None,
        )
        .await;
        let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .bind()
            .await
            .unwrap();
        let network =
            replication::Network::new(endpoint.clone(), trust.clone(), runtime.child("network"));
        let (receiver, handler) = handler::init(runtime.child("handler"), NZUsize!(256));
        let resolver = commonware_resolver::opaque::init::<_, _, _, PublicKey>(
            runtime.child("resolver"),
            replication::ArchiveFetcher {
                network,
                archive: archive.clone(),
            },
            handler,
            NZUsize!(256),
            commonware_utils::NZDuration!(Duration::from_millis(500)),
        );
        let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
        let task = actor.start_unbuffered(HoldAcknowledgment(send), (receiver, resolver));
        let block = fixture.next().await;
        let input = input::FinalizedInput::new(archive.clone(), Arc::default(), trust);
        input.accept(&block, None).await.unwrap();
        let acknowledgment = loop {
            let update = receive.recv().await.expect("archive remained open");
            if matches!(update, Update::Block(..)) {
                break update;
            }
        };
        assert_eq!(
            archive
                .marshal
                .get_processed()
                .await
                .map_or(0, |h| h.height().get()),
            0
        );
        assert_eq!(owner.cursor().height, 0);
        assert_eq!(
            crate::execution::pipeline::restore(
                &archive,
                &fixture.database.as_ref().unwrap().reader(),
                &owner,
                None,
                &genesis
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(owner.cursor().payload, block.snapshot.payload);
        // Stop the source without releasing its durable acknowledgment.
        task.abort();
        let _ = task.await;
        drop(acknowledgment);
        endpoint.close().await;
    });
}

#[test]
fn certified_future_history_suspends_retained_reads_until_ancestry_executes() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime, directory.path()).await;
        let node = FullNode::start(fixture.config.clone()).await.unwrap();
        apply(&node, fixture.next().await).await.unwrap();
        let retained = node.view().unwrap().client();
        let parent = fixture.next().await;
        let tip = fixture.next().await;
        node.accept_finalized(&tip).await.unwrap();
        assert_eq!(
            node.status(),
            NodeState::CatchingUp {
                observed: Some(3),
                executed: 1
            }
        );
        assert!(matches!(
            retained.get_latest_block().await,
            Err(QueryError::StateUnavailable(_))
        ));
        node.accept_finalized(&parent).await.unwrap();
        apply(&node, tip.clone()).await.unwrap();
        assert_eq!(
            retained.get_latest_block().await.unwrap().unwrap().payload,
            tip.snapshot.payload
        );
        node.shutdown().await.unwrap();
    });
}

#[test]
fn full_nodes_exchange_executed_state_without_a_validator() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime, &directory.path().join("a")).await;
        let seed = FullNode::start(fixture.config.clone()).await.unwrap();
        let block = fixture.next().await;
        apply(&seed, block.clone()).await.unwrap();
        let block2 = fixture.next().await;
        let mut config = fixture.config.clone();
        config.chain = crate::chain_dir::ChainDir::open(
            &hellas_private::StoreLocation::from_home(&directory.path().join("relay"), Crash),
            &config.chain,
        )
        .unwrap();
        config.peers = Vec::new();
        let a = FullNode::start(config).await.unwrap();
        // `a` learns its only peer after its live feed started, so the peer
        // registry's change signal, not a startup read, starts the feeder.
        a.0.network.seed(seed.endpoint_addr());
        a.wait_ready().await.unwrap();
        apply(&seed, block2.clone()).await.unwrap();
        a.finalized()
            .wait_for(|state| {
                matches!(state, NodeState::Halted { .. }) || state.executed_height() >= 2
            })
            .await
            .unwrap()
            .running()
            .unwrap();
        seed.shutdown().await.unwrap();
        let mut config = fixture.config.clone();
        config.chain = crate::chain_dir::ChainDir::open(
            &hellas_private::StoreLocation::from_home(&directory.path().join("b"), Crash),
            &config.chain,
        )
        .unwrap();
        config.peers = vec![a.endpoint_addr()];
        config.archive_blocks = NonZeroU64::new(1);
        let b = FullNode::start(config).await.unwrap();
        let view = b.wait_ready().await.unwrap();
        let coins = view
            .client()
            .get_holdings(fixture.allocations[0].0, None)
            .await
            .unwrap()
            .unwrap();
        let owned = coins.owned_coins(fixture.allocations[0].0);
        assert_eq!(owned.len(), 1);
        assert_eq!(owned[0].1.value, 5000);
        assert_eq!(coins.block.payload, block2.snapshot.payload);
        b.finalized()
            .wait_for(|state| {
                matches!(state, NodeState::Halted { .. }) || state.executed_height() >= 2
            })
            .await
            .unwrap()
            .running()
            .unwrap();
        assert_eq!(
            b.view().unwrap().client().committed_root_for_test().await,
            block2.snapshot.state_root
        );
        assert!(!archived(&b, 1).await);
        let local = b.view().unwrap().client();
        let historical = local
            .get_finalized_block(FinalizedBlockQuery::Height(1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(historical, block);
        // The public read subset does not trigger private recovery fetching.
        use hellas_rpc::{pb::chain as pb, services::chain_sync::ChainSyncHandler as _};
        let public = b
            .get_finalized_block(pb::GetFinalizedBlockRequest {
                query: Some(pb::get_finalized_block_request::Query::Height(1)),
            })
            .await
            .unwrap();
        assert!(public.block.is_none());
        a.shutdown().await.unwrap();
        assert!(
            local
                .get_finalized_block(FinalizedBlockQuery::Height(1))
                .await
                .is_err()
        );
        assert!(
            local
                .get_finalized_block(FinalizedBlockQuery::Height(999))
                .await
                .is_err()
        );
        b.shutdown().await.unwrap();
    });
}

#[test]
fn corrupt_proofs_cannot_raise_readiness_and_certified_root_failure_halts() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime, directory.path()).await;
        let node = FullNode::start(fixture.config.clone()).await.unwrap();
        let first = fixture.next().await;
        let mut corrupt = first.clone();
        corrupt.block[0] ^= 1;
        assert!(matches!(
            apply(&node, corrupt).await,
            Err(Error::InvalidBlock(_))
        ));
        let mut corrupt = first.clone();
        corrupt.snapshot.finalization[0] ^= 1;
        assert!(matches!(
            apply(&node, corrupt).await,
            Err(Error::InvalidBlock(_))
        ));
        assert_eq!(
            node.status(),
            NodeState::CatchingUp {
                observed: None,
                executed: 0
            }
        );
        assert_eq!(node.status().executed_height(), 0);
        apply(&node, first).await.unwrap();
        let second = fixture.next().await;
        let block =
            HellasBlock::decode(commonware_codec::Copying(second.block.as_slice())).unwrap();
        let bad = HellasBlock::new(
            block.context().clone(),
            block.parent(),
            block.height(),
            block.timestamp(),
            Digest::from([99; 32]),
            block.sync_target(),
            block.txs().to_vec(),
        )
        .with_owner_root(block.owner_root());
        assert!(matches!(
            apply(&node, fixture.certify(bad)).await,
            Err(Error::Query(_))
        ));
        assert_eq!(node.status().executed_height(), 1);
        assert!(node.view().is_err());
        assert!(apply(&node, second).await.is_err());
        assert!(node.shutdown().await.is_err());
    });
}

#[test]
fn shutdown_wakes_all_readiness_waiters_and_halt_is_terminal() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let fixture = Fixture::new(runtime, directory.path()).await;
        let node = FullNode::start(fixture.config).await.unwrap();
        let shutting_down = node.clone();
        // Poll both waiters before shutting down; each must wake on the halt.
        let (first, second, shutdown) = tokio::join!(biased;
            node.wait_ready(),
            node.wait_ready(),
            shutting_down.shutdown(),
        );
        shutdown.unwrap();
        assert!(first.is_err());
        assert!(second.is_err());
        assert!(node.0.core.readiness.cancel.is_cancelled());
        let NodeState::Halted {
            reason,
            executed: 0,
        } = node.status()
        else {
            panic!("shutdown must publish the halt");
        };
        node.0.core.readiness.advance(Some(1), 1);
        node.0.core.readiness.halt("later shutdown");
        assert_eq!(
            node.status(),
            NodeState::Halted {
                reason,
                executed: 1
            },
            "late publication cannot revive a halted node or replace its reason"
        );
        assert!(node.wait_ready().await.is_err());
    });
}

#[test]
fn pruned_archive_restarts_with_live_owner_state() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime, directory.path()).await;
        fixture.config.archive_blocks = NonZeroU64::new(2);
        let node = FullNode::start(fixture.config.clone()).await.unwrap();
        let mut last = fixture.next().await;
        apply(&node, last.clone()).await.unwrap();
        for _ in 1..260 {
            last = fixture.next().await;
            apply(&node, last.clone()).await.unwrap();
        }
        // The public retention floor is installed before execution is published.
        assert!(!archived(&node, 1).await);
        node.shutdown().await.unwrap();
        let node = FullNode::start(fixture.config.clone()).await.unwrap();
        assert!(
            node.view().is_err(),
            "restart needs a freshly verified head observation"
        );
        node.accept_finalized(&last).await.unwrap();
        assert_eq!(node.status().executed_height(), 260);
        let coins = node
            .view()
            .unwrap()
            .client()
            .get_holdings(fixture.allocations[0].0, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(coins.owned_coins(fixture.allocations[0].0)[0].1.value, 5000);
        assert_eq!(coins.block.payload, last.snapshot.payload);
        apply(&node, fixture.next().await).await.unwrap();
        assert_eq!(node.status().executed_height(), 261);
        node.shutdown().await.unwrap();
    });
}

#[test]
fn previous_chain_storage_is_refused_before_recovery() {
    for marker in [
        "chain_utxo_grafted_metadata_v4",
        "chain_genesis_probe_utxo_grafted_metadata_v4",
    ] {
        let home = tempfile::tempdir().unwrap();
        let directory = hellas_private::StoreLocation::for_test(home.path());
        std::fs::create_dir(directory.join(marker)).unwrap();
        let error = crate::execution::pipeline::lock(&directory).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("fresh network ID"));
    }
}

#[test]
fn a_state_directory_has_one_writer_and_retained_views_stop_on_shutdown() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime, directory.path()).await;
        let node = FullNode::start(fixture.config.clone()).await.unwrap();
        assert!(matches!(
            FullNode::start(fixture.config.clone()).await,
            Err(Error::Storage(_))
        ));
        apply(&node, fixture.next().await).await.unwrap();
        let view = node.view().unwrap();
        node.shutdown().await.unwrap();
        assert!(
            view.client()
                .get_applied_finalized_block(FinalizedBlockQuery::Latest)
                .await
                .is_err()
        );
        drop(view);
        let node = FullNode::start(fixture.config).await.unwrap();
        node.shutdown().await.unwrap();
    });
}

struct StateRequests {
    old_count: u64,
    requested: tokio::sync::Notify,
    advanced: tokio::sync::watch::Sender<bool>,
}
struct ReplayGate {
    height: u64,
    reached: tokio::sync::Notify,
    release: tokio::sync::watch::Sender<bool>,
}
#[derive(Clone)]
struct CorruptSource(
    hellas_rpc::pb::chain::GetFinalizedBlockResponse,
    Option<(FullNode, bool)>,
    Option<Arc<StateRequests>>,
    Option<Arc<ReplayGate>>,
);
#[allow(refining_impl_trait)]
impl hellas_rpc::services::chain_sync::ChainSyncHandler for CorruptSource {
    async fn get_latest_block(
        &self,
        _: hellas_rpc::pb::chain::GetLatestBlockRequest,
    ) -> Result<hellas_rpc::pb::chain::GetFinalizedBlockResponse, hellas_wire::WireStatus> {
        Ok(self.0.clone())
    }
    async fn get_finalized_block(
        &self,
        request: hellas_rpc::pb::chain::GetFinalizedBlockRequest,
    ) -> Result<hellas_rpc::pb::chain::GetFinalizedBlockResponse, hellas_wire::WireStatus> {
        if let Some((node, _)) = &self.1 {
            let response = hellas_rpc::services::chain_sync::ChainSyncHandler::get_finalized_block(
                node, request,
            )
            .await?;
            if let Some(gate) = &self.3
                && let Some(snapshot) = response
                    .block
                    .as_ref()
                    .and_then(|block| block.snapshot.as_ref())
                && snapshot.height <= gate.height
            {
                if snapshot.height == gate.height {
                    gate.reached.notify_one();
                }
                gate.release
                    .subscribe()
                    .wait_for(|released| *released)
                    .await
                    .unwrap();
            }
            return Ok(response);
        }
        Ok(self.0.clone())
    }
    async fn get_finalization(
        &self,
        _: hellas_rpc::pb::chain::GetFinalizationRequest,
    ) -> Result<hellas_rpc::pb::chain::GetFinalizationResponse, hellas_wire::WireStatus> {
        Ok(hellas_rpc::pb::chain::GetFinalizationResponse { certificate: None })
    }
    async fn get_operations(
        &self,
        request: hellas_rpc::pb::chain::GetOperationsRequest,
    ) -> Result<hellas_rpc::pb::chain::GetOperationsResponse, hellas_wire::WireStatus> {
        if let Some(state) = &self.2 {
            state.requested.notify_one();
        }
        let Some((node, corrupt)) = &self.1 else {
            return Err(hellas_wire::WireStatus::unimplemented(
                "fixture has no state",
            ));
        };
        if let Some(state) = &self.2 {
            if *corrupt {
                state.requested.notify_one();
            } else if request.op_count != state.old_count {
                state.advanced.send_replace(true);
            } else if request.start == 0 {
                // Hold one range until the live target advances. Commonware reuses
                // outstanding ranges, so other slots must remain free to progress.
                let mut advanced = state.advanced.subscribe();
                let advanced = tokio::select! {
                    _ = advanced.wait_for(|advanced| *advanced) => true,
                    () = hellas_channel::test_support::context().sleep(Duration::from_millis(200)) => false,
                };
                if !advanced {
                    return Err(hellas_wire::WireStatus::new(
                        hellas_wire::WireCode::Unavailable,
                        "state source busy",
                    ));
                }
            }
        }
        let mut response =
            hellas_rpc::services::chain_sync::ChainSyncHandler::get_operations(node, request)
                .await?;
        if *corrupt {
            let mut proof = commonware_storage::merkle::Proof::<
                commonware_storage::mmr::Family,
                Digest,
            >::decode_cfg(
                commonware_codec::Copying(response.proof.as_slice()), &128
            )
            .unwrap();
            if let Some(digest) = proof.digests.first_mut() {
                *digest = Digest::from([99; 32]);
            } else {
                proof.digests.push(Digest::from([99; 32]));
            }
            response.proof = proof.encode().to_vec();
        }
        Ok(response)
    }
    async fn subscribe_finalized(
        &self,
        _: hellas_rpc::pb::chain::GetLatestBlockRequest,
    ) -> Result<
        hellas_rpc::call::ResponseStream<hellas_rpc::pb::chain::GetFinalizedBlockResponse>,
        hellas_wire::WireStatus,
    > {
        if let Some((node, false)) = &self.1 {
            return hellas_rpc::services::chain_sync::ChainSyncHandler::subscribe_finalized(
                node,
                hellas_rpc::pb::chain::GetLatestBlockRequest {},
            )
            .await;
        }
        Ok(hellas_rpc::call::ResponseStream::new(
            futures_util::stream::pending(),
        ))
    }
}

#[test]
fn certified_peer_fetch_spends_one_token_and_waits_for_local_refill() {
    use hellas_rpc::services::chain_sync::GetFinalizedBlock;
    use hellas_wire::ServiceMarker as _;
    use hellas_wire::peers::{
        AcquireDenied, PeerDirectory, PeerDirectoryConfig, PeerManagerError, PeerRegistryConfig,
        RpcObservation, ServiceAlias,
    };
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let context = runtime.child("network");
        let mut fixture = Fixture::new(runtime, directory.path()).await;
        let block = fixture.next().await;
        let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .bind()
            .await
            .unwrap();
        let mut network = super::replication::Network::new(
            endpoint,
            Trust::Genesis(Arc::new(fixture.committee.verifier.clone())),
            context,
        );
        let mut sources = Vec::new();
        for _ in 0..6 {
            sources.push(
                serve_source(CorruptSource(
                    crate::server::finalized_block_response(Some(block.clone())),
                    None,
                    None,
                    None,
                ))
                .await,
            );
        }
        let observation = RpcObservation::authenticated_transport("iroh");
        // Freeze refill to account exactly for requests sent, including cancelled losers.
        network.directory = PeerDirectory::with_config(
            super::replication::peer(network.endpoint.id()),
            PeerDirectoryConfig {
                registry: PeerRegistryConfig {
                    bucket_capacity: 64.0,
                    bucket_refill_per_sec: 0.0,
                    ..Default::default()
                },
                service_aliases: vec![ServiceAlias::new(
                    hellas_rpc::services::chain_sync::ChainSync::ALPN,
                    hellas_rpc::services::chain_sync::ChainSync::NAME,
                )],
                ..Default::default()
            },
        );
        for (endpoint, _) in &sources {
            network.seed(endpoint.addr());
        }
        for _ in 0..64 {
            assert_eq!(
                network
                    .fetch(FinalizedBlockQuery::Latest)
                    .await
                    .unwrap()
                    .unwrap()
                    .snapshot
                    .payload,
                block.snapshot.payload
            );
        }
        let mut remaining = 0;
        for (endpoint, _) in &sources {
            while let Ok(permit) = network.manager().acquire_method::<GetFinalizedBlock>(
                super::replication::peer(endpoint.id()),
                observation,
            ) {
                remaining += 1;
                drop(permit);
            }
        }
        assert_eq!(remaining, 6 * 64 - 64);
        assert!(
            network
                .fetch(FinalizedBlockQuery::Latest)
                .await
                .unwrap_err()
                .to_string()
                .contains("ChainSync admission")
        );
        // The real 64-token/32-per-second budget must queue locally rather than
        // return None and make Marshal wait for its 500 ms resolver retry.
        network.directory = PeerDirectory::with_config(
            super::replication::peer(network.endpoint.id()),
            PeerDirectoryConfig {
                registry: PeerRegistryConfig {
                    bucket_capacity: 64.0,
                    bucket_refill_per_sec: 32.0,
                    ..Default::default()
                },
                service_aliases: vec![ServiceAlias::new(
                    hellas_rpc::services::chain_sync::ChainSync::ALPN,
                    hellas_rpc::services::chain_sync::ChainSync::NAME,
                )],
                ..Default::default()
            },
        );
        for (endpoint, _) in &sources {
            network.seed(endpoint.addr());
            loop {
                match network.manager().acquire_method::<GetFinalizedBlock>(
                    super::replication::peer(endpoint.id()),
                    observation,
                ) {
                    Ok(permit) => drop(permit),
                    Err(error) => {
                        assert!(matches!(
                            error,
                            PeerManagerError::Admission(AcquireDenied::RateLimited {
                                retry_after_ms: Some(_),
                                ..
                            })
                        ));
                        break;
                    }
                }
            }
        }
        assert_eq!(
            network
                .fetch(FinalizedBlockQuery::Latest)
                .await
                .unwrap()
                .unwrap()
                .snapshot
                .payload,
            block.snapshot.payload
        );
        network.endpoint.close().await;
        for (endpoint, serving) in sources {
            endpoint.close().await;
            serving.abort();
        }
    });
}

#[test]
fn corrupt_peer_is_dropped_and_marked_failed_in_the_registry() {
    use hellas_wire::peers::{PeerId, ServiceStatus};
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime, directory.path()).await;
        let good = fixture.next().await;
        for corrupt_certificate in [false, true] {
            let mut block = good.clone();
            if corrupt_certificate {
                block.snapshot.finalization[0] ^= 1;
            } else {
                block.block[0] ^= 1;
            }
            let server = CorruptSource(
                crate::server::finalized_block_response(Some(block)),
                None,
                None,
                None,
            );
            let (endpoint, serving) = serve_source(server).await;
            fixture.config.chain = crate::chain_dir::ChainDir::open(
                &hellas_private::StoreLocation::from_home(
                    &directory.path().join(if corrupt_certificate {
                        "bad-certificate"
                    } else {
                        "bad-block"
                    }),
                    Crash,
                ),
                &fixture.config.chain,
            )
            .unwrap();
            fixture.config.peers = vec![endpoint.addr()];
            let node = FullNode::start(fixture.config.clone()).await.unwrap();
            // Startup's awaited floor fetch verifies and quarantines this source.
            assert!(!node.peer_ids().contains(&endpoint.id()));
            assert!(node.view().is_err());
            assert_eq!(node.status().executed_height(), 0);
            assert_eq!(
                node.status(),
                NodeState::CatchingUp {
                    observed: None,
                    executed: 0
                }
            );
            let registry = node.peer_registry().unwrap();
            let entry = registry
                .get(PeerId::from_bytes(*endpoint.id().as_bytes()))
                .unwrap();
            assert!(
                node.0
                    .manager
                    .is_blocked(PeerId::from_bytes(*endpoint.id().as_bytes()))
            );
            assert!(
                entry
                    .services
                    .values()
                    .any(|service| service.status == ServiceStatus::Failed)
            );
            node.shutdown().await.unwrap();
            serving.abort();
            let _ = serving.await;
            endpoint.close().await;
        }
    });
}

#[cfg(feature = "indexer-api")]
#[test]
fn indexed_node_publishes_from_its_execution_database_and_reopens_pruned_state() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new_in(
            runtime,
            directory.path(),
            hellas_kernel::NetworkId::new("custom-indexed-node").unwrap(),
            5000,
        )
        .await;
        fixture.config.archive_blocks = NonZeroU64::new(1);
        let node = FullNode::start_indexed(fixture.config.clone(), "read".into())
            .await
            .unwrap();
        let mut last = fixture.next().await;
        apply(&node, last.clone()).await.unwrap();
        for _ in 1..3 {
            last = fixture.next().await;
            apply(&node, last.clone()).await.unwrap();
        }
        let owner = fixture.allocations[0].0;
        let proof = node.owner_proof(owner, 0, 32, None).await.unwrap().unwrap();
        assert_eq!(proof.block().view().payload(), last.snapshot.payload);
        let coins = node
            .view()
            .unwrap()
            .client()
            .get_holdings(owner, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(coins.block.payload, proof.block().view().payload());
        assert_eq!(coins.owned_coins(owner).len(), 1);
        assert!(!archived(&node, 1).await);
        node.shutdown().await.unwrap();
        let node = FullNode::start_indexed(fixture.config.clone(), "read".into())
            .await
            .unwrap();
        assert!(node.view().is_err());
        let recovered = node.owner_proof(owner, 0, 32, None).await.unwrap().unwrap();
        assert_eq!(recovered.page(), proof.page());
        assert_eq!(recovered.block().view().payload(), last.snapshot.payload);
        apply(&node, fixture.next().await).await.unwrap();
        assert_eq!(
            node.owner_proof(owner, 0, 32, None)
                .await
                .unwrap()
                .unwrap()
                .block()
                .view()
                .height(),
            4
        );
        node.shutdown().await.unwrap();
    });
}

#[cfg(feature = "indexer-api")]
#[test]
fn indexed_catch_up_preserves_evidence_across_a_network_walk_back_restart() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime, &directory.path().join("source")).await;
        let source = FullNode::start(fixture.config.clone()).await.unwrap();
        let count = 1024;
        let mut history = Vec::new();
        for _ in 0..count {
            let block = fixture.next().await;
            apply(&source, block.clone()).await.unwrap();
            history.push(block);
        }
        let last = history.last().unwrap();
        for restart in [false, true] {
            let mut config = fixture.config.clone();
            config.chain = crate::chain_dir::ChainDir::open(
                &hellas_private::StoreLocation::from_home(
                    &directory
                        .path()
                        .join(if restart { "restart" } else { "fresh" }),
                    Crash,
                ),
                &config.chain,
            )
            .unwrap();
            let gate = Arc::new(ReplayGate {
                height: count / 2,
                reached: Default::default(),
                release: tokio::sync::watch::channel(false).0,
            });
            let mut sources = Vec::new();
            for _ in 0..6 {
                sources.push(
                    serve_source(CorruptSource(
                        crate::server::finalized_block_response(Some(last.clone())),
                        Some((source.clone(), false)),
                        None,
                        restart.then(|| gate.clone()),
                    ))
                    .await,
                );
            }
            config.peers = sources
                .iter()
                .map(|(endpoint, _)| endpoint.addr())
                .collect();
            let node = FullNode::start_indexed(config.clone(), "read".into())
                .await
                .unwrap();
            let node = if restart {
                gate.reached.notified().await;
                let archive = &node.0.core.indexer;
                assert!(
                    archive
                        .marshal
                        .get_block(Height::new(count / 2 + 1))
                        .await
                        .is_some()
                );
                assert!(
                    archive
                        .marshal
                        .get_block(Height::new(count / 2))
                        .await
                        .is_none()
                );
                assert_eq!(node.status().executed_height(), 0);
                node.shutdown().await.unwrap();
                gate.release.send_replace(true);
                FullNode::start_indexed(config.clone(), "read".into())
                    .await
                    .unwrap()
            } else {
                node
            };
            let view = node.wait_ready().await.unwrap();
            assert_eq!(
                view.client()
                    .get_latest_block()
                    .await
                    .unwrap()
                    .unwrap()
                    .payload,
                last.snapshot.payload
            );
            let publication = node.publication().unwrap();
            assert_eq!(publication.recovery_height().unwrap(), count);
            for incoming in &history {
                let stored = publication
                    .archive
                    .get_finalized_block(FinalizedBlockQuery::Height(incoming.snapshot.height))
                    .await
                    .unwrap()
                    .unwrap();
                fixture
                    .committee
                    .verifier
                    .verify_snapshot(&stored.snapshot, &stored.block)
                    .unwrap();
            }
            drop(publication);
            drop(view);
            node.shutdown().await.unwrap();
            let reopened = FullNode::start_indexed(config, "read".into())
                .await
                .unwrap();
            assert_eq!(
                reopened.publication().unwrap().recovery_height().unwrap(),
                count
            );
            assert_eq!(
                reopened
                    .owner_proof(
                        fixture.allocations[0].0,
                        0,
                        crate::owner_proof::OWNER_PAGE_LIMIT,
                        None
                    )
                    .await
                    .unwrap()
                    .unwrap()
                    .block()
                    .view()
                    .payload(),
                last.snapshot.payload
            );
            reopened.shutdown().await.unwrap();
            for (endpoint, serving) in sources {
                endpoint.close().await;
                serving.abort();
            }
        }
        source.shutdown().await.unwrap();
    });
}

#[cfg(feature = "indexer-api")]
#[test]
fn index_failure_reaches_the_host_as_a_typed_error() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let fixture = Fixture::new(runtime, directory.path()).await;
        let node = FullNode::start_indexed(fixture.config, "read".into())
            .await
            .unwrap();
        node.0.core.readiness.fail(Error::Execution {
            height: 1,
            operation: "index intent",
            reason: "storage fixture".into(),
        });
        assert!(matches!(
            node.wait_stopped().await,
            Error::Execution {
                height: 1,
                operation: "index intent",
                ..
            }
        ));
        assert!(node.view().is_err());
        node.shutdown().await.unwrap();
    });
}

#[cfg(feature = "indexer-api")]
#[test]
fn source_status_requires_a_verified_remote_answer() {
    use crate::finality_proof::FinalityProof;
    use futures_util::StreamExt as _;
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime, directory.path()).await;
        let mut first = fixture.next().await;
        let second = fixture.next().await;
        let node = FullNode::start(fixture.config.clone()).await.unwrap();
        node.accept_finalized(&first).await.unwrap();
        assert_eq!(node.source_status(), SourceStatus::default());

        // The remote response proves block one via a certificate for block two.
        let certificate = FinalityProof::decode(&second.snapshot.finalization)
            .unwrap()
            .certificate;
        first.snapshot.finalization =
            FinalityProof::encode(&certificate.encode(), std::slice::from_ref(&fixture.head))
                .unwrap();
        let mut forged = first.clone();
        forged.snapshot.height = 99;
        let samples = [
            (None, 0, Some(first)),
            (Some(2), 1, None),
            (Some(2), 0, Some(forged)),
        ];
        let events = futures_util::stream::iter(samples).map(
            |(highest_finalized, recent_sources, response)| {
                assert_eq!(
                    node.source_status(),
                    SourceStatus {
                        highest_finalized,
                        recent_sources
                    }
                );
                Ok(crate::server::finalized_block_response(response))
            },
        );
        let mut failures = 1;
        assert!(matches!(
            node.0
                .network
                .receive_feed(
                    node.endpoint_addr().id,
                    &node.0.core.input,
                    events,
                    &mut failures
                )
                .await,
            Err(Error::InvalidBlock(_))
        ));
        assert_eq!(failures, 0);
        assert_eq!(
            node.source_status(),
            SourceStatus {
                highest_finalized: Some(2),
                recent_sources: 0
            }
        );
        node.shutdown().await.unwrap();
    });
}

#[cfg(feature = "validator")]
#[test]
fn validator_archive_seeds_execution_over_iroh() {
    use commonware_cryptography::{Signer as _, ed25519};
    use hellas_rpc::services::{chain_sync::ChainSync, node::Node};
    use hellas_wire::ServiceMarker as _;
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime.child("producer"), directory.path()).await;
        let (archive, handle) = crate::indexer::fixtures::spawn_archive(
            runtime.child("seed"),
            "seed",
            ArchiveConfig::default(),
            fixture.committee.verifier.clone(),
            fixture.head.clone(),
        )
        .await
        .unwrap();
        let key = ed25519::PrivateKey::from_seed(97521).encode();
        let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .secret_key(iroh::SecretKey::from_bytes(
                key.as_ref().try_into().unwrap(),
            ))
            .alpns(vec![
                ChainSync::ALPN.as_bytes().to_vec(),
                Node::ALPN.as_bytes().to_vec(),
            ])
            .bind()
            .await
            .unwrap();
        assert_eq!(
            endpoint.id().as_bytes().as_slice(),
            fixture.committee.leaders[0].encode().as_ref()
        );
        fixture.config.peers = vec![endpoint.addr()];
        let (activity, _) = tokio::sync::broadcast::channel(4);
        let block = fixture.next().await;
        let (_writer, snapshot) = fixture.database.take().unwrap().snapshot().await;
        let serving = tokio::spawn(super::transport::serve_validator_endpoint(
            archive.archive.clone(),
            activity,
            endpoint.clone(),
            move || Some(snapshot.clone()),
            fixture.committee.verifier.clone(),
            runtime.child("chain_sync"),
        ));
        archive
            .publish_proof(
                HellasBlock::decode(commonware_codec::Copying(block.block.as_slice())).unwrap(),
                &block.snapshot.finalization,
            )
            .await
            .unwrap();
        let node = FullNode::start(fixture.config).await.unwrap();
        let view = node.wait_ready().await.unwrap();
        assert_eq!(
            view.client().committed_root_for_test().await,
            block.snapshot.state_root
        );
        assert!(node.peer_ids().contains(&endpoint.id()));
        node.shutdown().await.unwrap();
        serving.abort();
        let _ = serving.await;
        endpoint.close().await;
        handle.abort();
        let _ = handle.await;
    });
}

// Fixtures submit certified input through the normal node interface and wait for
// its published read view; they never execute or finalize the consumer database.
async fn apply(node: &FullNode, incoming: FinalizedBlock) -> Result<(), Error> {
    node.accept_finalized(&incoming).await?;
    node.wait_ready().await?;
    Ok(())
}

async fn archived(node: &FullNode, height: u64) -> bool {
    hellas_rpc::services::chain_sync::ChainSyncHandler::get_finalized_block(
        node,
        hellas_rpc::pb::chain::GetFinalizedBlockRequest {
            query: Some(hellas_rpc::pb::chain::get_finalized_block_request::Query::Height(height)),
        },
    )
    .await
    .unwrap()
    .block
    .is_some()
}

#[test]
fn current_state_root_and_operation_sync_target_survive_node_restart() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime, directory.path()).await;
        let node = FullNode::start(fixture.config.clone()).await.unwrap();
        let finalized = fixture.next().await;
        let block =
            HellasBlock::decode(commonware_codec::Copying(finalized.block.as_slice())).unwrap();
        let target = block.sync_target();
        assert_ne!(block.state_root(), target.root);
        {
            let reader = fixture.database.as_ref().unwrap().reader();
            let producer = reader.read().await.unwrap();
            assert_eq!(block.state_root(), producer.root());
        }
        apply(&node, finalized.clone()).await.unwrap();
        node.shutdown().await.unwrap();
        let node = FullNode::start(fixture.config).await.unwrap();
        node.finalized()
            .wait_for(|state| {
                matches!(state, NodeState::Halted { .. })
                    || state.executed_height() >= block.height().get()
            })
            .await
            .unwrap()
            .running()
            .unwrap();
        assert_eq!(
            node.status(),
            NodeState::CatchingUp {
                observed: None,
                executed: 1
            }
        );
        // Register first: a fresh observation must wake readiness even though
        // the restored execution height does not change.
        let (ready, accepted) = tokio::join!(biased;
            node.wait_ready(),
            node.accept_finalized(&finalized),
        );
        accepted.unwrap();
        ready.unwrap();
        assert_eq!(node.status().executed_height(), block.height().get());
        assert_eq!(
            node.view()
                .unwrap()
                .client()
                .committed_root_for_test()
                .await,
            block.state_root()
        );
        node.shutdown().await.unwrap();
    });
}

#[test]
fn state_sync_blocks_bad_proofs_and_advances_its_floor_from_the_live_feed() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime, &directory.path().join("seed")).await;
        let seed = FullNode::start(fixture.config.clone()).await.unwrap();
        let block = fixture.next().await;
        apply(&seed, block.clone()).await.unwrap();
        let mut endpoints = Vec::new();
        let old_count = *HellasBlock::decode(commonware_codec::Copying(block.block.as_slice()))
            .unwrap()
            .sync_target()
            .range
            .end();
        let requested = Arc::new(StateRequests {
            old_count,
            requested: Default::default(),
            advanced: tokio::sync::watch::channel(false).0,
        });
        let mut tasks = Vec::new();
        for corrupt in [true, false] {
            let server = CorruptSource(
                crate::server::finalized_block_response(Some(block.clone())),
                Some((seed.clone(), corrupt)),
                Some(requested.clone()),
                None,
            );
            let (endpoint, task) = serve_source(server).await;
            tasks.push(task);
            endpoints.push(endpoint);
        }
        let mut config = fixture.config.clone();
        config.chain = crate::chain_dir::ChainDir::open(
            &hellas_private::StoreLocation::from_home(&directory.path().join("replica"), Crash),
            &config.chain,
        )
        .unwrap();
        config.peers = endpoints.iter().map(|e| e.addr()).collect();
        let starting = tokio::spawn(FullNode::start(config));
        requested.requested.notified().await;
        let block = fixture.next().await;
        apply(&seed, block.clone()).await.unwrap();
        let node = starting.await.unwrap().unwrap();
        assert!(*requested.advanced.borrow());
        assert_eq!(node.status().executed_height(), 2);
        assert_eq!(
            node.view()
                .unwrap()
                .client()
                .committed_root_for_test()
                .await,
            block.snapshot.state_root
        );
        assert!(
            node.0
                .manager
                .is_blocked(replication::peer(endpoints[0].id()))
        );
        assert!(
            !node
                .0
                .manager
                .is_blocked(replication::peer(endpoints[1].id()))
        );
        assert!(
            hellas_rpc::services::chain_sync::ChainSyncHandler::get_operations(
                &node,
                hellas_rpc::pb::chain::GetOperationsRequest {
                    op_count: u64::MAX,
                    start: 0,
                    max_ops: 64,
                    include_pinned_nodes: false,
                }
            )
            .await
            .is_err()
        );
        node.shutdown().await.unwrap();
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
        for endpoint in endpoints {
            endpoint.close().await;
        }
        seed.shutdown().await.unwrap();
    });
}

#[cfg(feature = "validator")]
#[test]
fn full_node_and_validator_execution_roles_share_the_same_directory() {
    use crate::execution::pipeline;
    use commonware_consensus::{
        simplex::marshal::{resolver::handler, standard::Standard},
        types::FixedEpocher,
    };
    use commonware_glue::stateful::SyncPlan;
    use commonware_runtime::Runner as _;
    use commonware_utils::NZUsize;
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime, directory.path()).await;
        let first = fixture.next().await;
        let second = fixture.next().await;
        let node = FullNode::start(fixture.config.clone()).await.unwrap();
        apply(&node, first.clone()).await.unwrap();
        node.shutdown().await.unwrap();
        let config = fixture.config.clone();
        let signer = fixture.committee.schemes[0].clone();
        let verifier = fixture.committee.verifier.clone();
        let next = second.clone();
        // Start the validator's signer, mempool and shared execution wiring on
        // the full node's directory. Feed a committee certificate without
        // starting a second consensus network inside this storage-role test.
        tokio::task::spawn_blocking(move || {
            let _lock = pipeline::lock(&config.chain().node()).unwrap();
            runtime::Runner::new(crate::chain_dir::runtime_config(&config.chain().node())).start(
                move |context| async move {
                    let settings = ArchiveConfig::default();
                    let mut app = crate::app::ApplicationFor::<domain::Scheme>::new(
                        context.child("app"),
                        domain::network_id(config.genesis()).unwrap(),
                        crate::genesis_digest(config.genesis()),
                        signer.participants().iter().min().unwrap().clone(),
                        genesis_allocations(config.genesis()).unwrap(),
                        "chain",
                        crate::ApplicationConfig::default(),
                    )
                    .await;
                    assert!(app.mempool.is_none());
                    let mempool = app.mempool();
                    let owner = app.owner_index();
                    let genesis = app.genesis_block();
                    let plan = SyncPlan::<_, domain::Scheme, Standard<HellasBlock>>::init(
                        context.child("startup"),
                        "chain",
                        (),
                    )
                    .await;
                    let provider =
                        commonware_cryptography::certificate::ConstantProvider::new(signer);
                    pipeline::verify_floor(&plan, &provider).unwrap();
                    let startup = plan.completed();
                    let (archive, indexer, floor) = crate::indexer::init(
                        context.child("archive"),
                        "chain",
                        &settings,
                        plan.marshal_start(
                            commonware_cryptography::Digested::compute(
                                genesis.clone(),
                                &commonware_parallel::Sequential,
                            )
                            .await,
                        ),
                        provider,
                        FixedEpocher::new(NonZeroU64::new(u64::MAX).unwrap()),
                        #[cfg(feature = "indexer-api")]
                        None,
                    )
                    .await;
                    let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
                        .bind()
                        .await
                        .unwrap();
                    let network = replication::Network::new(
                        endpoint.clone(),
                        Trust::Genesis(Arc::new(verifier)),
                        context.child("network"),
                    );
                    let readiness = Arc::new(Readiness::default());
                    let mut changes = readiness.state.subscribe();
                    app.publication = Some(pipeline::Publication {
                        archive: indexer.clone(),
                        retention: None,
                        readiness,
                        #[cfg(feature = "indexer-api")]
                        index: None,
                    });
                    let processed = floor.processed().map(|p| p.height());
                    let (publisher, _snapshots) =
                        commonware_glue::stateful::db::Publisher::new(&context.child("snapshots"));
                    let (execution, mailbox) = pipeline::init(
                        context.child("execution"),
                        app,
                        &settings,
                        (indexer.marshal.clone(), floor),
                        plan,
                        (network.clone(), publisher),
                        None,
                    );
                    let (receiver, handler) =
                        handler::init(context.child("handler"), NZUsize!(256));
                    let resolver = commonware_resolver::opaque::init::<_, _, _, PublicKey>(
                        context.child("resolver"),
                        replication::ArchiveFetcher {
                            network,
                            archive: indexer.clone(),
                        },
                        handler,
                        NZUsize!(256),
                        commonware_utils::NZDuration!(Duration::from_millis(500)),
                    );
                    let archive = archive.start_unbuffered(mailbox.clone(), (receiver, resolver));
                    let execution = execution.start();
                    let database = mailbox.subscribe_databases().await;
                    let restore = || {
                        pipeline::restore(
                            &indexer,
                            &database,
                            &owner,
                            startup.into_iter().chain(processed).max(),
                            &genesis,
                        )
                    };
                    let mut restored = restore().await.unwrap();
                    // An acknowledged checkpoint is already restored; otherwise
                    // await publication of the replay after database attachment.
                    if restored == 0 {
                        changes
                            .wait_for(|state| {
                                matches!(state, NodeState::Halted { .. })
                                    || state.executed_height() >= 1
                            })
                            .await
                            .unwrap()
                            .running()
                            .unwrap();
                        restored = restore().await.unwrap();
                    }
                    assert_eq!(restored, 1);
                    assert_eq!(
                        database.read().await.unwrap().root(),
                        first.snapshot.state_root
                    );
                    let client = LocalLightClient::new(
                        database.clone(),
                        owner.clone(),
                        mempool,
                        indexer.clone(),
                        config.info().unwrap(),
                    );
                    assert_eq!(
                        {
                            let owner = genesis_allocations(config.genesis()).unwrap()[0].0;
                            client
                                .get_holdings(owner, None)
                                .await
                                .unwrap()
                                .unwrap()
                                .owned_coins(owner)[0]
                                .1
                                .value
                        },
                        5000
                    );
                    let block =
                        HellasBlock::decode(commonware_codec::Copying(next.block.as_slice()))
                            .unwrap();
                    indexer
                        .accept_verified_proof(
                            block,
                            crate::finality_proof::FinalityProof::decode(
                                &next.snapshot.finalization,
                            )
                            .unwrap(),
                        )
                        .await
                        .unwrap();
                    changes
                        .wait_for(|state| {
                            matches!(state, NodeState::Halted { .. })
                                || state.executed_height() >= 2
                        })
                        .await
                        .unwrap()
                        .running()
                        .unwrap();
                    assert_eq!(
                        client.committed_root_for_test().await,
                        next.snapshot.state_root
                    );
                    archive.abort();
                    execution.abort();
                    let _ = archive.await;
                    let _ = execution.await;
                    endpoint.close().await;
                },
            );
        })
        .await
        .unwrap();
        let node = FullNode::start(fixture.config.clone()).await.unwrap();
        node.accept_finalized(&second).await.unwrap();
        let view = node.wait_ready().await.unwrap();
        assert_eq!(
            view.client().committed_root_for_test().await,
            second.snapshot.state_root
        );
        apply(&node, fixture.next().await).await.unwrap();
        node.shutdown().await.unwrap();
    });
}

async fn serve_source(server: CorruptSource) -> (iroh::Endpoint, tokio::task::JoinHandle<()>) {
    use hellas_rpc::services::chain_sync::{ChainSync, ChainSyncServer};
    use hellas_wire::{ServiceMarker as _, iroh::IrohTransport};
    let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .alpns(vec![ChainSync::ALPN.as_bytes().to_vec()])
        .bind()
        .await
        .unwrap();
    let accept = endpoint.clone();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Some(incoming) = accept.accept().await {
            let server = server.clone();
            connections.spawn(async move {
                if let Ok(connection) = incoming.await {
                    super::transport::dispatch(
                        Arc::new(IrohTransport::new(connection)),
                        ChainSyncServer(server),
                        &hellas_channel::test_support::context(),
                    )
                    .await;
                }
            });
        }
    });
    (endpoint, task)
}

#[test]
fn cancelled_bootstrap_releases_its_writer_and_resumes_the_certified_floor() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new(runtime, &directory.path().join("seed")).await;
        let seed = FullNode::start(fixture.config.clone()).await.unwrap();
        let block = fixture.next().await;
        apply(&seed, block.clone()).await.unwrap();
        let requested = Arc::new(StateRequests {
            old_count: 0,
            requested: Default::default(),
            advanced: tokio::sync::watch::channel(false).0,
        });
        let (endpoint, serving) = serve_source(CorruptSource(
            crate::server::finalized_block_response(Some(block.clone())),
            None,
            Some(requested.clone()),
            None,
        ))
        .await;
        let mut config = fixture.config.clone();
        config.chain = crate::chain_dir::ChainDir::open(
            &hellas_private::StoreLocation::from_home(&directory.path().join("replica"), Crash),
            &config.chain,
        )
        .unwrap();
        config.peers = vec![endpoint.addr()];
        let starting = tokio::spawn(FullNode::start(config.clone()));
        requested.requested.notified().await;
        assert!(crate::execution::pipeline::lock(&config.chain().node()).is_err());
        starting.abort();
        let _ = starting.await;
        let lock = hellas_private::open_lock_beside(&config.chain().node().join("node")).unwrap();
        tokio::task::spawn_blocking(move || lock.lock().unwrap())
            .await
            .unwrap();
        config.peers = vec![seed.endpoint_addr()];
        let node = FullNode::start(config).await.unwrap();
        assert_eq!(node.status().executed_height(), 1);
        assert_eq!(
            node.view()
                .unwrap()
                .client()
                .committed_root_for_test()
                .await,
            block.snapshot.state_root
        );
        node.shutdown().await.unwrap();
        serving.abort();
        let _ = serving.await;
        endpoint.close().await;
        seed.shutdown().await.unwrap();
    });
}

#[test]
fn shared_committee_foreign_genesis_is_rejected_before_follower_execution() {
    rejects_foreign_chain(domain::TEST_NETWORK, 5001);
}

#[test]
fn shared_committee_foreign_network_is_rejected_before_follower_execution() {
    rejects_foreign_chain(
        hellas_kernel::NetworkId::new("another-chain").unwrap(),
        5000,
    );
}

fn rejects_foreign_chain(target_network: hellas_kernel::NetworkId, target_balance: u64) {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let mut source =
            Fixture::new(runtime.child("source"), &directory.path().join("source")).await;
        let incoming = source.next().await;
        let (endpoint, serving) = serve_source(CorruptSource(
            crate::server::finalized_block_response(Some(incoming.clone())),
            None,
            None,
            None,
        ))
        .await;
        let label = "target";
        let network = target_network;
        let balance = target_balance;
        {
            let target = Fixture::new_in(
                runtime.child(label),
                &directory.path().join(label),
                network,
                balance,
            )
            .await;
            assert_eq!(
                source.config.threshold_identity(),
                target.config.threshold_identity()
            );
            let verifier = ConsensusVerifier::new(
                &target.config.info().unwrap(),
                crate::genesis_digest(target.config.genesis()),
            )
            .unwrap();
            let trust = Trust::Genesis(Arc::new(verifier));
            // Exercise ChainSync's untrusted fetch, the same gate used for startup floors.
            let client = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
                .bind()
                .await
                .unwrap();
            let network =
                replication::Network::new(client.clone(), trust, runtime.child("network"));
            network.seed(endpoint.addr());
            assert!(
                network
                    .fetch(FinalizedBlockQuery::Latest)
                    .await
                    .unwrap()
                    .is_none(),
                "{label}: ChainSync accepted foreign history"
            );
            client.close().await;
            let follower = FullNode::start(target.config).await.unwrap();
            assert!(matches!(
                apply(&follower, incoming.clone()).await,
                Err(Error::InvalidBlock(_))
            ));
            assert_eq!(follower.status().executed_height(), 0);
            assert!(!matches!(follower.status(), NodeState::Halted { .. }));
            follower.shutdown().await.unwrap();
        }
        serving.abort();
        let _ = serving.await;
        endpoint.close().await;
    });
}

#[test]
fn genesis_digest_distinguishes_allocations_and_networks() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let source = Fixture::new(runtime.child("source"), &directory.path().join("source")).await;
        for (label, network, balance) in [
            ("allocations", domain::TEST_NETWORK, 5001),
            (
                "network",
                hellas_kernel::NetworkId::new("another-chain").unwrap(),
                5000,
            ),
        ] {
            let target = Fixture::new_in(
                runtime.child(label),
                &directory.path().join(label),
                network,
                balance,
            )
            .await;
            assert_eq!(
                source.config.threshold_identity(),
                target.config.threshold_identity()
            );
            assert_ne!(
                crate::genesis_digest(source.config.genesis()),
                crate::genesis_digest(target.config.genesis())
            );
        }
    });
}

#[test]
fn full_node_derives_h0_from_the_selected_custom_genesis() {
    run_qmdb(|runtime| async move {
        let directory = tempfile::tempdir().unwrap();
        let fixture = Fixture::new(runtime, directory.path()).await;
        let expected = fixture.head.digest();
        let node = FullNode::start(fixture.config).await.unwrap();
        assert_eq!(node.genesis_payload(), expected);
        node.shutdown().await.unwrap();
    });
}

#[test]
fn nonindexed_full_node_refuses_an_expiring_threshold_key() {
    use commonware_cryptography::{Hasher as _, Sha256};
    let mut genesis: hellas_genesis::Genesis = hellas_genesis::test_support::genesis();
    genesis.network_id = "custom-node-rotating-1".into();
    let genesis_json = serde_json::to_string(&genesis).unwrap();
    let mut trust = hellas_genesis::test_support::profile().trust().clone();
    trust.network_id = genesis.network_id.clone();
    trust.genesis_sha256 = hex::encode(Sha256::hash(&[genesis_json.as_bytes()]));
    trust.epochs[0].end_height = Some(2);
    let mut next = trust.epochs[0].clone();
    next.epoch = 1;
    next.start_height = 2;
    next.end_height = None;
    trust.epochs.push(next);
    let profile = hellas_genesis::ChainProfile::custom(hellas_genesis::CustomChainFile {
        trust,
        validators: vec!["ws://127.0.0.1:9080".into()],
        genesis_json,
    })
    .unwrap();
    let home = tempfile::tempdir().unwrap();
    let chain = crate::chain_dir::ChainDir::open(
        &hellas_private::StoreLocation::from_home(home.path(), Crash),
        &profile,
    )
    .unwrap();
    let error = Config::for_profile(chain, vec![], None).unwrap_err();
    assert!(error.to_string().contains("one open trusted epoch"));
}

#[test]
fn one_home_keeps_each_chains_state_across_a_switch_and_back() {
    run_qmdb(|runtime| async move {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("identity"), b"device identity").unwrap();
        let mut a =
            Fixture::new_in(runtime.child("a"), home.path(), domain::TEST_NETWORK, 5000).await;
        let first = a.next().await;
        let second = a.next().await;
        let node = FullNode::start(a.config.clone()).await.unwrap();
        apply(&node, first).await.unwrap();
        node.shutdown().await.unwrap();

        // A different genesis under the same home gets its own, empty state.
        let b = Fixture::new_in(runtime.child("b"), home.path(), domain::TEST_NETWORK, 6000).await;
        assert_ne!(a.config.chain().node(), b.config.chain().node());
        let node = FullNode::start(b.config.clone()).await.unwrap();
        assert_eq!(node.status().executed_height(), 0);
        assert!(apply(&node, second.clone()).await.is_err());
        node.shutdown().await.unwrap();

        // Back on A, its executed state is intact: the next block extends it.
        let node = FullNode::start(a.config.clone()).await.unwrap();
        apply(&node, second).await.unwrap();
        assert_eq!(node.status().executed_height(), 2);
        node.shutdown().await.unwrap();
        assert_eq!(
            std::fs::read(home.path().join("identity")).unwrap(),
            b"device identity"
        );
    });
}
