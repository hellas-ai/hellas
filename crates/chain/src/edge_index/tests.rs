use super::store::Result;
use super::*;
use crate::execution::{
    ChainVerifier, execute_all_observed,
    store::{UtxoDatabase, utxo_db_config},
};
use crate::owner_proof::OWNER_PAGE_LIMIT;
use crate::proof_verify::{ProofBundle, ProofQuery, ProofVerifier};
use crate::{FinalizedBlock, FinalizedBlockQuery, HellasBlock};
use crate::{
    domain::{self, Digest, SettlementKey, Transaction},
    edge_index::projection,
    execution::test_support::{ConsensusFixture, consensus_fixture, finality_envelope, run_qmdb},
    proof_verify::PROOF_SCHEMA_VERSION,
};
use commonware_codec::DecodeExt as _;
use commonware_codec::Encode as _;
use commonware_consensus::Heightable as _;
use commonware_consensus::{
    CertifiableBlock as _,
    simplex::types::Context,
    types::{Epoch, Height, Round, View},
};
use commonware_cryptography::Digestible as _;
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_glue::stateful::db::DatabaseSet;
use commonware_glue::stateful::db::{Merkleized as _, Unmerkleized as _};
use commonware_runtime::{Supervisor as _, tokio};
use hellas_genesis::{Genesis, GenesisAllocation, GenesisValidator, TrustDocument, TrustEpoch};
use hellas_private::Durability::Crash;

const EDGE_TEST_NETWORK_ID: &str = "edge-index-test-1";
use hellas_kernel::{
    Auth, BlockHeight, CoinId, Funding, List, MAX_EDGE_OUTPUTS, MAX_PARTY_INPUTS, Parties,
    PartyAuth, PartyKeys, Payout, ProtocolCode, Secp256k1Signer, Terms, Tx,
};

pub(crate) struct Harness {
    pub(crate) producer: UtxoDatabase<tokio::Context>,
    pub(crate) node: crate::node::FullNode,
    pub(crate) index: EdgeIndex,
    pub(crate) head: HellasBlock,
    pub(crate) committee: ConsensusFixture,
    pub(crate) verifier: ProofVerifier,
    pub(crate) allocations: Vec<(SettlementKey, u64)>,
    pub(crate) network: hellas_kernel::NetworkId,
    pub(crate) name: &'static str,
    pub(crate) directory: tempfile::TempDir,
    pub(crate) genesis_json: Vec<u8>,
    pub(crate) trust: TrustDocument,
}
impl Harness {
    fn funding_index(&self, signer: &Secp256k1Signer) -> u16 {
        self.allocations
            .iter()
            .position(|(key, _)| *key == SettlementKey::from(signer.party_key()))
            .unwrap()
            .try_into()
            .unwrap()
    }
    fn check_edge(
        &self,
        response: &GetEdgeDetailResponse,
    ) -> std::result::Result<(), projection::ProjectionError> {
        let envelope = response
            .envelope
            .as_ref()
            .ok_or(projection::ProjectionError::Binding)?;
        let blocks = projection::verify_metadata(envelope, &self.verifier, &self.trust)?;
        projection::check_detail(
            response
                .data
                .as_ref()
                .ok_or(projection::ProjectionError::Binding)?,
            envelope,
            &blocks,
        )
    }
    fn check_channel(
        &self,
        response: &GetWorkChannelDetailResponse,
    ) -> std::result::Result<(), projection::ProjectionError> {
        let envelope = response
            .envelope
            .as_ref()
            .ok_or(projection::ProjectionError::Binding)?;
        let blocks = projection::verify_metadata(envelope, &self.verifier, &self.trust)?;
        projection::check_work_channel(
            response
                .data
                .as_ref()
                .ok_or(projection::ProjectionError::Binding)?,
            self.network,
            envelope,
            &blocks,
        )
    }
    fn check_list(
        &self,
        response: &ListEdgesResponse,
    ) -> std::result::Result<(), projection::ProjectionError> {
        projection::verify_metadata(
            response.envelope.as_ref().unwrap(),
            &self.verifier,
            &self.trust,
        )?;
        projection::check_list(response)
    }

    pub(crate) async fn new(
        runtime: tokio::Context,
        allocations: Vec<(SettlementKey, u64)>,
        name: &'static str,
    ) -> Self {
        let network = hellas_kernel::NetworkId::new(EDGE_TEST_NETWORK_ID).unwrap();
        let committee = consensus_fixture(7191);
        let mut genesis = Genesis {
            schema_version: 1,
            network_id: EDGE_TEST_NETWORK_ID.into(),
            validators: committee
                .leaders
                .iter()
                .enumerate()
                .map(|(i, key)| GenesisValidator {
                    public_key: hex::encode(key.encode()),
                    label: format!("validator-{i}"),
                })
                .collect(),
            allocations: allocations
                .iter()
                .map(|(key, value)| GenesisAllocation {
                    address: key.to_string(),
                    balance: *value,
                })
                .collect(),
        };
        // JSON ordering is not the committee's canonical ordering. Keep this
        // deliberately reversed so origin replay cannot rely on its first entry.
        genesis
            .validators
            .sort_by(|a, b| b.public_key.cmp(&a.public_key));
        let committee = crate::execution::test_support::consensus_fixture_in(
            7191,
            4,
            network,
            crate::genesis_digest(&genesis),
        );
        let genesis_json = serde_json::to_vec(&genesis).unwrap();
        let trust = TrustDocument {
            schema_version: 1,
            network_id: EDGE_TEST_NETWORK_ID.into(),
            genesis_sha256: hex::encode(Sha256::hash(&genesis_json)),
            epochs: vec![TrustEpoch {
                epoch: 0,
                start_height: 0,
                end_height: None,
                threshold_identity: hex::encode(committee.assembler.identity().encode()),
            }],
        };
        let verifier = ProofVerifier::with_genesis(trust.clone(), &genesis_json).unwrap();
        let (root, target) = crate::execution::store::empty_state(
            runtime.child("genesis"),
            "edge-test-genesis",
            1024,
            8,
        )
        .await;
        let leader = committee.leaders.iter().min().unwrap().clone();
        let head = HellasBlock::genesis(leader, root, target, crate::genesis_digest(&genesis));
        let allocations = crate::config::genesis_allocations(&genesis).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let profile = hellas_genesis::ChainProfile::custom(hellas_genesis::CustomChainFile {
            trust: trust.clone(),
            validators: vec!["ws://unused.invalid".into()],
            genesis_json: String::from_utf8(genesis_json.clone()).unwrap(),
        })
        .unwrap();
        let node = crate::node::FullNode::start_indexed(
            crate::node::Config::for_indexed_profile(
                crate::chain_dir::ChainDir::open(
                    &hellas_private::StoreLocation::from_home(directory.path(), Crash),
                    &profile,
                )
                .unwrap(),
                Vec::new(),
                None,
            )
            .unwrap(),
            "edge-test".into(),
        )
        .await
        .unwrap();
        let index = node.publication().unwrap().index;
        let producer = <UtxoDatabase<_> as DatabaseSet<_>>::init(
            runtime.child("producer"),
            utxo_db_config(&runtime, "edge-producer", 1024, 8),
        )
        .await;
        Self {
            producer,
            node,
            index,
            head,
            committee,
            verifier,
            allocations,
            network,
            name,
            directory,
            genesis_json,
            trust,
        }
    }
    async fn candidate(
        &self,
        txs: Vec<Transaction>,
    ) -> (
        HellasBlock,
        ProofBundle,
        <UtxoDatabase<tokio::Context> as DatabaseSet<tokio::Context>>::Merkleized,
    ) {
        let height = self.head.height().get() + 1;
        let context = hellas_kernel::Context::with_fees(
            self.network,
            BlockHeight::new(height),
            hellas_kernel::BlockHash::from_bytes(self.head.digest().0),
            domain::KERNEL_FEES,
        );
        let batch = crate::execution::execute_all(
            context,
            &ChainVerifier::new(),
            &txs,
            &self.allocations,
            self.producer.new_batches().await,
        )
        .await
        .unwrap();
        let owner_root = crate::execution::owner_tree::root(&batch).await.unwrap();
        let merkleized = batch.merkleize().await.unwrap();
        let target = crate::execution::store::sync_target(&merkleized);
        let block = HellasBlock::new(
            Context {
                round: Round::new(Epoch::zero(), View::new(height)),
                leader: self.committee.leaders[0].clone(),
                parent: (self.head.context().round.view(), self.head.digest()),
            },
            self.head.digest(),
            Height::new(height),
            height * 1_000,
            merkleized.root(),
            target,
            txs,
        )
        .with_owner_root(owner_root);
        let proof = self.certify(&block);
        self.verifier
            .verify(
                proof.clone(),
                ProofQuery::Block(FinalizedBlockQuery::Height(height)),
            )
            .unwrap();
        (block, proof, merkleized)
    }
    fn certify(&self, block: &HellasBlock) -> ProofBundle {
        ProofBundle {
            schema_version: PROOF_SCHEMA_VERSION,
            network_id: self.network.as_str().into(),
            trust_sha256: self.verifier.trust_sha256().into(),
            height: block.height().get(),
            payload: hex::encode(block.digest()),
            state_root: hex::encode(block.state_root()),
            finalization: finality_envelope(&self.committee, block),
            canonical_block: block.encode().to_vec(),
            observed_at_ms: block.height().get(),
            epoch: 0,
        }
    }
    async fn apply(&self, block: &HellasBlock, proof: ProofBundle) -> Result<()> {
        let incoming = FinalizedBlock {
            snapshot: crate::LatestBlock {
                height: proof.height,
                payload: Digest::decode(hex::decode(&proof.payload)?.as_slice())?,
                state_root: Digest::decode(hex::decode(&proof.state_root)?.as_slice())?,
                finalization: proof.finalization,
            },
            block: block.encode().to_vec(),
        };
        self.node.accept_finalized(&incoming).await?;
        self.node.wait_ready().await?;
        Ok(())
    }

    fn index_path(&self) -> std::path::PathBuf {
        let mut paths = std::fs::read_dir(self.node.config().chain().indexer())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "redb"));
        let path = paths.next().expect("indexed node store");
        assert!(paths.next().is_none());
        path
    }

    async fn restart(mut self, edit: impl FnOnce(&std::path::Path)) -> Self {
        let config = self.node.config().clone();
        let index_path = self.index_path();
        self.node.shutdown().await.unwrap();
        drop(self.index);
        edit(&index_path);
        self.node = crate::node::FullNode::start_indexed(config, "edge-test".into())
            .await
            .unwrap();
        self.index = self.node.publication().unwrap().index;
        // A fresh certified observation restores live-read readiness after restart.
        self.node
            .accept_finalized(&FinalizedBlock {
                snapshot: crate::LatestBlock {
                    height: self.head.height().get(),
                    payload: self.head.digest(),
                    state_root: self.head.state_root(),
                    finalization: finality_envelope(&self.committee, &self.head),
                },
                block: self.head.encode().to_vec(),
            })
            .await
            .unwrap();
        self.node.wait_ready().await.unwrap();
        self
    }

    pub(crate) async fn append(&mut self, txs: Vec<Transaction>) -> ProofBundle {
        let (block, proof, merkleized) = self.candidate(txs).await;
        self.producer.finalize(merkleized).await;
        self.apply(&block, proof.clone()).await.unwrap();
        self.head = block;
        proof
    }
    fn list(&self, limit: u32) -> ListEdgesResponse {
        self.index
            .list_edges(
                ListEdgesRequest {
                    schema_version: crate::edge_index::SCHEMA_VERSION,
                    limit: Some(limit),
                    ..Default::default()
                },
                &tokio_util::sync::CancellationToken::new(),
            )
            .unwrap()
    }
    fn detail(&self, id: hellas_kernel::EdgeId, payload: Option<String>) -> GetEdgeDetailResponse {
        self.index
            .get_edge_detail(GetEdgeDetailRequest {
                schema_version: crate::edge_index::SCHEMA_VERSION,
                edge_id: hex::encode(id.as_bytes()),
                payload,
            })
            .unwrap()
    }
    fn export<T: serde::Serialize + prost::Message>(&self, name: &str, value: &T) {
        if let Ok(directory) = std::env::var("HELLAS_EDGE_FIXTURE_DIR") {
            let directory = std::path::PathBuf::from(directory).join(self.name);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("genesis.json"), &self.genesis_json).unwrap();
            std::fs::write(
                directory.join("trust.json"),
                serde_json::to_vec(&self.trust).unwrap(),
            )
            .unwrap();
            std::fs::write(
                directory.join(format!("{name}.json")),
                serde_json::to_vec_pretty(value).unwrap(),
            )
            .unwrap();
            std::fs::write(directory.join(format!("{name}.pb")), value.encode_to_vec()).unwrap();
            let json = serde_json::to_value(value).unwrap();
            let data = &json["data"];
            let payload = json["envelope"]["snapshot"]["payload"].as_str().unwrap();
            let (kind, path, edge_id) = if let Some(id) =
                data["payment"]["summary"]["edge_id"].as_str()
            {
                (
                    "channel",
                    format!("/api/v1/channels/{id}"),
                    Some(id.to_string()),
                )
            } else if let Some(id) = data["summary"]["edge_id"].as_str() {
                ("edge", format!("/api/v1/edges/{id}"), Some(id.to_string()))
            } else if data["items"][0].get("transaction").is_some() {
                use base64ct::{Base64, Encoding};
                let bytes =
                    Base64::decode_vec(data["items"][0]["canonical_transaction"].as_str().unwrap())
                        .unwrap();
                let Transaction::Kernel(tx) = Transaction::decode(bytes.as_slice()).unwrap();
                let id = match tx {
                    Tx::Open { funding, terms, .. } => Tx::edge_id_of(&funding, &terms),
                    Tx::Close { input, .. } => input,
                    Tx::Move { action } => action.edge,
                    Tx::Owner(_) => panic!("an edge event is never a reshape"),
                };
                let id = hex::encode(id.as_bytes());
                ("events", format!("/api/v1/edges/{id}/events"), Some(id))
            } else {
                ("list", "/api/v1/edges".into(), None)
            };
            let manifest_path = directory.join("manifest.json");
            let mut entries: Vec<serde_json::Value> = std::fs::read(&manifest_path)
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default();
            entries.retain(|entry| entry["name"].as_str() != Some(name));
            entries.push(serde_json::json!({"name":name,"kind":kind,"api_path":path,"payload":payload,"height":json["envelope"]["snapshot"]["height"],"edge_id":edge_id,"json":format!("{name}.json"),"protobuf":format!("{name}.pb")}));
            std::fs::write(manifest_path, serde_json::to_vec_pretty(&entries).unwrap()).unwrap();
        }
    }
}

#[test]
fn native_edge_index_unsorted_committee_genesis_matches_validator() {
    run_qmdb(|runtime| async move {
        let mut harness = Harness::new(runtime, Vec::new(), "unsorted-genesis").await;
        let genesis: Genesis = serde_json::from_slice(&harness.genesis_json).unwrap();
        assert!(genesis.validators.len() > 1);
        assert_ne!(
            genesis.validators[0].public_key,
            hex::encode(harness.head.context().leader.encode()),
        );
        let proof = harness.append(Vec::new()).await;
        assert_eq!(proof.height, 1);
        assert_eq!(
            harness
                .list(2)
                .envelope
                .as_ref()
                .unwrap()
                .snapshot
                .as_ref()
                .unwrap()
                .height,
            1
        );
    });
}
fn signer(secret: u8) -> Secp256k1Signer {
    Secp256k1Signer::from_secret_scalar([secret; 32]).unwrap()
}
fn funding(index: u16) -> Funding {
    Funding::new(
        List::take(
            [CoinId::from_bytes(domain::genesis_object_id(index).0); MAX_PARTY_INPUTS],
            1,
        ),
        List::take([CoinId::from_bytes([0; 32]); MAX_PARTY_INPUTS], 0),
    )
}
fn open(
    network: hellas_kernel::NetworkId,
    funding: Funding,
    terms: Terms,
    side_a: &Secp256k1Signer,
    side_b: &Secp256k1Signer,
) -> Tx {
    let hash = Tx::open_hash(network, &funding, &terms);
    Tx::open(
        funding,
        terms,
        PartyAuth::owner(Auth::native(side_a.sign(hash))),
        PartyAuth::owner(Auth::native(side_b.sign(hash))),
    )
}
pub(crate) fn basic(
    network: hellas_kernel::NetworkId,
    index: u16,
    side_a: &Secp256k1Signer,
    side_b: &Secp256k1Signer,
) -> (hellas_kernel::EdgeId, Terms, Tx) {
    let terms = Terms::basic(
        ProtocolCode::new(7),
        Parties::new(
            PartyKeys::sole(side_a.party_key()),
            PartyKeys::sole(side_b.party_key()),
        ),
        BlockHeight::new(2),
        List::take([Payout::new(side_a.party_key(), 100); MAX_EDGE_OUTPUTS], 1),
    );
    let funding = funding(index);
    let id = Tx::edge_id_of(&funding, &terms);
    let tx = open(network, funding, terms.clone(), side_a, side_b);
    (id, terms, tx)
}
#[test]
fn native_edge_index_real_chain_pins_root_checks_and_restart() {
    run_qmdb(|runtime| async move {
        let side_a = signer(19);
        let side_b = signer(20);
        let side_a2 = signer(21);
        let side_a3 = signer(22);
        let allocations = vec![
            (SettlementKey::from(side_a.party_key()), 100),
            (SettlementKey::from(side_a2.party_key()), 100),
            (SettlementKey::from(side_a3.party_key()), 100),
        ];
        let mut h = Harness::new(runtime.child("h"), allocations, "basic").await;
        assert_eq!(
            h.index
                .list_edges(
                    ListEdgesRequest {
                        schema_version: crate::edge_index::SCHEMA_VERSION,
                        ..Default::default()
                    },
                    &tokio_util::sync::CancellationToken::new()
                )
                .unwrap_err()
                .code,
            "index_not_ready"
        );
        let (id, terms, tx) = basic(h.network, h.funding_index(&side_a), &side_a, &side_b);
        let (id2, terms2, tx2) = basic(h.network, h.funding_index(&side_a2), &side_a2, &side_a2);
        let (_, _, tx3) = basic(h.network, h.funding_index(&side_a3), &side_a3, &side_b);
        let opened = h
            .append(vec![
                Transaction::Kernel(tx),
                Transaction::Kernel(tx2),
                Transaction::Kernel(tx3),
            ])
            .await;
        for (role, signer, count) in [
            ("side_a", &side_a, 1),
            ("side_b", &side_a, 0),
            ("side_b", &side_b, 2),
        ] {
            let page = h
                .index
                .list_edges(
                    ListEdgesRequest {
                        schema_version: SCHEMA_VERSION,
                        role: Some(role.into()),
                        party: Some(signer.party_key().as_bytes().to_vec()),
                        ..Default::default()
                    },
                    &tokio_util::sync::CancellationToken::new(),
                )
                .unwrap()
                .data
                .unwrap();
            assert_eq!(page.items.len(), count, "{role}");
            assert!(page.next_cursor.is_none());
        }
        let first = h.list(1);
        h.check_list(&first).unwrap();
        h.export("edges", &first);
        let cursor = first.data.as_ref().unwrap().next_cursor.clone().unwrap();
        let detail = h.detail(id, None);
        h.check_edge(&detail).unwrap();
        h.export("edge", &detail);
        let mut wrong = detail.clone();
        wrong
            .data
            .as_mut()
            .unwrap()
            .opening
            .as_mut()
            .unwrap()
            .transaction
            .as_mut()
            .unwrap()
            .transaction_index = 12;
        assert!(h.check_edge(&wrong).is_err());
        if let Some(ObjectState::Present(object)) = &mut wrong
            .data
            .as_mut()
            .unwrap()
            .object_at_snapshot
            .as_mut()
            .unwrap()
            .answer
        {
            object.decoded.as_mut().unwrap().value += 1;
        }
        assert!(h.check_edge(&wrong).is_err());
        let (_, root_bad, _) = h.candidate(Vec::new()).await;
        let mut bad = root_bad.clone();
        bad.state_root = "00".repeat(32);
        let block = HellasBlock::decode(root_bad.canonical_block.as_slice()).unwrap();
        assert!(h.apply(&block, bad).await.is_err());
        // A certificate for another block cannot authorize this input.
        assert!(h.apply(&block, opened.clone()).await.is_err());
        // Read-side proof metadata remains bound to the configured trust document.
        let mut other_trust = h.trust.clone();
        other_trust.epochs[0].end_height = Some(100);
        let other_verifier = ProofVerifier::with_genesis(other_trust, &h.genesis_json).unwrap();
        let mut other_proof = root_bad.clone();
        other_proof.trust_sha256 = other_verifier.trust_sha256().into();
        assert!(
            h.verifier
                .verify(
                    other_proof,
                    ProofQuery::Block(FinalizedBlockQuery::Height(2))
                )
                .is_err()
        );
        assert_eq!(
            h.list(64)
                .envelope
                .as_ref()
                .unwrap()
                .snapshot
                .as_ref()
                .unwrap()
                .height,
            1
        );
        // Certified execution failures and missing ancestry are exercised through
        // the production node's halt/catch-up contract in node::tests.
        let mut conflict = opened.clone();
        conflict.payload = "fe".repeat(32);
        assert!(h.apply(&h.head.clone(), conflict).await.is_err());
        assert_eq!(
            h.list(64)
                .envelope
                .as_ref()
                .unwrap()
                .snapshot
                .as_ref()
                .unwrap()
                .height,
            1
        );

        // A single in-flight read remains coherent while a new state is published.
        let in_flight = h.index.store.read(Some(&opened.payload)).unwrap();
        let next = h
            .index
            .list_edges(
                ListEdgesRequest {
                    schema_version: SCHEMA_VERSION,
                    cursor: Some(cursor.clone()),
                    limit: Some(2),
                    ..Default::default()
                },
                &tokio_util::sync::CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(next.data.as_ref().unwrap().items.len(), 2);
        assert!(next.data.as_ref().unwrap().next_cursor.is_none());
        let closed = h
            .append(vec![Transaction::Kernel(
                Tx::timeout_close(id, &terms).unwrap(),
            )])
            .await;
        let stale = h
            .index
            .get_edge_detail(GetEdgeDetailRequest {
                schema_version: SCHEMA_VERSION,
                edge_id: hex::encode(id.as_bytes()),
                payload: Some(opened.payload.clone()),
            })
            .unwrap_err();
        assert_eq!((stale.status, stale.code), (409, "snapshot_unavailable"));
        assert_eq!(
            stale.snapshot.unwrap().snapshot.as_ref().unwrap().payload,
            closed.payload
        );
        let live = h.detail(id, None);
        assert_eq!(
            live.data
                .as_ref()
                .unwrap()
                .summary
                .as_ref()
                .unwrap()
                .lifecycle,
            "closed"
        );
        h.check_edge(&live).unwrap();
        h.export("closed-edge", &live);
        let stale = h
            .index
            .list_edges(
                ListEdgesRequest {
                    schema_version: SCHEMA_VERSION,
                    cursor: Some(cursor.clone()),
                    limit: Some(2),
                    ..Default::default()
                },
                &tokio_util::sync::CancellationToken::new(),
            )
            .unwrap_err();
        assert_eq!((stale.status, stale.code), (409, "snapshot_unavailable"));
        assert!(
            h.index
                .list_edges(
                    ListEdgesRequest {
                        schema_version: crate::edge_index::SCHEMA_VERSION,
                        cursor: Some(cursor),
                        state: Some("closed".into()),
                        ..Default::default()
                    },
                    &tokio_util::sync::CancellationToken::new()
                )
                .is_err()
        );
        let events = h
            .index
            .list_edge_events(ListEdgeEventsRequest {
                schema_version: crate::edge_index::SCHEMA_VERSION,
                edge_id: hex::encode(id.as_bytes()),
                limit: Some(1),
                ..Default::default()
            })
            .unwrap();
        projection::check_events(&events, &hex::encode(id.as_bytes())).unwrap();
        assert!(events.data.as_ref().unwrap().next_cursor.is_some());
        h.export("events", &events);
        h.apply(&h.head.clone(), closed).await.unwrap();
        assert_eq!(h.list(64).data.as_ref().unwrap().items.len(), 2);
        for _ in 0..2 {
            h.append(Vec::new()).await;
        }
        assert_eq!(
            h.index
                .get_edge_detail(GetEdgeDetailRequest {
                    schema_version: crate::edge_index::SCHEMA_VERSION,
                    edge_id: hex::encode(id.as_bytes()),
                    payload: Some(opened.payload)
                })
                .unwrap_err()
                .code,
            "snapshot_unavailable"
        );
        assert!(in_flight.object(id.as_bytes()).unwrap().is_some());
        assert_eq!(
            h.index
                .get_edge_detail(GetEdgeDetailRequest {
                    schema_version: crate::edge_index::SCHEMA_VERSION,
                    edge_id: hex::encode(id.as_bytes()),
                    payload: Some("ff".repeat(32))
                })
                .unwrap_err()
                .code,
            "snapshot_unavailable"
        );
        let index_path = h.index_path();
        assert!(index_path.exists());
        let owner = SettlementKey::from(side_a2.party_key());
        let committed_owner = h
            .node
            .owner_proof(owner, 0, OWNER_PAGE_LIMIT, None)
            .await
            .unwrap()
            .unwrap();
        let transactions = vec![Transaction::Kernel(
            Tx::timeout_close(id2, &terms2).unwrap(),
        )];
        let (block, proof, merkleized) = h.candidate(transactions.clone()).await;
        let tx_digest = hex::encode(crate::proof_verify::transaction_digest(&transactions[0]));
        let (_, changes) = execute_all_observed(
            hellas_kernel::Context::with_fees(
                h.network,
                BlockHeight::new(proof.height),
                hellas_kernel::BlockHash::from_bytes(h.head.digest().0),
                domain::KERNEL_FEES,
            ),
            &ChainVerifier::new(),
            &transactions,
            &h.allocations,
            h.producer.new_batches().await,
        )
        .await
        .unwrap();
        assert!(!changes.is_empty());

        // Persist the next intent without executing it. Real node startup must
        // discard it against the recovered checkpoint, with no visible events.
        h.index
            .store
            .prepare(proof.clone(), changes.clone())
            .unwrap();
        let previous_height = h.head.height().get();
        h = h.restart(|_| {}).await;
        assert_eq!(h.node.status().executed_height(), previous_height);
        assert!(h.index.store.intent().unwrap().is_none());
        assert!(
            h.index
                .store
                .transaction_height(&tx_digest)
                .unwrap()
                .is_none()
        );
        let before = h
            .node
            .owner_proof(owner, 0, OWNER_PAGE_LIMIT, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(before.bundle().page, committed_owner.bundle().page);
        h.verifier
            .verify_address(before.bundle().clone(), owner, 0, OWNER_PAGE_LIMIT)
            .unwrap();
        {
            let read = h.index.store.read(None).unwrap();
            assert!(read.object(id2.as_bytes()).unwrap().is_some());
            assert!(
                read.edge(&hex::encode(id2.as_bytes()))
                    .unwrap()
                    .unwrap()
                    .closed
                    .is_none()
            );
            assert_eq!(
                read.events(&hex::encode(id2.as_bytes()), None, 64)
                    .unwrap()
                    .len(),
                1
            );
        }

        // Capture the durable pre-publication index. Let the real runtime commit
        // the block, then restore that index image while the node is stopped.
        // This creates the committed-database/pending-index crash state without
        // substituting a consumer execution or recovery implementation.
        h.index.store.prepare(proof.clone(), changes).unwrap();
        let pending = h.directory.path().join("pending-index.redb");
        std::fs::copy(h.index_path(), &pending).unwrap();
        h.producer.finalize(merkleized).await;
        h.apply(&block, proof.clone()).await.unwrap();
        h.head = block;
        h = h
            .restart(|path| {
                std::fs::copy(&pending, path).unwrap();
            })
            .await;
        assert!(h.index.store.intent().unwrap().is_none());
        assert_eq!(
            h.index.store.transaction_height(&tx_digest).unwrap(),
            Some(proof.height)
        );
        assert_eq!(
            h.index.store.latest().unwrap().unwrap().payload,
            proof.payload
        );
        let after = h
            .node
            .owner_proof(owner, 0, OWNER_PAGE_LIMIT, None)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(after.bundle().page, committed_owner.bundle().page);
        assert_eq!(after.block().bundle().payload, proof.payload);
        h.verifier
            .verify_address(after.bundle().clone(), owner, 0, OWNER_PAGE_LIMIT)
            .unwrap();
        let events = h
            .index
            .store
            .read(None)
            .unwrap()
            .events(&hex::encode(id2.as_bytes()), None, 64)
            .unwrap();
        h = h.restart(|_| {}).await;
        assert_eq!(
            serde_json::to_value(
                h.index
                    .store
                    .read(None)
                    .unwrap()
                    .events(&hex::encode(id2.as_bytes()), None, 64)
                    .unwrap()
            )
            .unwrap(),
            serde_json::to_value(events).unwrap()
        );
        h.node.shutdown().await.unwrap();
    });
}
#[test]
fn native_edge_index_work_channel_lifecycle_and_evidence() {
    run_qmdb(|runtime| async move {
        use hellas_kernel::{
            Authority, ChannelAction, ChannelRecord, ChannelTerms, ChannelTiming, LaneCert, Move,
            Side, SideTerms, SignedLane, Validity,
        };
        let a = signer(31);
        let b = signer(32);
        let mut h = Harness::new(
            runtime.child("h"),
            vec![
                (SettlementKey::from(a.party_key()), 100),
                (SettlementKey::from(b.party_key()), 12),
            ],
            "work",
        )
        .await;
        let network = h.network;
        let channel = ChannelTerms {
            parties: Parties::new(
                PartyKeys::sole(a.party_key()),
                PartyKeys::sole(b.party_key()),
            ),
            horizon: BlockHeight::new(100),
            timing: ChannelTiming {
                admission: 1,
                dispatch: 1,
                delivery: 1,
                grace: 1,
                response: 5,
                evidence: 0,
                filing: 0,
            },
            side: [
                SideTerms {
                    cap: 100,
                    ..Default::default()
                },
                SideTerms {
                    cap: 12,
                    ..Default::default()
                },
            ],
            fee_payer: Side::A,
            private_policy_commitment: [0; 32],
        };
        let terms = Terms::channel(channel);
        let coins = Funding::new(
            funding(h.funding_index(&a))
                .get(hellas_kernel::Side::A)
                .clone(),
            funding(h.funding_index(&b))
                .get(hellas_kernel::Side::A)
                .clone(),
        );
        let edge = Tx::edge_id_of(&coins, &terms);
        let body = Tx::open_hash(network, &coins, &terms);
        let open = Tx::open(
            coins,
            terms.clone(),
            PartyAuth::owner(a.sign(hellas_kernel::consent_digest(
                network,
                body,
                Side::A,
                Authority::Owner,
            ))),
            PartyAuth::owner(b.sign(hellas_kernel::consent_digest(
                network,
                body,
                Side::B,
                Authority::Owner,
            ))),
        );
        h.append(vec![Transaction::Kernel(open)]).await;
        let detail = |h: &Harness| {
            h.index
                .get_work_channel_detail(GetWorkChannelDetailRequest {
                    schema_version: SCHEMA_VERSION,
                    edge_id: hex::encode(edge.as_bytes()),
                    ..Default::default()
                })
                .unwrap()
        };
        let initial = detail(&h);
        h.check_channel(&initial).unwrap();
        assert_eq!(initial.data.as_ref().unwrap().funding_query.len(), 2);
        h.export("channel-open", &initial);
        let validity = Validity {
            from: 0,
            through: 64,
        };
        let start = ChannelAction::Start {
            opener: Side::A,
            own: 10,
            owed: None,
            validity,
            auth: PartyAuth::owner(a.sign(hellas_kernel::start_digest(
                network,
                edge,
                terms.hash(),
                Side::A,
                10,
                None,
                validity,
            ))),
        };
        let mv = |action| {
            Transaction::Kernel(Tx::move_action(Move {
                edge,
                terms: terms.clone(),
                action,
            }))
        };
        h.append(vec![mv(start)]).await;
        let started = detail(&h);
        h.check_channel(&started).unwrap();
        let record = |d: &GetWorkChannelDetailResponse| {
            let bytes = d
                .data
                .as_ref()
                .unwrap()
                .pending_slot
                .as_ref()
                .unwrap()
                .chunk
                .as_ref()
                .unwrap();
            let chunk =
                <hellas_kernel::RegistryChunk as hellas_kernel::Decode>::decode_exact(bytes)
                    .unwrap();
            hellas_kernel::parse_channel_record(Some(chunk), edge)
                .unwrap()
                .unwrap()
        };
        let r: ChannelRecord = record(&started);
        let cert = LaneCert {
            edge,
            terms_hash: terms.hash(),
            payer: Side::A,
            cumulative: 22,
        };
        let response = ChannelAction::Raise {
            start_id: r.start_id,
            side: Side::B,
            cert: SignedLane {
                auth: PartyAuth::owner(a.sign(cert.digest(network))),
                cert,
            },
            auth: PartyAuth::owner(b.sign(hellas_kernel::raise_digest(
                network,
                edge,
                terms.hash(),
                r.start_id,
                Side::B,
                &cert,
            ))),
        };
        h.append(vec![mv(response)]).await;
        let answered = detail(&h);
        h.check_channel(&answered).unwrap();
        h.export("channel-answered", &answered);
        let r = record(&answered);
        assert_eq!(r.lanes, [22, 0]);
        let mut bad = answered.clone();
        let state = bad
            .data
            .as_mut()
            .unwrap()
            .pending
            .as_mut()
            .unwrap()
            .answer
            .as_mut()
            .unwrap();
        let PendingState::Present(pending) = state else {
            panic!("present contest");
        };
        pending.b.as_mut().unwrap().floor = 22;
        assert!(h.check_channel(&bad).is_err());
        let height =
            BlockHeight::new(r.start_height + channel.timing.response.max(channel.timing.evidence));
        while h.head.height().get() + 1 < height.get() {
            h.append(Vec::new()).await;
        }
        let contest = hellas_kernel::contest_digest(
            network,
            edge,
            terms.hash(),
            Some(&r),
            height,
            channel.timing.response,
        );
        let outputs = hellas_kernel::settle(
            &channel,
            hellas_kernel::EdgeValues::new(112, 0, hellas_kernel::Fees::ZERO),
            Some(&r),
            height,
            r.lanes,
            None,
        )
        .unwrap();
        h.append(vec![Transaction::Kernel(Tx::close(
            edge,
            hellas_kernel::Proof::Contested {
                terms: terms.clone(),
                contest,
            },
            outputs,
        ))])
        .await;
        let closed = detail(&h);
        h.check_channel(&closed).unwrap();
        assert_eq!(closed.data.as_ref().unwrap().admission, "closed");
        h.export("channel-contested", &closed);
        let events = h
            .index
            .list_edge_events(ListEdgeEventsRequest {
                schema_version: SCHEMA_VERSION,
                edge_id: hex::encode(edge.as_bytes()),
                limit: Some(64),
                ..Default::default()
            })
            .unwrap();
        projection::check_events(&events, &hex::encode(edge.as_bytes())).unwrap();
        assert_eq!(
            events
                .data
                .as_ref()
                .unwrap()
                .items
                .iter()
                .map(|e| e.kind.as_str())
                .collect::<Vec<_>>(),
            ["open", "move", "move", "close"]
        );
        h.export("payment-events", &events);
    });
}

#[test]
fn native_edge_index_cold_open_serves_current_owners_without_remote_history() {
    run_qmdb(|runtime| async move {
        let side_a = signer(31);
        let side_b = signer(32);
        let untouched = SettlementKey::from(signer(33).party_key());
        let absent = SettlementKey::from(signer(34).party_key());
        let owner = SettlementKey::from(side_a.party_key());
        let mut h = Harness::new(
            runtime.child("cold"),
            vec![(owner, 100), (untouched, 1000)],
            "cold-owners",
        )
        .await;
        let (id, _, opened) = basic(h.network, h.funding_index(&side_a), &side_a, &side_b);
        let first = h.append(vec![Transaction::Kernel(opened)]).await;
        let latest = h.append(Vec::new()).await;
        h = h.restart(|_| {}).await;
        let recovered = &h.node;
        let index = &h.index;
        assert_eq!(recovered.status().executed_height(), latest.height);
        let listing = index
            .list_edges(
                ListEdgesRequest {
                    schema_version: crate::edge_index::SCHEMA_VERSION,
                    ..Default::default()
                },
                &tokio_util::sync::CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(
            listing
                .envelope
                .as_ref()
                .unwrap()
                .snapshot
                .as_ref()
                .unwrap()
                .payload,
            latest.payload
        );
        assert_eq!(
            listing.data.as_ref().unwrap().items[0].edge_id,
            hex::encode(id.as_bytes())
        );
        for (address, balance, count) in [(owner, 0, 1), (untouched, 1000, 1), (absent, 0, 0)] {
            let bundle = recovered
                .owner_proof(address, 0, OWNER_PAGE_LIMIT, None)
                .await
                .unwrap()
                .unwrap();
            let verified = h
                .verifier
                .verify_address(bundle.bundle().clone(), address, 0, OWNER_PAGE_LIMIT)
                .unwrap();
            assert_eq!(verified.block().bundle().payload, latest.payload);
            assert_eq!(verified.summary().balance, balance);
            assert_eq!(verified.summary().count, count);
        }
        assert!(
            recovered
                .owner_proof(owner, 0, OWNER_PAGE_LIMIT, Some(&first.payload))
                .await
                .unwrap()
                .is_none()
        );
        let pinned = recovered
            .owner_proof(owner, 0, OWNER_PAGE_LIMIT, Some(&latest.payload))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pinned.block().bundle().payload, latest.payload);
    });
}

#[test]
fn indexed_owner_proof_spans_the_database_publication_boundary() {
    run_qmdb(|runtime| async move {
        let signer = Secp256k1Signer::from_secret_scalar([19; 32]).unwrap();
        let owner = SettlementKey::from(signer.party_key());
        let mut h = Harness::new(
            runtime.child("harness"),
            vec![(owner, 100)],
            "owner-publication",
        )
        .await;
        let previous = h.append(Vec::new()).await;
        let mut publication = h.node.publication().unwrap();
        let snapshot = h.directory.path().join("publication-component.redb");
        std::fs::copy(h.index_path(), &snapshot).unwrap();
        let identity = &h.index.store.identity;
        publication.index = EdgeIndex::open(
            &hellas_private::StoreLocation::for_test(&snapshot),
            identity.network_id.clone(),
            identity.genesis_sha256.clone(),
            identity.trust_sha256.clone(),
        )
        .unwrap();
        let (block, proof, _) = h.candidate(Vec::new()).await;
        let (batch, changes) = execute_all_observed(
            hellas_kernel::Context::with_fees(
                h.network,
                BlockHeight::new(proof.height),
                hellas_kernel::BlockHash::from_bytes(h.head.digest().0),
                domain::KERNEL_FEES,
            ),
            &ChainVerifier::new(),
            block.txs(),
            &h.allocations,
            h.producer.new_batches().await,
        )
        .await
        .unwrap();
        let batch = batch.merkleize().await.unwrap();
        assert_ne!(previous.state_root, proof.state_root);
        assert_eq!(hex::encode(batch.root()), proof.state_root);
        publication
            .index
            .store
            .prepare(proof.clone(), changes)
            .unwrap();
        let before = publication
            .owner_proof(&h.producer, owner, 0, OWNER_PAGE_LIMIT, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(before.block().bundle().payload, previous.payload);

        // Stop exactly after the QMDB commit, before publishing EdgeIndex.
        h.producer.finalize(batch).await;
        let during = publication
            .owner_proof(
                &h.producer,
                owner,
                0,
                OWNER_PAGE_LIMIT,
                Some(&proof.payload),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(during.block().bundle().payload, proof.payload);
        h.verifier
            .verify_address(during.bundle().clone(), owner, 0, OWNER_PAGE_LIMIT)
            .unwrap();
        assert_eq!(
            publication.index.store.latest().unwrap().unwrap().payload,
            previous.payload
        );
        assert!(
            publication
                .owner_proof(
                    &h.producer,
                    owner,
                    0,
                    OWNER_PAGE_LIMIT,
                    Some(&previous.payload)
                )
                .await
                .unwrap()
                .is_none()
        );

        // A matching root alone must not turn corrupted evidence into a proof.
        let mut corrupt = proof.clone();
        corrupt.state_root = "ff".repeat(32);
        publication
            .index
            .store
            .prepare(corrupt, Vec::new())
            .unwrap();
        assert!(
            publication
                .owner_proof(&h.producer, owner, 0, OWNER_PAGE_LIMIT, None)
                .await
                .is_err()
        );
        let mut corrupt = proof.clone();
        corrupt.finalization[0] ^= 1;
        publication
            .index
            .store
            .prepare(corrupt, Vec::new())
            .unwrap();
        assert!(
            publication
                .owner_proof(&h.producer, owner, 0, OWNER_PAGE_LIMIT, None)
                .await
                .is_err()
        );
        publication
            .index
            .store
            .prepare(proof.clone(), Vec::new())
            .unwrap();
        publication.finalized(&block, &h.producer).await.unwrap();
        let after = publication
            .owner_proof(&h.producer, owner, 0, OWNER_PAGE_LIMIT, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.page(), during.page());
        assert_eq!(after.block().bundle().payload, proof.payload);
        // Publication retains the node's database runtime through its source.
        // Release that fixture handle before shutting down the runtime owner.
        drop(publication);
        h.node.shutdown().await.unwrap();
    });
}

#[test]
fn indexed_restart_replays_published_unacknowledged_checkpoint_before_backlog() {
    fn read_partition(path: &std::path::Path) -> Vec<(std::ffi::OsString, Vec<u8>)> {
        std::fs::read_dir(path)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), std::fs::read(entry.path()).unwrap())
            })
            .collect()
    }
    fn restore_partition(path: &std::path::Path, files: &[(std::ffi::OsString, Vec<u8>)]) {
        std::fs::remove_dir_all(path).unwrap();
        std::fs::create_dir(path).unwrap();
        for (name, bytes) in files {
            std::fs::write(path.join(name), bytes).unwrap();
        }
    }
    run_qmdb(|runtime| async move {
        let mut h = Harness::new(runtime, Vec::new(), "published-before-ack").await;
        h.append(Vec::new()).await;
        let archive = h.node.publication().unwrap().archive;
        // `run_qmdb` bounds a hang for the whole fixture.
        while archive
            .marshal
            .get_processed_height()
            .await
            .map_or(0, |height| height.get())
            < 1
        {
            ::tokio::task::yield_now().await;
        }
        let mut acknowledged = Vec::new();
        let mut sync_metadata = Vec::new();
        h = h
            .restart(|index| {
                acknowledged =
                    read_partition(&index.parent().unwrap().join("chain-application-metadata"));
                sync_metadata =
                    read_partition(&index.parent().unwrap().join("chainstate_sync_metadata"));
            })
            .await;
        let published = h.append(Vec::new()).await;
        let mut index_bytes = Vec::new();
        let mut databases = Vec::new();
        h = h
            .restart(|index| {
                index_bytes = std::fs::read(index).unwrap();
                for entry in std::fs::read_dir(index.parent().unwrap()).unwrap() {
                    let entry = entry.unwrap();
                    if entry
                        .file_name()
                        .to_str()
                        .unwrap()
                        .starts_with("chain_utxo_")
                    {
                        databases.push((entry.file_name(), read_partition(&entry.path())));
                    }
                }
                assert!(!databases.is_empty());
            })
            .await;
        let tip = h.append(Vec::new()).await;
        // Stage the durable crash prefix: block 2 was committed and published,
        // only block 1 acknowledged, and block 3 already archived for delivery.
        // Restore real on-disk snapshots; startup must use production replay.
        h = h
            .restart(|index| {
                let directory = index.parent().unwrap();
                std::fs::write(index, &index_bytes).unwrap();
                restore_partition(&directory.join("chain-application-metadata"), &acknowledged);
                restore_partition(&directory.join("chainstate_sync_metadata"), &sync_metadata);
                for (name, files) in &databases {
                    restore_partition(&directory.join(name), files);
                }
            })
            .await;
        assert_eq!(h.node.status().executed_height(), tip.height);
        assert_eq!(
            h.index.store.latest().unwrap().unwrap().payload,
            tip.payload
        );
        assert_eq!(
            h.index
                .store
                .read(None)
                .unwrap()
                .proof(published.height)
                .unwrap()
                .payload,
            published.payload
        );
        assert!(h.index.store.intent().unwrap().is_none());
        h.node.shutdown().await.unwrap();
    });
}
