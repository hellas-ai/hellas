use super::*;
use crate::domain::{Digest, Scheme, ThresholdVariant};
use commonware_consensus::{
    simplex::types::{Context, Finalization as NativeFinalization, Finalize, Proposal},
    types::{Epoch, Height, Round, View},
};
use commonware_cryptography::{
    Digest as _, Signer as _, bls12381::dkg::feldman_desmedt::deal, ed25519,
};
use commonware_parallel::Sequential;
use commonware_storage::{merkle::Location, mmr};
use commonware_utils::{N3f1, non_empty_range, ordered::Set};
use rand::{SeedableRng, rngs::StdRng};

fn fixture() -> (ConsensusVerifier, Vec<HellasBlock>, Vec<u8>, Vec<u8>) {
    fixture_with_epochs(false)
}

fn fixture_with_epochs(
    cross_epoch: bool,
) -> (ConsensusVerifier, Vec<HellasBlock>, Vec<u8>, Vec<u8>) {
    let (network, genesis) = if cross_epoch {
        let document: hellas_genesis::Genesis = hellas_genesis::test_support::genesis();
        (
            crate::domain::network_id(&document).unwrap(),
            crate::genesis_digest(&document),
        )
    } else {
        (crate::domain::TEST_NETWORK, [0; 32].into())
    };
    let namespace = crate::consensus_namespace(network, genesis);
    let keys = (0..4)
        .map(ed25519::PrivateKey::from_seed)
        .collect::<Vec<_>>();
    let participants =
        Set::try_from(keys.iter().map(|k| k.public_key()).collect::<Vec<_>>()).unwrap();
    let (output, shares) = deal::<ThresholdVariant, _, N3f1>(
        &mut StdRng::seed_from_u64(428),
        commonware_cryptography::bls12381::primitives::sharing::Mode::NonZeroCounter,
        participants.clone(),
    )
    .unwrap();
    let schemes = keys
        .iter()
        .map(|key| {
            Scheme::signer(
                &namespace,
                participants.clone(),
                output.public().clone(),
                shares.get_value(&key.public_key()).unwrap().clone(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let assembler = Scheme::verifier(&namespace, participants, output.public().clone());
    let identity = assembler.identity().encode().to_vec();
    let verifier = ConsensusVerifier::new(
        &crate::ConsensusInfo {
            network_id: network.as_str().into(),
            validators: Vec::new(),
            threshold_identity: identity.clone(),
        },
        genesis,
    )
    .unwrap();
    let genesis = HellasBlock::genesis(
        keys[0].public_key(),
        Digest::EMPTY,
        crate::UtxoSyncTarget {
            root: Digest::EMPTY,
            range: non_empty_range!(
                Location::<mmr::Family>::new(0),
                Location::<mmr::Family>::new(1)
            ),
        },
        commonware_cryptography::sha256::Digest::from([0; 32]),
    );
    let mut blocks = vec![genesis];
    for height in 1..=3 {
        let parent = blocks.last().unwrap();
        blocks.push(HellasBlock::new(
            Context {
                round: Round::new(
                    Epoch::new(u64::from(cross_epoch && height >= 2)),
                    View::new(height),
                ),
                leader: keys[0].public_key(),
                parent: (parent.context().round.view(), parent.digest()),
            },
            parent.digest(),
            Height::new(height),
            height,
            Digest::from([height as u8; 32]),
            parent.sync_target(),
            Vec::new(),
        ));
    }
    let terminal = blocks.last().unwrap();
    let proposal = Proposal::new(
        terminal.context().round,
        terminal.context().parent.0,
        terminal.digest(),
    );
    let votes = schemes
        .iter()
        .map(|scheme| Finalize::sign(scheme, proposal.clone()).unwrap())
        .collect::<Vec<_>>();
    let certificate = NativeFinalization::<Scheme, Digest>::from_finalizes(
        &assembler,
        commonware_utils::non_empty![@&votes],
        &Sequential,
    )
    .unwrap();
    (verifier, blocks, certificate.encode().to_vec(), identity)
}

fn snapshot(block: &HellasBlock, proof: Vec<u8>) -> LatestBlock {
    LatestBlock {
        height: block.height().get(),
        payload: block.digest(),
        state_root: block.state_root(),
        finalization: proof,
    }
}

#[test]
fn direct_finality_requires_the_envelope() {
    let (verifier, blocks, certificate, _) = fixture();
    assert!(FinalityProof::decode(&certificate).is_err());
    let wrapped = FinalityProof::encode(&certificate, &[]).unwrap();
    assert_ne!(wrapped, certificate);
    let decoded = FinalityProof::decode(&wrapped).unwrap();
    assert_eq!(
        decoded.certificate,
        ConsensusVerifier::decode_finalization(&certificate).unwrap()
    );
    assert!(decoded.descendants.is_empty());
    verifier
        .verify_snapshot(&snapshot(&blocks[3], wrapped), &blocks[3].encode())
        .unwrap();
}

#[test]
fn direct_and_descendant_finality_verify_against_the_same_certificate() {
    let (verifier, blocks, certificate, _) = fixture();
    verifier
        .verify_snapshot(
            &snapshot(
                &blocks[3],
                FinalityProof::encode(&certificate, &[]).unwrap(),
            ),
            &blocks[3].encode(),
        )
        .unwrap();
    let encoded = FinalityProof::encode(&certificate, &blocks[2..]).unwrap();
    let decoded = FinalityProof::decode(&encoded).unwrap();
    assert_eq!(
        decoded.certificate,
        ConsensusVerifier::decode_finalization(&certificate).unwrap()
    );
    assert_eq!(decoded.descendants.len(), 2);
    for (actual, expected) in decoded.descendants.iter().zip(&blocks[2..]) {
        assert_eq!(actual.encode(), expected.encode());
    }
    assert_eq!(
        FinalityProof::encode(&certificate, &decoded.descendants).unwrap(),
        encoded
    );
    let target = snapshot(&blocks[1], encoded.clone());
    verifier
        .verify_snapshot(&target, &blocks[1].encode())
        .unwrap();
    assert_eq!(
        FinalityProof::decode(&encoded)
            .unwrap()
            .certified_height(1)
            .unwrap(),
        3
    );

    // A real signature cannot authenticate a different target, reordered ancestry,
    // omitted intermediate block, altered block body, or dishonest target height.
    for invalid in [
        snapshot(&blocks[0], encoded.clone()),
        snapshot(
            &blocks[1],
            FinalityProof::encode(&certificate, &[blocks[3].clone(), blocks[2].clone()]).unwrap(),
        ),
        snapshot(
            &blocks[1],
            FinalityProof::encode(&certificate, &blocks[3..]).unwrap(),
        ),
        snapshot(
            &blocks[1],
            FinalityProof::encode(
                &certificate,
                &[
                    blocks[2].clone().with_owner_root([9; 32]),
                    blocks[3].clone(),
                ],
            )
            .unwrap(),
        ),
        LatestBlock {
            height: 0,
            ..target.clone()
        },
    ] {
        assert!(
            verifier
                .verify_snapshot(&invalid, &blocks[1].encode())
                .is_err()
        );
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(FinalityProof::decode(&trailing).is_err());
    assert!(FinalityProof::decode(&encoded[..encoded.len() - 1]).is_err());
    assert!(FinalityProof::decode(&vec![0; MAX_FINALITY_PROOF_BYTES + 1]).is_err());
    assert!(
        FinalityProof::encode(
            &certificate,
            &vec![blocks[2].clone(); MAX_FINALITY_DESCENDANTS + 1]
        )
        .is_err()
    );
}

#[test]
fn encoder_rejects_oversized_certificate_and_total_bytes() {
    assert!(FinalityProof::encode(&vec![0; MAX_CERTIFICATE_BYTES + 1], &[]).is_err());

    // The length prefix counts toward the envelope's total-byte bound.
    let mut bytes = vec![0; MAX_FINALITY_PROOF_BYTES - 5];
    append_bytes(&mut bytes, &[0]).unwrap();
    assert_eq!(bytes.len(), MAX_FINALITY_PROOF_BYTES);
    assert!(append_bytes(&mut bytes, &[]).is_err());
    assert_eq!(bytes.len(), MAX_FINALITY_PROOF_BYTES);
}

#[test]
fn descendant_finality_uses_the_certified_height_trust_and_checks_each_epoch() {
    use crate::proof_verify::{ProofBundle, ProofQuery, ProofVerifier};
    use commonware_cryptography::{Hasher as _, Sha256};
    use hellas_genesis::{TrustDocument, TrustEpoch};
    let (_, blocks, certificate, identity) = fixture_with_epochs(true);
    let mut trust = TrustDocument {
        schema_version: 1,
        network_id: "test-network".into(),
        genesis_sha256: hex::encode(Sha256::hash(&[
            hellas_genesis::test_support::GENESIS_JSON.as_bytes()
        ])),
        epochs: vec![
            TrustEpoch {
                epoch: 0,
                start_height: 0,
                end_height: Some(2),
                threshold_identity: hex::encode(&identity),
            },
            TrustEpoch {
                epoch: 1,
                start_height: 2,
                end_height: None,
                threshold_identity: hex::encode(&identity),
            },
        ],
    };
    let verifier = ProofVerifier::with_genesis(
        trust.clone(),
        hellas_genesis::test_support::GENESIS_JSON.as_bytes(),
    )
    .unwrap();
    let target = &blocks[1];
    let bundle = ProofBundle {
        schema_version: 1,
        network_id: trust.network_id.clone(),
        trust_sha256: verifier.trust_sha256().into(),
        height: 1,
        payload: hex::encode(target.digest()),
        state_root: hex::encode(target.state_root()),
        finalization: FinalityProof::encode(&certificate, &blocks[2..]).unwrap(),
        canonical_block: target.encode().to_vec(),
        observed_at_ms: 0,
        epoch: 1,
    };
    let query = ProofQuery::Block(crate::FinalizedBlockQuery::Height(1));
    verifier.verify(bundle.clone(), query).unwrap();
    #[cfg(feature = "indexer-api")]
    {
        use commonware_runtime::{Runner as _, deterministic};
        let trust = trust.clone();
        let blocks = blocks.clone();
        let encoded = bundle.finalization.clone();
        deterministic::Runner::default().start(|context| async move {
            let (indexer, _task) = crate::indexer::fixtures::spawn_trusted_archive(
                context,
                "ancestry-epoch-transition",
                crate::config::Config::default(),
                trust,
                hellas_genesis::test_support::GENESIS_JSON.as_bytes(),
                blocks[0].clone(),
            )
            .await
            .unwrap();
            indexer
                .publish_proof(blocks[1].clone(), &encoded)
                .await
                .unwrap();
            assert_eq!(indexer.get_latest_block().await.unwrap().unwrap().height, 3);
        });
    }
    let mut wrong_epoch = bundle.clone();
    wrong_epoch.epoch = 0;
    assert!(verifier.verify(wrong_epoch, query).is_err());
    trust.epochs[0].end_height = Some(3);
    trust.epochs[1].start_height = 3;
    let wrong_schedule =
        ProofVerifier::with_genesis(trust, hellas_genesis::test_support::GENESIS_JSON.as_bytes())
            .unwrap();
    let mut wrong_bundle = bundle;
    wrong_bundle.trust_sha256 = wrong_schedule.trust_sha256().into();
    // The terminal certificate still belongs to epoch 1 at height 3, but the
    // intermediate block's epoch now disagrees with the authenticated schedule.
    assert!(wrong_schedule.verify(wrong_bundle, query).is_err());
}

#[cfg(feature = "indexer")]
#[test]
fn archive_reconstructs_descendant_finality_for_every_ancestor() {
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    deterministic::Runner::default().start(|context| async move {
        let (verifier, blocks, certificate, _) = fixture();
        let (source, _source_task) = crate::spawn_archive(
            context.child("source"),
            "descendant-source",
            crate::config::Config::default(),
            verifier.clone(),
            blocks[0].clone(),
        )
        .await
        .unwrap();
        // Seed source history, then exercise production archive proof reconstruction. Marshal
        // archives heights 1 and 2 without certificates and height 3 with its certificate.
        let encoded = FinalityProof::encode(&certificate, &blocks[2..]).unwrap();
        source
            .publish_proof(blocks[1].clone(), &encoded)
            .await
            .unwrap();
        assert_eq!(
            source.get_latest_block().await.unwrap().unwrap(),
            snapshot(
                &blocks[3],
                FinalityProof::encode(&certificate, &[]).unwrap()
            )
        );
        let answer = source
            .get_finalized_block(crate::FinalizedBlockQuery::Height(1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer.snapshot.finalization, encoded);
        crate::FinalizedBlockView::decode(&answer).unwrap();
        for block in &blocks[1..] {
            let answer = source
                .get_finalized_block(crate::FinalizedBlockQuery::Height(block.height().get()))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(answer.block, block.encode().to_vec());
            verifier
                .verify_snapshot(&answer.snapshot, &answer.block)
                .unwrap();
            assert_eq!(
                source
                    .get_finalization(block.digest())
                    .await
                    .unwrap()
                    .unwrap(),
                answer.snapshot.finalization
            );
        }
    });
}

#[test]
fn shared_threshold_certificates_cannot_cross_genesis_or_network() {
    let (verifier, blocks, certificate, identity) = fixture();
    let snapshot = snapshot(
        blocks.last().unwrap(),
        FinalityProof::encode(&certificate, &[]).unwrap(),
    );
    verifier
        .verify_snapshot(&snapshot, &blocks.last().unwrap().encode())
        .unwrap();
    for (network, genesis) in [
        (crate::domain::TEST_NETWORK.as_str(), [1; 32]),
        ("another-network", [0; 32]),
    ] {
        let foreign = ConsensusVerifier::new(
            &crate::ConsensusInfo {
                validators: Vec::new(),
                threshold_identity: identity.clone(),
                network_id: network.into(),
            },
            genesis.into(),
        )
        .unwrap();
        assert!(
            foreign
                .verify_snapshot(&snapshot, &blocks.last().unwrap().encode())
                .is_err(),
            "foreign certificate accepted"
        );
    }
}

#[test]
fn direct_certificate_rejects_forged_snapshot_height() {
    let (verifier, blocks, certificate, _) = fixture();
    let block = blocks.last().unwrap();
    let mut snapshot = snapshot(block, FinalityProof::encode(&certificate, &[]).unwrap());
    verifier
        .verify_snapshot(&snapshot, &block.encode())
        .unwrap();
    snapshot.height += 100;
    assert!(
        verifier
            .verify_snapshot(&snapshot, &block.encode())
            .is_err()
    );
}

#[test]
fn direct_certificate_rejects_forged_snapshot_state_root() {
    let (verifier, blocks, certificate, _) = fixture();
    let block = blocks.last().unwrap();
    let mut snapshot = snapshot(block, FinalityProof::encode(&certificate, &[]).unwrap());
    verifier
        .verify_snapshot(&snapshot, &block.encode())
        .unwrap();
    snapshot.state_root = [99; 32].into();
    assert!(
        verifier
            .verify_snapshot(&snapshot, &block.encode())
            .is_err()
    );
}
