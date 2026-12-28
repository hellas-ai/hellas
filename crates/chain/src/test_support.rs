//! Fixtures for tests in this crate and in crates that depend on it with
//! the `test-support` feature. Nothing here is reachable from a build
//! without that feature.

pub mod closing;
pub mod devnet;

/// Build a threshold-certified [`crate::light_client::FinalizedBlock`] at `height`
/// together with the matching trust document and genesis JSON for lightweight mock servers.
pub fn certified_block_at(
    height: u64,
) -> (
    crate::genesis::TrustDocument,
    String,
    crate::light_client::FinalizedBlock,
) {
    use crate::domain::{Scheme, ThresholdVariant};
    use commonware_codec::Encode as _;
    use commonware_consensus::{
        CertifiableBlock as _, Heightable as _,
        simplex::types::{Context, Finalization as NativeFinalization, Finalize, Proposal},
        types::{Epoch, Height, Round, View},
    };
    use commonware_cryptography::{
        Digest as _, Digestible as _, Hasher as _, Sha256, Signer as _,
        bls12381::dkg::feldman_desmedt::deal, ed25519,
    };
    use commonware_parallel::Sequential;
    use commonware_storage::{merkle::Location, mmr};
    use commonware_utils::{N3f1, non_empty_range, ordered::Set};
    use hellas_genesis::{TrustDocument, TrustEpoch};
    use rand::{SeedableRng as _, rngs::StdRng};

    let keys = (0..4)
        .map(ed25519::PrivateKey::from_seed)
        .collect::<Vec<_>>();
    let participants =
        Set::try_from(keys.iter().map(|key| key.public_key()).collect::<Vec<_>>()).unwrap();
    let (output, shares) = deal::<ThresholdVariant, _, N3f1>(
        &mut StdRng::seed_from_u64(42),
        commonware_cryptography::bls12381::primitives::sharing::Mode::NonZeroCounter,
        participants.clone(),
    )
    .unwrap();
    let polynomial = output.public().clone();
    let namespace = crate::consensus_namespace(
        hellas_kernel::NetworkId::new("test-network").unwrap(),
        crate::genesis_digest(&hellas_genesis::test_support::genesis()),
    );
    let schemes = keys
        .iter()
        .map(|key| {
            Scheme::signer(
                &namespace,
                participants.clone(),
                polynomial.clone(),
                shares.get_value(&key.public_key()).unwrap().clone(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let assembler = Scheme::verifier(&namespace, participants, polynomial);
    let genesis_json = hellas_genesis::test_support::GENESIS_JSON.to_string();
    let trust = TrustDocument {
        schema_version: 1,
        network_id: "test-network".into(),
        genesis_sha256: hex::encode(Sha256::hash(&[genesis_json.as_bytes()])),
        epochs: vec![TrustEpoch {
            epoch: 0,
            start_height: 0,
            end_height: None,
            threshold_identity: hex::encode(assembler.identity().encode()),
        }],
    };
    let block = crate::HellasBlock::new(
        Context {
            round: Round::new(Epoch::zero(), View::new(height)),
            leader: keys[0].public_key(),
            parent: (View::zero(), commonware_cryptography::sha256::Digest::EMPTY),
        },
        commonware_cryptography::sha256::Digest::EMPTY,
        Height::new(height),
        1000,
        commonware_cryptography::sha256::Digest::from([5; 32]),
        crate::UtxoSyncTarget {
            root: commonware_cryptography::sha256::Digest::from([5; 32]),
            range: non_empty_range!(
                Location::<mmr::Family>::new(0),
                Location::<mmr::Family>::new(1)
            ),
        },
        vec![],
    );
    let proposal = Proposal::new(block.context().round, View::zero(), block.digest());
    let votes = schemes
        .iter()
        .map(|scheme| Finalize::sign(scheme, proposal.clone()).unwrap())
        .collect::<Vec<_>>();
    let certificate = NativeFinalization::from_finalizes(
        &assembler,
        commonware_utils::non_empty![@&votes],
        &Sequential,
    )
    .unwrap();
    let finalized = crate::light_client::FinalizedBlock {
        snapshot: crate::light_client::LatestBlock {
            height: block.height().get(),
            payload: block.digest(),
            state_root: block.state_root(),
            finalization: crate::finality_proof::FinalityProof::encode(&certificate.encode(), &[])
                .unwrap(),
        },
        block: block.encode().to_vec(),
    };
    (trust, genesis_json, finalized)
}
