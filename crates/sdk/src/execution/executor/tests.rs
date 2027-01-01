use super::*;
use crate::execution::{ExecutionAttempt, PaidDelivery, stop_on};
use crate::paid_client::{PaidClientError, PaidWorkOptions, RECORDED_ENROLLMENT};
use crate::test_support::{BODY, PRICE, PaidFixture, signer};
use hellas_auth::Digest;
use hellas_channel::model::{bundle::ChannelSetup, offer::*};
use hellas_channel::work_open::FinalizedSetup;
use hellas_channel::work_store::{ChannelStore, WorkStoreError};
use hellas_kernel::{CoinDelegation, Key, Parties, PartyKeys, Side};
use std::sync::Arc;
#[path = "../../../../attestation/tests/fixtures/apple.rs"]
mod device;

/// A job's app pin replaces the implicit Gate default for its whole run.
/// Replay and settlement both check it against a real App Attest enrollment.
#[tokio::test]
async fn replay_and_settlement_share_the_jobs_apple_app() {
    let fixture = PaidFixture::new();
    let network = fixture.config.network();
    let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .bind()
        .await
        .unwrap();
    let options = PaidWorkOptions {
        content: hellas_channel::test_support::channel::content_store(
            &fixture.root.path().join("content"),
        )
        .await,
        config: fixture.config.clone(),
        provider: hellas_client::ProviderAddress::of(&device::enrollment()).unwrap(),
        provider_addrs: vec![],
        apple_policy: Default::default(),
        assurance: hellas_rpc::Assurance::ProducerSigned,
        expected_price: PRICE,
        acceptance: Default::default(),
        timeout: None,
        context: Arc::new(hellas_channel::test_support::context()),
    };
    let app_mismatch = |error: &(dyn std::error::Error + 'static)| {
        std::iter::successors(Some(error), |error| error.source()).any(|error| {
            matches!(
                error.downcast_ref(),
                Some(hellas_attestation::AttestationError::AppleAppIdMismatch { .. })
            )
        })
    };
    let gate = options.trust().verify_enrollment(&device::enrollment());
    assert!(app_mismatch(&gate.unwrap_err()));

    let owner = Arc::new(
        crate::client_owner::ClientOwner::new(
            Arc::new(hellas_kernel::SoftPasskey::from_secret_scalar([0x11; 32]).unwrap()),
            signer(1).party_key(),
            &options.config.chain,
        )
        .unwrap(),
    );
    let mut terms = *fixture.proposal.terms();
    terms.parties = Parties::new(
        PartyKeys::new(
            Key::from_bytes(*owner.principal().as_bytes()),
            signer(1).party_key(),
            CoinDelegation::Plain(signer(1).party_key()),
        ),
        terms.parties.get(Side::B),
    );
    let proposal = ChannelSetup::offer(network, fixture.proposal.funding().clone(), terms).unwrap();
    let setup_id = proposal.setup_id();
    let descriptor = fixture.policy.admit(proposal.edge(), terms).unwrap();
    let channel_id = descriptor.channel().id();
    let offer = PaidOffer {
        provider: crate::test_support::enrollment(endpoint.id()).0,
        proposal: proposal.clone(),
        policy: fixture.policy.clone(),
        addresses: vec![],
    };
    let resources = hellas_channel::work_store::SetupResources {
        signer: signer(1),
        content: options.content.clone(),
    };
    let peer = hellas_wire::peers::PeerId::from_bytes([7; 32]);
    let offer = SignedPaidOffer::sign(offer, &signer(2)).unwrap();
    let setups = options.config.setups(Side::A);
    let (opening, _) = setups.create(peer, offer, resources).await.unwrap();
    opening.sign().await.unwrap();
    let live = FinalizedSetup {
        query: opening.query().clone(),
        height: 1,
        certified_at_ms: 0,
        payload: hellas_channel::test_support::channel::payload_at(1),
        payment: Some(fixture.payment),
        record: None,
        funded: false,
    };
    let origin = opening.observe(&live).await.unwrap().origin().unwrap();
    drop(opening);
    // Another process holds the channel, so settlement goes no further than this.
    let held = ChannelStore::open(
        &setups,
        descriptor.channel().clone(),
        origin,
        options.content.clone(),
        &hellas_kernel::Secp256k1Verifier::new(),
    )
    .await
    .unwrap();

    let job = Job::fetch(
        hellas_rpc::fetch::FetchTarget::Generic,
        PRICE,
        hellas_rpc::FetchContract::http().unwrap(),
        "openai".into(),
        "responses".into(),
        BODY.to_vec(),
        hellas_rpc::Assurance::ProducerSigned,
    )
    .unwrap()
    .with_requirements(
        hellas_rpc::Assurance::ProducerSigned,
        Some(vec![
            "2F53L9ZR3N.ai.hellas.app-attest-spike".parse().unwrap(),
        ]),
        None,
    )
    .unwrap();
    let path = crate::transact::PaidAttemptPath::new(
        &options.config,
        options.provider,
        owner.principal(),
        job.digest(),
    );
    let work = Digest::hash(b"work");
    let mut attempt = ExecutionAttempt::open_paid(&path, job.input(), PRICE)
        .await
        .unwrap();
    attempt
        .bind_target(ExecutionTarget {
            network,
            provider: options.provider,
        })
        .unwrap();
    let crate::execution::AttemptRecord::Paid(purchase) = &mut attempt.record else {
        unreachable!()
    };
    purchase
        .begin(channel_id, setup_id, 1, Digest::hash(b"request"))
        .unwrap();
    purchase.hold(work, crate::transact::PurchaseState::Paid);
    attempt
        .complete(
            work,
            &hellas_rpc::protocol::invocation::output::InvocationOutput {
                outcome: hellas_rpc::protocol::invocation::output::Outcome::Succeeded,
                artifacts: vec![],
                metadata: hellas_rpc::protocol::value::JsonBytes(vec![]),
            },
            b"transcript".to_vec(),
            true,
            Some(PaidDelivery {
                channel_id,
                setup_id: setup_id.to_bytes(),
                provider_key: hellas_auth::PublicKey::Secp256k1(signer(2).party_key().to_bytes()),
            }),
        )
        .unwrap();

    let mut delivered = 0;
    let executor = Executor {
        attempt: Some(attempt),
        settle: true,
        ..Executor::new(crate::Backend::paid(
            None,
            options,
            endpoint.clone(),
            signer(1),
            owner,
        ))
    };
    let settled = RECORDED_ENROLLMENT
        .scope(
            device::enrollment(),
            executor.run(
                &hellas_channel::test_support::context(),
                &job,
                &ProducerSigningKey::generate(),
                None,
                stop_on(std::future::pending()),
                Default::default(),
                Box::new(|_| {
                    delivered += 1;
                    Box::pin(std::future::ready(Ok(())))
                }),
            ),
        )
        .await;
    // Settlement accepted the provider and went on to claim the channel.
    let error = settled.err().unwrap();
    assert!(
        matches!(
            error,
            ExecutionError::Paid(PaidClientError::Store(WorkStoreError::Database(
                hellas_storage::home::DatabaseError::Locked { .. }
            )))
        ),
        "{error:?}"
    );
    drop(held);
    assert_eq!(delivered, 1);
    endpoint.close().await;
}
