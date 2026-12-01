use super::*;
use crate::test_support::enrollment;
use futures::StreamExt as _;
use hellas_channel::work_store::Role;
use hellas_kernel::{BlockHeight, Side};
use hellas_private::StoreLocation;
pub(crate) mod concurrency;
mod offer;
mod recovery;
use hellas_auth::{ProducerSigningKey, PublicKey};
use hellas_rpc::pb::execute::{OpenRequest, OpenResponse, open_response};
use hellas_rpc::{Assurance, ProviderEnrollmentBundle};
use hellas_wire::{MethodMarker, StreamTransport, WireStatus};

#[tokio::test]
async fn immediate_filing_offers_retained_proof_and_keeps_it_on_submission_error() {
    use hellas_channel::model::work::{result_digest, signing_hash, work_id};
    use hellas_channel::test_support::channel as fixture;
    use hellas_channel::work_close::{BlockSourceError, TxSink};
    use hellas_channel::work_store::ChannelRecord;
    use hellas_kernel::{SignedWorkResult, Tx, WorkViolation, WorkViolationKind};

    let root = tempfile::tempdir().unwrap();
    let ready = fixture::ready();
    let channel = ready.channel();
    let authorization = fixture::authorization();
    let checked = fixture::checked_job().await;
    let mut result = checked
        .client
        .state()
        .job_by_id(checked.id)
        .unwrap()
        .result()
        .unwrap()
        .0;
    result.transcript_content.bytes = authorization.max_transcript_bytes + 1;
    let id = work_id(channel, &authorization);
    let evidence = WorkViolation {
        authorization,
        signatures: [
            fixture::client().sign(channel.job_consent(id, Side::A)),
            fixture::provider().sign(channel.job_consent(id, Side::B)),
        ],
        first: SignedWorkResult {
            result,
            signature: fixture::provider().sign(signing_hash(result_digest(channel, &result))),
        },
        kind: WorkViolationKind::TermsViolation,
    };

    let mut store =
        fixture::store_at(root.path(), &ready, hellas_kernel::Side::A, fixture::CURSOR).await;
    fixture::accept(&mut [&mut store]).await;
    store
        .commit(
            ChannelRecord::ResultWitnessed {
                signed: evidence.first,
            },
            &Secp256k1Verifier::new(),
        )
        .await
        .unwrap();
    let client =
        ClientService::new(PaidEndpoint::new(ready.clone(), store, fixture::client()).unwrap());

    #[derive(Default)]
    struct FullMempool(std::sync::Mutex<Option<Tx>>);
    impl TxSink for FullMempool {
        async fn submit(
            &self,
            tx: Tx,
        ) -> std::result::Result<hellas_rpc::SubmitTxOutcome, BlockSourceError> {
            *self.0.lock().unwrap() = Some(tx);
            Ok(hellas_rpc::SubmitTxOutcome::Full)
        }
    }
    let sink = FullMempool::default();
    let payment = fixture::payment_object();
    let observed = fixture::observed_at(fixture::CURSOR + 1, &payment, None);
    let error = submit_retained_violation(&client, &observed, &sink)
        .await
        .unwrap_err();
    assert!(matches!(error, PaidClientError::CatchUp(_)));
    assert!(error.to_string().contains("mempool full"));
    assert_eq!(
        sink.0.into_inner().unwrap(),
        Some(Tx::move_action(hellas_kernel::Move {
            edge: channel.edge(),
            terms: hellas_kernel::Terms::channel(*channel.payment_terms()),
            action: hellas_kernel::ChannelAction::Violate {
                against: Side::B,
                evidence
            },
        }))
    );
    assert_eq!(
        client
            .with_state(|state| state.violation(Side::B).copied())
            .await
            .unwrap(),
        Some(evidence)
    );
}

#[tokio::test]
async fn paid_image_burst_is_verified_and_delivered() {
    use crate::gateway_work::{GatewayEvent as _, Requester};
    use hellas_channel::test_support::channel as fixture;
    use hellas_gateway::{ComputeEvent, WorkEvent, WorkGatewayError};
    use hellas_rpc::protocol::invocation::{
        Artifact,
        compute::{OutputKind, RunMetadata},
        output::{self, InvocationOutput, Outcome},
    };
    let mut policy = fixture::work_policy();
    policy.limits.max_output_bytes = 4 << 20;
    let mut plan = fixture::plan();
    plan.outputs[0].kind = OutputKind::Buffer { max_bytes: 3 << 20 };
    let mut prepared = fixture::bundle(1);
    prepared.input.parameters = hellas_rpc::JsonBytes(plan.canonical_bytes().unwrap());
    prepared.request.input = prepared.input.content_id().unwrap();
    prepared.application_policy = hellas_rpc::JsonBytes(policy.canonical_bytes().unwrap());
    let key = fixture::provider_producer();
    let caller = PublicKey::Secp256k1(fixture::client().party_key().to_bytes());
    // A 512x512 RGB F32 image; 255 maximizes CBOR integer-array expansion.
    let expected = InvocationOutput {
        outcome: Outcome::Succeeded,
        artifacts: vec![Artifact::new(
            "answer",
            "catena.bytes.v1",
            vec![255; 512 * 512 * 3 * 4],
        )],
        metadata: hellas_rpc::JsonBytes(
            hellas_rpc::canonical_dag_cbor(&RunMetadata {
                steps: 0,
                stop: None,
            })
            .unwrap(),
        ),
    };
    let events = expected
        .sign(&prepared.request, &key, output::MAX_CHUNK_BYTES)
        .unwrap();
    let transcript = hellas_channel::model::work::encode_transcript(&events).unwrap();
    assert!(transcript.len() > hellas_channel::work_store::journal::MAX_RECORD_BYTES);
    let verified =
        verify_transcript(&prepared, &policy, &caller, &key.public_key(), &transcript).unwrap();
    assert_eq!(verified.output, expected);

    let limit = policy.admit(&prepared, &caller).unwrap().max_spool_bytes as usize;
    let oversized = vec![0; limit + 1];
    let error =
        verify_transcript(&prepared, &policy, &caller, &key.public_key(), &oversized).unwrap_err();
    assert!(error.to_string().contains("over the authorized limit"));
    assert!(
        verify_transcript(
            &prepared,
            &policy,
            &caller,
            &ProducerSigningKey::from_secret_bytes([3; 32])
                .unwrap()
                .public_key(),
            &transcript,
        )
        .is_err()
    );
    let accepted = hellas_rpc::provenance::ExecutionProvenance {
        commitment_id: [23; 32],
        provider: key.public_key(),
    };
    let (requester, mut response) =
        Requester::<ComputeEvent, WorkGatewayError>::new(crate::test_support::job());
    // A retained result can arrive in one burst before the consumer polls.
    requester.accepted()(accepted.clone());
    let progress = requester.progress();
    for envelope in &events[..events.len() - 1] {
        progress(envelope.clone()).unwrap();
    }
    requester.emit(Ok(WorkEvent::Transcript(transcript.clone())));
    requester.emit(Ok(WorkEvent::Output(
        ComputeEvent::completed(&verified.output, &key.public_key()).unwrap(),
    )));
    drop(progress);
    drop(requester);
    assert!(
        matches!(response.next().await.unwrap().unwrap(), WorkEvent::Accepted(actual) if actual == accepted)
    );
    let mut pixels = Vec::new();
    for _ in &events[..events.len() - 1] {
        let WorkEvent::Output(ComputeEvent::Output(chunk)) =
            response.next().await.unwrap().unwrap()
        else {
            panic!("expected image prefix");
        };
        assert_eq!(chunk.name, "answer");
        assert_eq!(chunk.format, "catena.bytes.v1");
        assert_eq!(chunk.offset, pixels.len() as u64);
        pixels.extend_from_slice(chunk.bytes.as_bytes());
    }
    assert_eq!(pixels, expected.artifacts[0].bytes.as_bytes());
    assert!(
        matches!(response.next().await.unwrap().unwrap(), WorkEvent::Transcript(actual) if actual == transcript)
    );
    assert!(
        matches!(response.next().await.unwrap().unwrap(), WorkEvent::Output(ComputeEvent::Done { output: actual, provider }) if actual == expected && provider == key.public_key())
    );
    assert!(response.next().await.is_none());
}

#[test]
fn paid_image_transcript_uses_the_admitted_spool_bound() {
    use hellas_channel::test_support::channel as fixture;
    use hellas_rpc::protocol::invocation::{
        Artifact, InvocationInput,
        compute::{OutputKind, RunMetadata},
        output::{self, InvocationOutput, Outcome},
    };
    let mut policy = fixture::work_policy();
    policy.limits.max_output_bytes = 4 << 20;
    let mut plan = fixture::plan();
    plan.outputs[0].kind = OutputKind::Buffer { max_bytes: 3 << 20 };
    let input = InvocationInput {
        artifacts: vec![],
        parameters: hellas_rpc::JsonBytes(plan.canonical_bytes().unwrap()),
    };
    let mut request = fixture::invocation_request(1);
    request.input = input.content_id().unwrap();
    let prepared = PreparedInvocation::new(
        request,
        &fixture::manifest(),
        input,
        policy.canonical_bytes().unwrap(),
    )
    .unwrap();
    let key = fixture::provider_producer();
    let caller = PublicKey::Secp256k1(fixture::client().party_key().to_bytes());
    let expected = InvocationOutput {
        outcome: Outcome::Succeeded,
        artifacts: vec![Artifact::new(
            "answer",
            "catena.bytes.v1",
            vec![255; 512 * 512 * 3 * 4],
        )],
        metadata: hellas_rpc::JsonBytes(
            hellas_rpc::canonical_dag_cbor(&RunMetadata {
                steps: 0,
                stop: None,
            })
            .unwrap(),
        ),
    };
    let events = expected
        .sign(&prepared.request, &key, output::MAX_CHUNK_BYTES)
        .unwrap();
    let transcript = hellas_channel::model::work::encode_transcript(&events).unwrap();
    assert!(transcript.len() > hellas_channel::work_store::journal::MAX_RECORD_BYTES);
    assert_eq!(
        verify_transcript(&prepared, &policy, &caller, &key.public_key(), &transcript)
            .unwrap()
            .output,
        expected,
    );

    let limit = policy.admit(&prepared, &caller).unwrap().max_spool_bytes as usize;
    let oversized = vec![0; limit + 1];
    let error =
        verify_transcript(&prepared, &policy, &caller, &key.public_key(), &oversized).unwrap_err();
    assert!(error.to_string().contains("over the authorized limit"));
    assert!(
        verify_transcript(
            &prepared,
            &policy,
            &caller,
            &ProducerSigningKey::from_secret_bytes([3; 32])
                .unwrap()
                .public_key(),
            &transcript,
        )
        .is_err()
    );
}

#[tokio::test]
async fn a_quote_checks_collateral_price_and_lock_duration_before_funding() {
    let (policy, _, _) = fetch_request(Assurance::ProducerSigned);
    let fixture = crate::test_support::PaidFixture::on_network(policy.network);
    let config = fixture.config.clone();
    let provider = crate::test_support::address(SecretKey::generate().public());
    let journal_root = config.chain.client_journals(&provider.to_string());
    let args = PaidWorkOptions {
        content: hellas_authority::test_support::content_store(fixture.root.path()).await,
        config,
        provider,
        provider_addrs: vec![],
        assurance: Assurance::ProducerSigned,
        apple_policy: Default::default(),
        expected_price: policy.fixed_price,
        max_lock: Default::default(),
        timeout: Some(Duration::from_secs(30)),
    };
    let mut terms = policy.payment_terms(
        fixture.proposal.parties(),
        BlockHeight::new(500),
        fixture.proposal.terms().side,
        Side::A,
    );
    terms.side[0].penalty.miss = 0;
    let deadlines = super::offer::check_policy(&args, &policy, &terms).unwrap();
    let exact = LockLimit {
        payment_blocks: deadlines.payment.get(),
        close_window: terms.timing.response.max(terms.timing.evidence),
        ..Default::default()
    };
    let at = PaidWorkOptions {
        max_lock: exact,
        ..args.clone()
    };
    assert_eq!(
        super::offer::check_policy(&at, &policy, &terms).unwrap(),
        deadlines
    );
    for bound in [
        LockLimit {
            payment_blocks: exact.payment_blocks - 1,
            ..exact
        },
        LockLimit {
            close_window: exact.close_window - 1,
            ..exact
        },
        LockLimit {
            min_filing_blocks: terms.timing.filing + 1,
            ..exact
        },
    ] {
        assert!(
            super::offer::check_policy(
                &PaidWorkOptions {
                    max_lock: bound,
                    ..args.clone()
                },
                &policy,
                &terms
            )
            .is_err()
        );
    }
    let cheaper = PaidWorkOptions {
        expected_price: policy.fixed_price - 1,
        ..args.clone()
    };
    assert!(matches!(
        super::offer::check_policy(&cheaper, &policy, &terms),
        Err(PaidClientError::PriceAbove { .. })
    ));
    terms.side[0].penalty.miss = 1;
    assert!(super::offer::check_policy(&at, &policy, &terms).is_err());
    terms.side[0].penalty.miss = 0;
    terms.side[1].deposit = 1;
    assert!(super::offer::check_policy(&at, &policy, &terms).is_err());
    assert!(
        super::offer::check_policy(
            &PaidWorkOptions {
                max_lock: LockLimit {
                    allow_uncovered_deposit: true,
                    ..exact
                },
                ..at
            },
            &policy,
            &terms
        )
        .is_ok()
    );
    assert!(!journal_root.exists());
}

#[test]
fn a_quote_needs_a_response_window_the_watcher_can_answer() {
    use super::offer::check_response;
    let wait = LockLimit::default().min_response_wait;
    let rate = crate::client_chain::BlockRate {
        mean_ms: 1_500,
        planning_ms: 1_000,
    };
    // A 7.5 s poll spans 8 one-second blocks; the answer lands after the block it saw.
    assert!(matches!(
        check_response(wait, 9, Some(&rate)),
        Err(PaidClientError::ResponseBelow {
            quoted: 9,
            minimum: 10
        })
    ));
    check_response(wait, 10, Some(&rate)).unwrap();
    assert!(matches!(
        check_response(wait, 10, None),
        Err(PaidClientError::BlockRateUnavailable)
    ));
}

async fn serve_open<M>(
    transport: &IrohTransport,
    bundle: ProviderEnrollmentBundle,
    producer: ProducerSigningKey,
) where
    M: MethodMarker<Request = OpenRequest, Response = OpenResponse>,
{
    let inbound = transport.accept().await.unwrap().unwrap();
    // A paid request must never be the first RPC on a trusted connection.
    assert_eq!(inbound.method_id, M::METHOD_ID);
    hellas_rpc::call::dispatch_unary_with_context::<IrohTransport, M, _, _, _>(
        inbound,
        move |request, context| async move {
            let nonce: [u8; 32] = request.nonce.try_into().unwrap();
            let binding = hellas_rpc::open_proof_binding(
                &context.open_exporter.unwrap(),
                &nonce,
                &producer.public_key(),
                bundle.content_id(),
                M::Service::ALPN.as_bytes(),
            );
            Ok::<_, WireStatus>(OpenResponse {
                provider_genesis: bundle.canonical_bytes(),
                proof: Some(open_response::Proof::ProducerSignature(
                    hellas_rpc::signature_wire::signature_to_pb(
                        &producer.sign_digest(binding).unwrap(),
                    ),
                )),
            })
        },
    )
    .await
    .unwrap();
    if M::Service::ALPN == hellas_rpc::services::work::Work::ALPN {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok((mut send, mut recv)) = transport.connection().accept_bi().await else {
            return;
        };
        assert_eq!(recv.read_u8().await.unwrap(), 1);
        assert_eq!(recv.read(&mut [0]).await.unwrap(), None);
        send.write_all(&[1]).await.unwrap();
        send.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn both_paid_connections_open_before_disclosure_and_refuse_wrong_assurance_or_party() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let server = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&[4; 32]))
            .alpns(vec![
                hellas_rpc::services::work::Work::ALPN.as_bytes().to_vec(),
                hellas_rpc::services::work_setup::WorkSetup::ALPN
                    .as_bytes()
                    .to_vec(),
            ])
            .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let (bundle, key) = enrollment(server.id());
        let trust = hellas_client::ProviderTrustAnchor::new(
            bundle.content_id(),
            Assurance::ProducerSigned,
            Default::default(),
            std::sync::Arc::new(crate::test_support::SoftwareOnly),
        );
        let addresses = server.bound_sockets();
        let serving = server.clone();
        let (done, completed) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut connections = Vec::new();
            for _ in 0..4 {
                let connection = serving.accept().await.unwrap().await.unwrap();
                let setup = connection.alpn()
                    == hellas_rpc::services::work_setup::WorkSetup::ALPN.as_bytes();
                let transport = IrohTransport::new(connection);
                if setup {
                    serve_open::<hellas_rpc::services::work_setup::Open>(
                        &transport,
                        bundle.clone(),
                        key.clone(),
                    )
                    .await;
                } else {
                    serve_open::<hellas_rpc::services::work::Open>(
                        &transport,
                        bundle.clone(),
                        key.clone(),
                    )
                    .await;
                }
                connections.push(transport);
            }
            let _ = completed.await;
        });
        let mut dialer = ProviderDialer::new(
            server.id(),
            addresses,
            bind_paid_endpoint(SecretKey::from_bytes(&[5; 32]))
                .await
                .unwrap(),
            trust,
        );
        let setup = dialer.setup().await.expect("setup authenticates");
        let work = dialer.work().await.expect("work authenticates");
        for _ in 0..3 {
            assert_eq!(
                setup.open_exporter().unwrap(),
                dialer.setup().await.unwrap().open_exporter().unwrap()
            );
            assert_eq!(
                work.open_exporter().unwrap(),
                dialer.work().await.unwrap().open_exporter().unwrap()
            );
        }
        work.connection().close(0u32.into(), b"test reconnect");
        *dialer.producer.lock().unwrap() = Some(
            ProducerSigningKey::from_secret_bytes([6; 32])
                .unwrap()
                .public_key(),
        );
        let error = dialer
            .work()
            .await
            .err()
            .expect("different payment party is refused");
        assert!(
            error
                .to_string()
                .contains("differs from the pinned producer")
        );
        *dialer.producer.lock().unwrap() = None;
        setup.connection().close(0u32.into(), b"test reconnect");
        dialer.trust.required_assurance = Assurance::AppleAppAttest;
        let error = dialer
            .setup()
            .await
            .err()
            .expect("software proof cannot satisfy App Attest");
        assert!(error.to_string().contains("Secure Enclave provider root"));
        done.send(()).unwrap();
        task.await.unwrap();
        dialer.endpoint.close().await;
        server.close().await;
    })
    .await
    .unwrap();
}

#[test]
fn recovery_skips_only_permanent_delivery_refusals() {
    use hellas_channel::work::{DeliverError, WorkRefusal};
    use hellas_client::work::CollectResultError;

    for (refusal, permanent) in [
        (WorkRefusal::Declined, true),
        (WorkRefusal::Expired, true),
        (WorkRefusal::NotReady, false),
        (WorkRefusal::Unavailable, false),
    ] {
        let delivery = || DeliverError::Refused {
            refusal,
            reason: "provider diagnostic".to_owned(),
        };
        assert_eq!(permanently_refused_delivery(&delivery().into()), permanent);
        assert_eq!(
            permanently_refused_delivery(&CollectResultError::Deliver(delivery()).into()),
            permanent,
        );
    }
    assert!(!permanently_refused_delivery(
        &DeliverError::Malformed("result").into()
    ));
    assert!(!permanently_refused_delivery(&PaidClientError::Timeout {
        stage: "connection"
    }));
}

fn fetch_events(
    assurance: Assurance,
    retention: hellas_rpc::Retention,
) -> Vec<hellas_rpc::InputEventEnvelope> {
    hellas_rpc::fetch::build_input_events_with_retention(
        "openai",
        "responses",
        br#"{"input":"private request"}"#,
        test_responses_contract().manifest_id(),
        assurance,
        &ProducerSigningKey::from_secret_bytes([7; 32]).unwrap(),
        retention,
    )
    .unwrap()
}

fn fetch_request(assurance: Assurance) -> (ProviderChannelPolicy, PreparedInvocation, PublicKey) {
    use hellas_channel::model::work::PaidChannelPolicy;
    let invocation_policy = crate::test_support::work_policy();
    let prepared = hellas_rpc::protocol::invocation::fetch::prepare(
        &fetch_events(assurance, hellas_rpc::Retention::Ephemeral),
        &test_responses_contract(),
        ProducerSigningKey::from_secret_bytes([2; 32])
            .unwrap()
            .public_key(),
        invocation_policy.canonical_bytes().unwrap(),
        [1; 32],
    )
    .unwrap();
    let policy = ProviderChannelPolicy {
        timing: hellas_channel::test_support::channel::TEST_TIMING,
        fixed_price: fixed_price(),
        network: hellas_kernel::NetworkId::new("paid-client-test").unwrap(),
        policy_salt: [8; 32],
        channel_policy: PaidChannelPolicy::one_way(40, 40),
        invocation_policy,
    };
    let caller = ProducerSigningKey::from_secret_bytes([7; 32])
        .unwrap()
        .public_key();
    (policy, prepared, caller)
}

#[test]
fn fetch_preflight_requires_matching_trust_caller_and_ephemeral_retention() {
    use hellas_rpc::Retention;
    let (policy, prepared, caller) = fetch_request(Assurance::AppleAppAttest);
    assert!(
        check_request(&policy, &prepared, Assurance::ProducerSigned, caller)
            .unwrap_err()
            .to_string()
            .contains("requires stronger assurance")
    );
    check_request(&policy, &prepared, Assurance::AppleAppAttest, caller).unwrap();
    let other = ProducerSigningKey::from_secret_bytes([9; 32])
        .unwrap()
        .public_key();
    assert!(
        check_request(&policy, &prepared, Assurance::AppleAppAttest, other)
            .unwrap_err()
            .to_string()
            .contains("differs from its invocation")
    );
    let (policy, prepared, caller) = fetch_request(Assurance::ProducerSigned);
    check_request(&policy, &prepared, Assurance::AppleAppAttest, caller).unwrap();
    assert_eq!(prepared.request.assurance, Assurance::ProducerSigned);
    assert!(
        hellas_rpc::protocol::invocation::fetch::prepare(
            &fetch_events(Assurance::ProducerSigned, Retention::Retain),
            &test_responses_contract(),
            caller,
            policy.invocation_policy.canonical_bytes().unwrap(),
            [1; 32],
        )
        .unwrap_err()
        .to_string()
        .contains("ephemeral")
    );
}

fn fixed_price() -> u64 {
    10
}

use hellas_channel::test_support::test_responses_contract;

#[tokio::test]
async fn client_checks_live_owner_and_own_payout_before_countersigning() {
    use crate::test_support::{PaidFixture, signer};
    use hellas_auth::test_support::actors::{FRIEND, ROOT};
    use hellas_channel::model::bundle::ChannelSetup;
    use hellas_kernel::{Key, Parties, PartyKeys};

    let root = tempfile::tempdir().unwrap();
    let peer = SecretKey::from_bytes(&[71; 32]).public();
    let authority =
        crate::test_support::authority(&root.path().join("authority"), enrollment(peer).0).await;
    let fixture = PaidFixture::new();
    let client = signer(1);
    let provider = signer(2);
    for (name, owner, delegate, refusal) in [
        (
            "foreign-owner",
            FRIEND.principal(),
            Some(client.party_key()),
            Some("client coin owner"),
        ),
        (
            "provider-selected-lock",
            ROOT.principal(),
            None,
            Some("client payout delegation"),
        ),
        (
            "own-owner",
            ROOT.principal(),
            Some(client.party_key()),
            None,
        ),
    ] {
        let mut terms = *fixture.proposal.terms();
        terms.parties = Parties::new(
            PartyKeys::new(
                Key::from_bytes(*owner.as_bytes()),
                client.party_key(),
                hellas_kernel::CoinDelegation::plain(delegate),
            ),
            PartyKeys::sole(provider.party_key()),
        );
        let proposal = ChannelSetup::offer(
            fixture.config.network(),
            fixture.proposal.funding().clone(),
            terms,
        )
        .unwrap();
        let location = StoreLocation::for_test(&root.path().join(name));
        let store = SetupStore::open(
            &location,
            fixture.config.network(),
            proposal.setup_id(),
            hellas_kernel::Side::A,
            &Secp256k1Verifier::new(),
        )
        .await
        .unwrap();
        let policy = fixture.policy.clone();
        let mut setup = SetupEndpoint::new(
            store,
            client.clone(),
            PaymentAdmission::Proposes(Box::new(policy.clone())),
        );
        setup.import(&proposal.encode()).await.unwrap();
        let result =
            propose_client_payment(&mut setup, authority.owner().await.unwrap(), &client).await;
        if let Some(reason) = refusal {
            assert!(
                matches!(result, Err(PaidClientError::InputMismatch(actual)) if actual == reason)
            );
            assert_eq!(setup.state().revision(), Some(1));
            assert_eq!(setup.state().bundle().unwrap(), &proposal);
        } else {
            result.unwrap();
            assert_eq!(setup.state().revision(), Some(2));
        }
    }
}

#[tokio::test]
async fn gateway_keeps_the_quote_used_for_rendering_until_session_open() {
    use hellas_gateway::{WorkExecutionBackend, WorkFetchRequest, WorkGatewayError};
    use hellas_rpc::pb::work::{Quote, RequestOfferResponse, request_offer_response};
    use hellas_rpc::services::work_setup::{Open, RequestOffer, WorkSetup};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (policy, _, _) = fetch_request(Assurance::ProducerSigned);
    let fixture = crate::test_support::PaidFixture::on_network(policy.network);
    let server = Endpoint::builder(presets::Minimal)
        .alpns(vec![WorkSetup::ALPN.as_bytes().to_vec()])
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let endpoint = bind_paid_endpoint(SecretKey::generate()).await.unwrap();
    let (bundle, producer) = enrollment(server.id());
    let address = hellas_client::ProviderAddress::of(&bundle).unwrap();
    let quotes = Arc::new(AtomicUsize::new(0));
    let (completed, mut completions) = tokio::sync::mpsc::unbounded_channel();
    let serving = tokio::spawn({
        let server = server.clone();
        let quotes = quotes.clone();
        let policy = policy.clone();
        async move {
            while let Some(incoming) = server.accept().await {
                let connection = incoming.await.unwrap();
                let transport = IrohTransport::new(connection.clone());
                serve_open::<Open>(&transport, bundle.clone(), producer.clone()).await;
                let inbound = transport.accept().await.unwrap().unwrap();
                assert_eq!(inbound.method_id, RequestOffer::METHOD_ID);
                quotes.fetch_add(1, Ordering::SeqCst);
                let policy = policy.clone();
                hellas_rpc::call::dispatch_unary::<IrohTransport, RequestOffer, _, _, _>(
                    inbound,
                    move |request| async move {
                        assert!(
                            request.funding_coins.is_empty(),
                            "no funding for an invalid request"
                        );
                        Ok::<_, WireStatus>(RequestOfferResponse {
                            outcome: Some(request_offer_response::Outcome::Quote(Quote {
                                provider_channel_policy:
                                    hellas_rpc::protocol::value::encode_bounded(
                                        &policy,
                                        hellas_authority::model::grant::records::MAX_OFFER_BYTES,
                                    )
                                    .unwrap(),
                                observed_height: 1,
                                input_count: 1,
                                channel_terms: {
                                    let principal = hellas_kernel::Key::from_bytes(
                                        request.client_principal.as_slice().try_into().unwrap(),
                                    );
                                    let signer = hellas_kernel::Key::from_bytes(
                                        request.client_key.as_slice().try_into().unwrap(),
                                    );
                                    let mut sides =
                                        hellas_channel::test_support::channel::payment_terms().side;
                                    sides[0].penalty.miss = 0;
                                    let parties = hellas_kernel::Parties::new(
                                        hellas_kernel::PartyKeys::new(
                                            principal,
                                            signer,
                                            hellas_channel::model::setup::funding_delegation(
                                                1000,
                                                sides[0],
                                                signer,
                                                hellas_kernel::BlockHeight::new(
                                                    500 + policy
                                                        .timing
                                                        .response
                                                        .max(policy.timing.evidence),
                                                ),
                                            ),
                                        ),
                                        hellas_kernel::PartyKeys::sole(
                                            crate::test_support::signer(2).party_key(),
                                        ),
                                    );
                                    hellas_channel::model::work::encode_kernel(
                                        &policy.payment_terms(
                                            parties,
                                            hellas_kernel::BlockHeight::new(500),
                                            sides,
                                            Side::A,
                                        ),
                                    )
                                },
                                funding_value: 1000,
                            })),
                        })
                    },
                )
                .await
                .unwrap();
                completed.send(()).unwrap();
            }
        }
    });
    let content = hellas_authority::test_support::content_store(fixture.root.path()).await;
    let options = PaidWorkOptions {
        content: content.clone(),
        config: fixture.config.clone(),
        provider: address,
        provider_addrs: server.bound_sockets().to_vec(),
        assurance: Assurance::ProducerSigned,
        apple_policy: Default::default(),
        expected_price: policy.fixed_price,
        // The fixture chain seals far faster than a watcher polls.
        max_lock: LockLimit {
            min_response_wait: Duration::ZERO,
            ..Default::default()
        },
        timeout: None,
    };
    let settlement = crate::test_support::signer(1);
    let owner = Arc::new(
        crate::client_owner::ClientOwner::new(
            Arc::new(hellas_kernel::SoftPasskey::from_secret_scalar([0x11; 32]).unwrap()),
            settlement.party_key(),
            &options.config.chain,
        )
        .unwrap(),
    );
    let gateway = crate::ExecutorGateway::new(
        [(
            "paid".into(),
            crate::BackendEntry {
                backend: crate::Backend::paid(None, options, endpoint.clone(), settlement, owner),
                evaluator: None,
                max_in_flight: std::num::NonZeroUsize::MIN,
            },
        )]
        .into(),
        Arc::new(ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap()),
    );
    assert_eq!(
        gateway.max_steps("paid").await.unwrap(),
        Some(policy.invocation_policy.limits.step_bound())
    );
    let mut output = gateway
        .fetch(
            "paid",
            crate::test_support::job(),
            WorkFetchRequest {
                service: "unquoted".into(),
                method: "unquoted".into(),
                body: vec![],
            },
        )
        .unwrap();
    assert!(
        matches!(output.next().await, Some(Err(WorkGatewayError::PreProposal(error))) if matches!(*error, WorkGatewayError::Rejected(_)))
    );
    assert_eq!(
        quotes.load(Ordering::SeqCst),
        1,
        "rendering and admission use the same quote"
    );
    // Receiving the quote can precede QUIC acknowledging the server's End.
    // Wait for successful dispatch before closing its endpoint.
    completions.recv().await.unwrap();
    gateway.drain().await.unwrap();
    server.close().await;
    serving.await.unwrap();
    endpoint.close().await;
    content.close().await;
}
