use super::*;
use crate::test_support::{PaidFixture, enrollment, signer};
use hellas_channel::model::offer::{PaidOffer, SignedPaidOffer};
use hellas_private::StoreLocation;
use hellas_rpc::services::work::{Work, WorkServer};
use hellas_wire::Dispatcher;
use std::sync::Arc;

/// Chain readiness is supplied by the funded-channel fixture. Offer import,
/// Open, acceptance, execution, streamed delivery and payment use real SDK/RPC.
#[tokio::test]
async fn paid_offer_pins_open_and_runs_a_job_while_wrong_pin_and_missing_open_refuse() {
    async {
        let fixture = PaidFixture::new();
        let server = Endpoint::builder(presets::Minimal)
            .alpns(vec![Work::ALPN.as_bytes().to_vec()])
            .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let client_endpoint = bind_paid_endpoint(SecretKey::from_bytes(&[1; 32]))
            .await
            .unwrap();
        let (bundle, producer) = enrollment(server.id());
        let signed = SignedPaidOffer::sign(
            PaidOffer {
                provider: bundle.clone(),

                proposal: fixture.proposal.clone(),
                policy: fixture.policy.clone(),
                addresses: server
                    .bound_sockets()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            },
            &signer(2),
        )
        .unwrap();
        let imported = SignedPaidOffer::decode(&signed.encode().unwrap()).unwrap();
        assert_eq!(
            imported.offer().proposal.edge(),
            fixture.descriptor.channel().edge()
        );
        let trust = hellas_client::ProviderTrustAnchor::new(imported.offer().provider.content_id(), Assurance::ProducerSigned, Default::default(), crate::identity::assertion_counters(fixture.root.path()));
        trust.verify_enrollment(&imported.offer().provider).unwrap();
        use crate::grant_client::tests::principal;
        use crate::grant_client::{GrantSessionOptions, GrantTransport, UnpinnedOffer};
        use hellas_auth::authority::{GrantId, UnixMillis};
        use hellas_authority::model::grant::{
            budget::{Limit, Meter, Window},
            records::{Offer, SignedOffer},
        };
        use {hellas_authority::test_support::definition, hellas_channel::test_support::network};
        let now = hellas_channel::test_support::now();
        let grant = definition(GrantId([1; 16]), principal(1).0);
        let grant_policy = grant.policies[0].invocation_policy.clone();
        let grant_request = serde_json::to_vec(&hellas_authority::test_support::http_body(
            grant.policies[0].http().unwrap(),
            hellas_authority::test_support::PROPOSAL_BODY,
        ))
        .unwrap();
        let grant_runner = hellas_auth::PublicKey::Secp256k1(
            hellas_authority::model::grant::records::grant_producer(&bundle)
                .unwrap()
                .to_bytes(),
        );
        let (store, secret) = crate::test_node::bootstrap_node_with_credential(
            &fixture.root.path().join("grants"),
            network(),
            Some(bundle.clone()),
            now,
        )
        .await
        .unwrap();
        let grants = hellas_authority::grant_service::GrantService::new(
            store,
            Arc::new(producer.clone()),
            super::recovery::Backend::default(),
            vec![],
            hellas_channel::test_support::context(),
            hellas_authority::test_support::content_store(&fixture.root.path().join("grants")).await,
        )
        .unwrap();
        let mut admin =
            crate::test_node::WorkAdmin::new(grants.clone(), &secret, grant.policies.clone()).await;
        admin.capacity(2, vec![]).await;
        admin
            .budgets(
                crate::test_node::POOL,
                principal(1).0,
                vec![Limit::new(Meter::Requests, Window::Total, 3)],
                2,
            )
            .await;
        admin.create(grant.clone()).await;
        let application = crate::test_support::application_profile(
            &grants.node(),
            &secret,
            principal(1).0,
            grant.id,
        )
        .await;
        let client_store = fixture.store(hellas_channel::work_store::Role::Client).await;
        let content = client_store.content_store();
        let service = fixture.provider().await;
        let client = fixture.client_from_store(client_store).await;
        let backend = super::recovery::Backend::default();
        let backend_calls = backend.0.clone();
        let mount = crate::paid_provider::MountedWork::with_backend(backend);
        mount
            .mount(
                hellas_wire::peers::PeerId::from_bytes(*client_endpoint.id().as_bytes()),
                &service,
            )
            .await
            .unwrap();
        let payment = mount.clone();
        let mount = crate::work_router::WorkRouter::both(mount, grants.clone(), hellas_channel::test_support::context());
        let offer = SignedOffer::sign(
            Offer {
                network: network(),
                provider: bundle.clone(),
                grant,
                generation: 0,
                sequence: 1,
                valid_until: UnixMillis(now.0 + 60_000),
                addresses: signed.offer().addresses.clone(),
            },
            &producer,
        )
        .unwrap();
        let grant_target = UnpinnedOffer::decode(&offer.encode().unwrap(), now)
            .unwrap()
            .pin(&trust)
            .unwrap();
        let interrupt_payment = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let observe_upload = Arc::new(std::sync::OnceLock::<std::sync::mpsc::Sender<Vec<u8>>>::new());
        let serving = tokio::spawn({
            let observe_upload = observe_upload.clone();
            let interrupt_payment = interrupt_payment.clone();
            let server = server.clone();
            async move {
                let mut tasks = tokio::task::JoinSet::new();
                for index in 0..4 {
                    let connection = server.accept().await.unwrap().await.unwrap();
                    let bundle = bundle.clone();
                    let producer = producer.clone();
                    let mount = mount.clone();
                    let interrupt_payment = interrupt_payment.clone();
                    let payment = payment.clone();
                    let observe_upload = observe_upload.clone();
                    tasks.spawn(async move {
                        let transport = IrohTransport::new(connection);
                        if index == 3 {
                            // A peer that implements Work but has no Open must
                            // receive only the failed authentication request.
                            let inbound = transport.accept().await.unwrap().unwrap();
                            assert_eq!(
                                inbound.method_id,
                                hellas_rpc::services::work::Open::METHOD_ID
                            );
                            let _ = Dispatcher::<IrohTransport>::dispatch(
                                &WorkServer(crate::work_router::UnmountedWork),
                                inbound,
                            )
                            .await;
                            return;
                        }
                        let server = match mount
                            .accept_iroh(
                                &transport,
                                crate::test_identity::OpenProof(bundle, producer),
                            )
                            .await
                        {
                            Ok(server) => server,
                            Err(_) if index >= 2 => return,
                            Err(error) => panic!("Work authentication failed: {error}"),
                        };
                        while let Ok(Some(inbound)) = transport.accept().await {
                            assert!(index < 2, "failed Open must not disclose a Work request");
                            if index == 0 && inbound.method_id == hellas_rpc::services::content::Upload::METHOD_ID
                                && let Some(observed) = observe_upload.get() {
                                use futures::TryStreamExt as _;
                                let context = inbound.context.clone();
                                let observed = observed.clone();
                                hellas_rpc::call::dispatch_bidi_streaming::<IrohTransport, hellas_rpc::services::content::Upload, _, _, _>(
                                    inbound, |requests| async {
                                        let requests = requests.inspect_ok(move |frame| {
                                            if let Some(hellas_rpc::pb::content::upload_request::Part::Open(open)) = &frame.part {
                                                observed.send(open.source_hints.clone()).unwrap();
                                            }
                                        });
                                        payment.upload_stream(Box::pin(requests), context, hellas_channel::work::admission::Cancellation::new()).await
                                    },
                                ).await.unwrap();
                            } else if inbound.method_id == hellas_rpc::services::work::AdmitCertificate::METHOD_ID
                                && interrupt_payment.swap(false, std::sync::atomic::Ordering::SeqCst) {
                                // A crash can leave the client's certificate
                                // durable while the provider has never seen it.
                                let _ = hellas_rpc::call::dispatch_unary_with_context::<IrohTransport, hellas_rpc::services::work::AdmitCertificate, _, _, _>(
                                    inbound, |_, _| async {
                                        Err::<hellas_rpc::pb::work::AdmitCertificateResponse, _>(WireStatus::new(hellas_wire::WireCode::Cancelled, "interrupted before provider admission"))
                                    },
                                ).await;
                            } else {
                                let _ =
                                    Dispatcher::<IrohTransport>::dispatch(&server, inbound).await;
                            }
                        }
                    });
                }
                while let Some(result) = tasks.join_next().await {
                    result.unwrap();
                }
            }
        });
        let mut session = PaidWorkSession {
            provider_assurance: Assurance::ProducerSigned,
            setup_id: fixture.proposal.setup_id(),
            args: PaidWorkOptions {
                content,
                config: fixture.config.clone(),
                provider: crate::test_support::address(server.id()),
                provider_addrs: server.bound_sockets(),
                apple_policy: Default::default(),
                assurance: Assurance::ProducerSigned,
                expected_price: crate::test_support::PRICE,
                acceptance: Default::default(),
                timeout: Some(Duration::from_secs(5)),
                context: std::sync::Arc::new(hellas_channel::test_support::context()),
            },
            descriptor: fixture.descriptor.clone(),
            policy: fixture.policy.clone(),
            dialer: Arc::new(ProviderDialer::new(
                server.id(),
                server.bound_sockets(),
                client_endpoint.clone(),
                trust.clone(),
                std::sync::Arc::new(hellas_channel::test_support::context()),
            )),
            client,
            observer: None,
            needs_recovery: false,
        };
        let error = session.run(Some(fixture.proposal().prepared_input), &hellas_channel::test_support::channel::program_content().await, false, None).await.err().expect("interrupted before acknowledgement");
        assert!(matches!(error, PaidClientError::Payment(hellas_channel::work::PaymentError::Transport(ref status)) if status.code() == hellas_wire::WireCode::Cancelled), "{error:?}");
        let first = session.with_state(|state| {
            assert_eq!(state.proposal_nonce_high_water(hellas_kernel::Side::A), 1);
            assert_eq!(state.ledger(hellas_kernel::Side::A).credited_cumulative(), crate::test_support::PRICE);
            state.last_payment(hellas_kernel::Side::A).unwrap().work_id
        }).await.unwrap();
        assert_eq!(service.with_state(|state| state.ledger(hellas_kernel::Side::A).credited_cumulative()).await.unwrap(), 0);
        session.shutdown().await;
        session.args.content.close().await;
        let mut args = session.args.clone();
        let descriptor = session.descriptor.clone();
        let policy = session.policy.clone();
        let dialer = std::mem::replace(&mut session.dialer, Arc::new(ProviderDialer::new(server.id(), server.bound_sockets(), client_endpoint.clone(), trust.clone(), std::sync::Arc::new(hellas_channel::test_support::context()))));
        drop(session);
        let store = fixture.store(Role::Client).await;
        args.content = store.content_store();
        let client = ClientService::new(hellas_channel::test_support::context(), PaidEndpoint::recover(store, signer(1)).unwrap());
        fixture.advance_observer(&client.observer(), 2).await;
        fixture.advance_observer(&service, 2).await;
        let mut session = PaidWorkSession { provider_assurance: Assurance::ProducerSigned, setup_id: fixture.proposal.setup_id(), args, descriptor, policy, dialer, client, observer: None, needs_recovery: true };
        let job = crate::job::Job::fetch(hellas_rpc::fetch::FetchTarget::Generic,
crate::test_support::PRICE, hellas_rpc::FetchContract::http().unwrap(), "openai".into(), "responses".into(), crate::test_support::BODY.to_vec(), Assurance::ProducerSigned).unwrap();
        let hints = hellas_store::content::SourceHints::new([(
            job.manifest().root(),
            vec!["https://example.test/model".parse().unwrap()],
        )].into()).unwrap();
        let job = job.with_source_hints(hints.clone());
        let (report, received_hints) = std::sync::mpsc::channel();
        observe_upload.set(report).unwrap();
        // The acceptance is reported once, before any output, and names the
        // work and the provider whose transcript the result carries.
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (on_accept, on_output) = (seen.clone(), seen.clone());
        let options = crate::transact::TransactionOptions {
            new_purchase: true,
            accepted: Some(Arc::new(move |provenance| on_accept.lock().unwrap().push(Some(provenance)))),
            progress: Some(Arc::new(move |_| {
                on_output.lock().unwrap().push(None);
                Ok(())
            })),
            ..Default::default()
        };
        let result = crate::transact::transact(&mut session, &job, &ProducerSigningKey::from_secret_bytes([1; 32]).unwrap(), options).await.unwrap();
        assert_eq!(received_hints.try_recv().unwrap(), hints.encode());
        let seen = std::mem::take(&mut *seen.lock().unwrap());
        assert!(seen.len() > 1, "acceptance and output were reported");
        assert_eq!(
            seen[0],
            Some(hellas_rpc::provenance::ExecutionProvenance { commitment_id: *result.work_id.as_bytes(), provider: result.provider_key })
        );
        assert!(seen[1..].iter().all(Option::is_none), "one acceptance, before any output");
        for envelope in hellas_channel::model::work::decode_transcript(&result.transcript, hellas_channel::work_store::journal::MAX_RECORD_BYTES).unwrap() {
            envelope.verify(&result.provider_key).unwrap();
        }
        assert_ne!(result.work_id, first);
        assert_eq!(result.credited_cumulative, 2 * crate::test_support::PRICE);
        assert_eq!(session.with_state(|state| state.proposal_nonce_high_water(hellas_kernel::Side::A)).await.unwrap(), 2);
        service.with_state(|state| {
            assert_eq!(state.ledger(hellas_kernel::Side::A).credited_cumulative(), 2 * crate::test_support::PRICE);
            for id in [first, result.work_id] {
                assert!(matches!(state.terminal_by_id(id).unwrap().outcome, hellas_channel::work_store::TerminalOutcome::Certified { .. }));
            }
        }).await.unwrap();
        assert_eq!(backend_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        let location = StoreLocation::for_test(&fixture.root.path().join("grant-client"));
        let mut authorized = crate::grant_client::GrantSession::open(
            GrantSessionOptions {
                target: grant_target,
                principal: principal(1).0,
                signer: Arc::new(principal(1).1),
                application,
                database: hellas_storage::home::HomeDatabase::at(&location),
                control_timeout: Duration::from_secs(5),
                context: std::sync::Arc::new(hellas_channel::test_support::context()),
            },
            GrantTransport::Remote(client_endpoint.clone()),
        )
        .await
        .unwrap();
        let hellas_rpc::protocol::invocation::Admission::Fetch { admission } =
            &grant_policy.admissions[0]
        else {
            panic!("Fetch grant fixture")
        };
        let grant_input = hellas_rpc::protocol::invocation::fetch::prepare(
            &hellas_rpc::fetch::build_input_events_with_retention(
                hellas_rpc::fetch::FetchTarget::Resource {resource: admission.resource.as_ref().unwrap().resource, operation: 0},
                "http",
                "fetch",
                &grant_request,
                admission.contract.manifest_id(),
                Assurance::ProducerSigned,
                &principal(1).1,
                hellas_rpc::Retention::Ephemeral,
            )
            .unwrap(),
            &admission.contract,
            grant_runner,
            grant_policy.canonical_bytes().unwrap(),
            [3; 32],
        )
        .unwrap();
        let result = authorized
            .run(
                "chat",
                grant_input,
                &hellas_channel::test_support::channel::program_content().await,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(!result.events.is_empty());
        authorized.shutdown().await.unwrap();
        grants.drain().await.unwrap();
        session
            .dialer
            .work()
            .await
            .unwrap()
            .connection()
            .close(0u32.into(), b"new connection");
        a_contract_this_build_does_not_speak_is_quoted_only_for_a_retained_setup(&session.args, &fixture, &imported.offer().provider).await;
        session.shutdown().await;
        assert!(session.client.readiness().await.is_err());
        drop(session);
        let mut wrong = trust.clone();
        wrong.expected_genesis = hellas_rpc::ContentId::from_bytes([99; 32]);
        let dialer = Arc::new(ProviderDialer::new(
            server.id(),
            server.bound_sockets(),
            client_endpoint.clone(),
            wrong,
            std::sync::Arc::new(hellas_channel::test_support::context()),
        ));
        assert!(dialer.work().await.is_err());
        let dialer = Arc::new(ProviderDialer::new(
            server.id(),
            server.bound_sockets(),
            client_endpoint.clone(),
            trust,
            std::sync::Arc::new(hellas_channel::test_support::context()),
        ));
        assert!(dialer.work().await.is_err());
        assert_eq!(
            service
                .with_state(|s| s.ledger(hellas_kernel::Side::A).credited_cumulative())
                .await
                .unwrap(),
            2 * crate::test_support::PRICE
        );
        client_endpoint.close().await;
        server.close().await;
        serving.await.unwrap();
    }.await;
}

/// Funding such an offer would pay for work whose result cannot be checked.
async fn a_contract_this_build_does_not_speak_is_quoted_only_for_a_retained_setup(
    args: &PaidWorkOptions,
    fixture: &PaidFixture,
    provider: &hellas_rpc::ProviderEnrollmentBundle,
) {
    use crate::paid_client::offer::check_quote;
    use hellas_channel::{
        model::bundle::ChannelSetup,
        work_store::{SetupRecord, SetupStore},
    };
    use hellas_kernel::{
        BlockHeight, CoinDelegation, Key, Parties, PartyKeys, Secp256k1Verifier, Side,
    };
    use hellas_rpc::{FetchContract, protocol::invocation::Admission};

    let signer_a = signer(1);
    let owner = hellas_auth::test_support::actors::FRIEND.principal();
    let delegation = CoinDelegation::Plain(signer_a.party_key());
    let mut policy = fixture.policy.clone();
    let Admission::Fetch { admission } = &mut policy.invocation_policy.admissions[0] else {
        panic!("the fixture sells Fetch")
    };
    admission.contract = FetchContract::new("http-9.9.9", admission.contract.driver()).unwrap();
    let mut terms = *fixture.proposal.terms();
    let client = PartyKeys::new(
        Key::from_bytes(*owner.as_bytes()),
        signer_a.party_key(),
        delegation,
    );
    terms.parties = Parties::new(client, terms.parties.get(Side::B));
    let observed = BlockHeight::new(10);
    let quote = hellas_rpc::pb::work::Quote {
        provider_channel_policy: hellas_rpc::protocol::value::encode_bounded(
            &policy,
            hellas_authority::model::grant::records::MAX_OFFER_BYTES,
        )
        .unwrap(),
        channel_terms: hellas_channel::model::work::encode_kernel(&terms),
        observed_height: observed.get(),
        input_count: 2,
        funding_value: terms
            .funding_value(Side::A, observed, 2, hellas_chain::domain::KERNEL_FEES)
            .unwrap(),
    };
    let check = || check_quote(args, &quote, &signer_a, owner, delegation, None);
    let refused = check().await.unwrap_err().to_string();
    assert!(
        refused.contains("http-9.9.9") && refused.contains(hellas_fetch::HTTP_ADAPTOR),
        "{refused}"
    );

    let verifier = Secp256k1Verifier::new();
    let proposal =
        ChannelSetup::offer(policy.network, fixture.proposal.funding().clone(), terms).unwrap();
    let setup = proposal.setup_id();
    let network = policy.network;
    let offer = PaidOffer {
        provider: provider.clone(),
        proposal,
        policy,
        addresses: vec!["127.0.0.1:1".into()],
    };
    let mut store = SetupStore::open(&args.journal_root(), network, setup, Side::A, &verifier)
        .await
        .unwrap();
    let record = SetupRecord::Offer {
        peer: [7; 32],
        offer: Box::new(SignedPaidOffer::sign(offer, &signer(2)).unwrap()),
    };
    store.commit(record, &verifier).await.unwrap();
    store.close().await;
    assert_eq!(check().await.unwrap().retained_setup(), Some(setup));
}
