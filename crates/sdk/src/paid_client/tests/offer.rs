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
                journal_root: location,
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
        {
            use crate::{execution::*, paid_client::offer::check_quote, transact::*};
            use hellas_channel::{model::bundle::ChannelSetup, work_store::*};
            use hellas_kernel::{BlockHeight, CoinDelegation, Key, Parties, PartyKeys, Secp256k1Verifier, Side};
            use hellas_rpc::{FetchContract, fetch::FetchTarget::Generic, protocol::invocation::Admission};
            let (sgn, owner) = (signer(1), hellas_auth::test_support::actors::FRIEND.principal());
            let (del, v3) = (CoinDelegation::Plain(sgn.party_key()), FetchContract::http_for(hellas_fetch::HttpAdaptorVersion::V0_0_3).unwrap());
            let mut v3_pol = fixture.policy.clone();
            let Admission::Fetch { admission } = &mut v3_pol.invocation_policy.admissions[0] else { panic!() };
            admission.contract = v3.clone();
            let mut terms = *fixture.proposal.terms();
            terms.parties = Parties::new(PartyKeys::new(Key::from_bytes(*owner.as_bytes()), sgn.party_key(), del), terms.parties.get(Side::B));
            let net = v3_pol.network;
            let prop = ChannelSetup::offer(net, fixture.proposal.funding().clone(), terms).unwrap();
            let fv = terms.funding_value(Side::A, BlockHeight::new(10), 2, hellas_chain::domain::KERNEL_FEES).unwrap();
            let q = hellas_rpc::pb::work::Quote {
                provider_channel_policy: hellas_rpc::protocol::value::encode_bounded(&v3_pol, hellas_authority::model::grant::records::MAX_OFFER_BYTES).unwrap(),
                channel_terms: hellas_channel::model::work::encode_kernel(&terms),
                observed_height: 10, input_count: 2, funding_value: fv,
            };
            let chk = || check_quote(&session.args, &q, &sgn, owner, del, None);
            let e = chk().await.unwrap_err().to_string();
            assert!(e.contains("http-0.0.3") && e.contains("http-0.0.4"), "{e}");
            let (kv, qsid) = (Secp256k1Verifier::new(), prop.setup_id());
            let po = PaidOffer { provider: imported.offer().provider.clone(), proposal: prop, policy: v3_pol.clone(), addresses: vec!["127.0.0.1:1".into()] };
            let mut ss = SetupStore::open(&session.args.journal_root(), net, qsid, Side::A, &kv).await.unwrap();
            ss.commit(SetupRecord::Offer { peer: [7; 32], offer: Box::new(SignedPaidOffer::sign(po, &signer(2)).unwrap()) }, &kv).await.unwrap();
            ss.close().await;
            assert_eq!(chk().await.unwrap().retained_setup(), Some(qsid));
            let price = crate::test_support::PRICE;
            let v3_job = crate::job::Job::fetch(Generic, price, v3, "openai".into(), "responses".into(), crate::test_support::BODY.to_vec(), Assurance::ProducerSigned).unwrap();
            let path = PaidAttemptPath::new(&session.args.config.chain, session.args.provider, owner, v3_job.digest());
            ExecutionAttempt::open_paid(&path, v3_job.input(), price).unwrap().bind_target(ExecutionTarget { network: net, provider: session.args.provider }).unwrap();
            Purchase::open_tracked(&path, &v3_job).unwrap().begin(fixture.descriptor.channel().id(), fixture.proposal.setup_id(), 9, hellas_auth::Digest::hash(b"req")).unwrap();
            session.policy = v3_pol;
            let mut att = ExecutionAttempt::open_existing_paid(&path, v3_job.input(), price).unwrap();
            let req = crate::gateway_work::WorkRequest::Job(v3_job.input().clone(), Default::default());
            let mut es = ExecutionSession::Paid(&mut session);
            let err = es.run(&req, ExecutionTerms::Paid { price }, &ProducerSigningKey::from_secret_bytes([1; 32]).unwrap(), Default::default(), Some(&mut att)).await.err().unwrap();
            assert!(matches!(err, AttemptError::Committed(e) if matches!(*e, ExecutionError::RecoveryRequired)));
            let f = es.recover(&mut att).await.unwrap();
            assert_eq!((f.payment, f.result_available), (Payment::Pending, false));
        }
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
