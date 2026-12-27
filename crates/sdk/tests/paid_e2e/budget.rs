use super::*;
use hellas_sdk::paid_client::{
    FundingApproval, PaidClientError, SessionFundingOptions, SessionOpenMode,
};
use std::{collections::BTreeMap, sync::Mutex};

/// Each purchase reopens the retained channel with no fresh funding allowance.
/// The one funding allocation is also the entire lifetime budget.
#[test]
fn consecutive_jobs_reuse_bounded_funding_and_closing_channels_never_refund_it() {
    run(|runtime| {
        Box::pin(async move {
            struct BudgetState {
                reservation: [u8; 16],
                allocations: BTreeMap<[u8; 16], u64>,
                calls: usize,
            }
            struct Budget(Mutex<BudgetState>);
            impl FundingApproval for Budget {
                fn reservation(
                    &self,
                    _: hellas_kernel::NetworkId,
                    _: iroh::EndpointId,
                ) -> [u8; 16] {
                    self.0.lock().unwrap().reservation
                }
                fn reserve(
                    &self,
                    reservation: [u8; 16],
                    amount: u64,
                ) -> futures::future::BoxFuture<'_, Result<(), PaidClientError>> {
                    Box::pin(async move {
                        let mut state = self.0.lock().unwrap();
                        state.calls += 1;
                        if let Some(held) = state.allocations.get(&reservation) {
                            assert_eq!(*held, amount);
                            return Ok(());
                        }
                        let reserved: u64 = state.allocations.values().sum();
                        if amount > CLIENT_FUNDING - reserved {
                            return Err(PaidClientError::InvalidOptions("budget exhausted"));
                        }
                        state.allocations.insert(reservation, amount);
                        Ok(())
                    })
                }
                fn recover(
                    &self,
                    reservation: [u8; 16],
                    amount: u64,
                ) -> futures::future::BoxFuture<'_, Result<(), PaidClientError>> {
                    Box::pin(async move {
                        assert_eq!(
                            self.0.lock().unwrap().allocations.get(&reservation),
                            Some(&amount)
                        );
                        Ok(())
                    })
                }
            }
            let mut case = paid_fixture(runtime).await;
            let job = hellas_sdk::job::Job::fetch(
                shared_http_target(),
                PRICE,
                hellas_rpc::FetchContract::http().unwrap(),
                "openai".into(),
                "responses".into(),
                BODY.to_vec(),
                Assurance::ProducerSigned,
            )
            .unwrap();
            let producer = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
            let budget = Arc::new(Budget(Mutex::new(BudgetState {
                reservation: [7; 16],
                allocations: BTreeMap::new(),
                calls: 0,
            })));
            let mut setup_id = None;
            for n in 0u64..10 {
                // The SDK retries funding visibility on the same connection;
                // a failed session open must fail the test, not start another.
                let open = PaidWorkSession::open(
                    capped(&case.options, if n == 0 { 1000 } else { 0 }),
                    case.endpoint.clone(),
                    client_settlement(),
                    case.owner.clone(),
                    SessionOpenMode::Job(&job),
                    SessionFundingOptions {
                        on_quote: None,
                        approval: Some(budget.clone()),
                    },
                );
                // Only the first open submits funding. On reconnect the
                // heartbeat supplies the next certified height.
                let opened = if n == 0 {
                    sealing_while(&mut case.devnet, Duration::from_millis(100), open).await
                } else {
                    open.await
                };
                let mut session = opened.unwrap_or_else(|error| panic!("opening job {n}: {error}"));
                assert_eq!(
                    *setup_id.get_or_insert(session.setup_id()),
                    session.setup_id()
                );
                let result = hellas_sdk::transact::transact(
                    &mut session,
                    &job,
                    &producer,
                    hellas_sdk::transact::TransactionOptions::default(),
                )
                .await
                .unwrap_or_else(|error| panic!("executing job {n}: {error:?}"));
                assert_eq!(result.credited_cumulative, PRICE * (n + 1));
                assert_eq!(
                    budget.0.lock().unwrap().allocations,
                    BTreeMap::from([([7; 16], CLIENT_FUNDING)])
                );
                assert_eq!(budget.0.lock().unwrap().calls, 1);
                assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
                session
                    .with_state(|state| {
                        assert_eq!(state.jobs().len(), 0);
                        assert_eq!(
                            state.ledger(hellas_kernel::Side::A).credited_cumulative() + PRICE
                                > state.channel().payment_terms().side[0].cap,
                            n == 9
                        );
                    })
                    .await
                    .unwrap();
                session.shutdown().await;
            }
            eprintln!("retained-budget: ten paid jobs used one funding allocation");
            // Exhaustion does not allocate a replacement. Persist a close, interrupt
            // before any block finalizes it, and reopen that same closing channel.
            let setup_id = setup_id.expect("ten jobs used one retained payment channel");
            let verifier = hellas_kernel::Secp256k1Verifier::new();
            let setup = hellas_channel::work_store::SetupStore::open_existing(
                &case.options.journal_root(),
                case.options.config.network(),
                setup_id,
                hellas_kernel::Side::A,
                &verifier,
            )
            .await
            .unwrap();
            let descriptor = setup.state().close_descriptor().unwrap().clone();
            let origin = setup.state().origin().unwrap();
            drop(setup);
            let channel = hellas_channel::work_store::ChannelStore::open_existing(
                &case.options.journal_root(),
                descriptor.channel().clone(),
                hellas_kernel::Side::A,
                origin,
                case.options.content.clone(),
                &verifier,
            )
            .await
            .unwrap();
            let mut endpoint =
                hellas_channel::work::PaidEndpoint::recover(channel, client_settlement()).unwrap();
            endpoint.prepare_close().await.unwrap();
            drop(endpoint); // Crash after the close intent is durable, before submission.
            let mut session = PaidWorkSession::open(
                capped(&case.options, 0),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionOpenMode::Job(&job),
                SessionFundingOptions {
                    on_quote: None,
                    approval: Some(budget.clone()),
                },
            )
            .await
            .unwrap();
            assert_eq!(session.setup_id(), setup_id);
            assert!(
                session
                    .with_state(|state| state.is_closing())
                    .await
                    .unwrap()
            );
            // The caller settles a closing/exhausted channel
            // before calling transact, which would otherwise save a new intent.
            assert_eq!(
                session
                    .with_state(|state| state.jobs().len())
                    .await
                    .unwrap(),
                0
            );
            assert_eq!(budget.0.lock().unwrap().calls, 1);
            let setup_id = session.setup_id();
            session.shutdown().await;
            drop(session);
            assert_eq!(
                sealing_while(
                    &mut case.devnet,
                    Duration::from_millis(100),
                    hellas_sdk::paid_client::settle_channel(
                        &case.options,
                        setup_id,
                        case.owner.principal(),
                        &client_settlement(),
                    )
                )
                .await
                .unwrap()
                .provider_payout,
                PRICE * 10
            );
            eprintln!("retained-budget: interrupted close finalized its ten payments");
            // Use a new reservation for a deliberate replacement channel. Closing
            // alone does not release budget: until verified returns are recorded,
            // a fresh quote must fail before signing.
            budget.0.lock().unwrap().reservation = [8; 16];
            // Observe reclamation through the provider's finalized view. Opening
            // fresh QUIC connections every poll interval competes with admission
            // limits and tests connection timing instead of the funding budget.
            sealing_while(&mut case.devnet, Duration::from_millis(100), async {
                let mut finalized = case.provider_node.finalized();
                let chain = case.provider_node.wait_ready().await.unwrap().client();
                loop {
                    finalized.borrow_and_update();
                    let snapshot = chain
                        .work_channel_snapshot(hellas_chain::work_view::WorkChannelQuery {
                            edge: descriptor.channel().edge(),
                            funding: Default::default(),
                        })
                        .await;
                    match snapshot {
                        Ok(Some(snapshot)) if snapshot.edge().is_none() => {
                            break;
                        }
                        Ok(_)
                        | Err(hellas_chain::QueryError::StateUnavailable(_))
                        | Err(hellas_chain::QueryError::NotYetApplied) => {}
                        Err(error) => panic!("reading provider reclamation state: {error}"),
                    }
                    finalized.changed().await.expect("provider remains running");
                }
            })
            .await;
            let refused = PaidWorkSession::open(
                capped(&case.options, 1000),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionOpenMode::Job(&job),
                SessionFundingOptions {
                    on_quote: None,
                    approval: Some(budget.clone()),
                },
            )
            .await
            .err()
            .expect("replacement channel exceeds the budget");
            assert!(
                matches!(
                    refused,
                    hellas_sdk::paid_client::PaidClientError::Owner(
                        hellas_sdk::client_owner::ClientOwnerError::Record(
                            "application funding denied"
                        )
                    )
                ),
                "{refused}"
            );
            assert_eq!(budget.0.lock().unwrap().calls, 2);
            assert_eq!(
                budget.0.lock().unwrap().allocations,
                BTreeMap::from([([7; 16], CLIENT_FUNDING)])
            );
            assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
            use hellas_authority::model::grant::admin::WorkControlCommand::SetPaidPolicy;
            use hellas_channel::model::offer::OfferRefusal::NoPolicy;
            let (v4, mut v3) = (paid_policy(), paid_policy());
            let hellas_rpc::protocol::invocation::Admission::Fetch { admission } =
                &mut v3.invocation_policy.admissions[0]
            else {
                panic!()
            };
            admission.resource = None;
            let ver = hellas_fetch::HttpAdaptorVersion::V0_0_3;
            admission.contract = hellas_rpc::FetchContract::http_for(ver).unwrap();
            let a = case.provider.administration().unwrap();
            let c = hellas_authority::test_support::session(&a.node(), &case.admin_secret).await;
            let cmd = SetPaidPolicy {
                expected_revision: hellas_admission::Revision(1),
                policy: Box::new(v3),
            };
            a.execute(&c, auth::GrantId([0; 16]), cmd).await.unwrap();
            case.provider.shutdown().await.unwrap();
            case.provider_content.close().await;
            let cfg = case.provider_config.clone();
            let (up, _, up_c) = start_provider(case.root.path(), cfg, &case.identity).await;
            case.options.provider_addrs = addresses(&up);
            let (s, ep, own) = (client_settlement(), &case.endpoint, case.owner.principal());
            let (opt, co) = (case.options.clone(), case.owner.clone());
            let (any, def) = (SessionOpenMode::Any, Default::default());
            let o0 = PaidWorkSession::open(opt, ep.clone(), s.clone(), co, any, def).await;
            assert!(matches!(o0, Err(PaidClientError::OfferRefused(NoPolicy))));
            assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
            let a = up.administration().unwrap();
            let c = hellas_authority::test_support::session(&a.node(), &case.admin_secret).await;
            let cmd = SetPaidPolicy {
                expected_revision: hellas_admission::Revision(2),
                policy: Box::new(v4),
            };
            a.execute(&c, auth::GrantId([0; 16]), cmd).await.unwrap();
            let q = hellas_sdk::paid_client::request_paid_quote(&case.options, ep, &s, own, None)
                .await
                .unwrap();
            let qb = q.policy.invocation_policy.canonical_bytes().unwrap();
            assert!(
                qb.windows(7).any(|w| w == b"http_v3") && !qb.windows(7).any(|w| w == b"http_v2")
            );
            case.endpoint.close().await;
            up.shutdown().await.unwrap();
            up_c.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}
