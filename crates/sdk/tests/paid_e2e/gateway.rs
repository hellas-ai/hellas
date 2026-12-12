use super::*;
use futures::TryStreamExt as _;
use hellas_gateway::{WorkEvent, WorkExecutionBackend as _};
use hellas_sdk::paid_client::{SessionFundingOptions, SessionOpenMode};

#[test]
fn gateway_waits_for_slow_funding_finality() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            // The request deadline only has to outlast the connection
            // allowance; size it as a hang guard so load cannot expire it.
            case.options.timeout = Some(HANG_GUARD);
            let quote = hellas_sdk::paid_client::request_paid_quote(
                &case.options,
                &case.endpoint,
                &client_settlement(),
                case.owner.principal(),
                None,
            )
            .await
            .unwrap();
            let gateway = hellas_sdk::ExecutorGateway::new(
                [(
                    "test".into(),
                    hellas_sdk::BackendEntry {
                        backend: hellas_sdk::Backend::paid(
                            Some(quote.policy.invocation_policy),
                            case.options.clone(),
                            case.endpoint.clone(),
                            client_settlement(),
                            case.owner.clone(),
                        ),
                        evaluator: None,
                        max_in_flight: std::num::NonZeroUsize::new(32).unwrap(),
                    },
                )]
                .into(),
                Arc::new(ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap()),
                hellas_channel::test_support::context(),
            );
            let context = hellas_channel::test_support::context();
            let started = context.current();
            let request = gateway
                .fetch(
                    "test",
                    gateway
                        .jobs
                        .admit(&hellas_gateway::jobs::Request {
                            origin: hellas_gateway::jobs::Origin::Local,
                            method: "POST".into(),
                            path: "/v1/responses".into(),
                        })
                        .unwrap(),
                    hellas_gateway::WorkFetchRequest {
                        service: "openai".into(),
                        method: "responses".into(),
                        body: BODY.to_vec(),
                    },
                )
                .unwrap()
                .try_collect::<Vec<_>>();
            tokio::pin!(request);
            // Owner approval follows the authenticated quote. Leave that actual
            // funding transaction unfinalized beyond the connection allowance.
            tokio::select! {
                result = &mut request => panic!("request ended before funding: {result:?}"),
                () = case.approvals.1.notified() => {},
            }
            let held = tokio::select! {
                result = &mut request => Some(result),
                () = context.sleep(Duration::from_secs(11)) => None,
            };
            let stayed_pending = held.is_none();
            let result = match held {
                Some(result) => result,
                // Keep simulated block time realistic: sealing ten blocks per second
                // can expire the 16-block acceptance window before the provider
                // processes an otherwise timely request.
                None => sealing_while(&mut case.devnet, Duration::from_secs(1), &mut request).await,
            };
            // Clean up even on the pre-fix failure so the real assertion survives
            // the embedded node runtime's shutdown.
            gateway.drain().await.unwrap();
            drop(gateway);
            let elapsed = context.current().duration_since(started).unwrap();
            if stayed_pending && result.is_ok() {
                check_client_funding(&case.devnet, &case.approvals, 1).await;
                let endpoint = bind_paid_endpoint(case.client_transport.clone())
                    .await
                    .unwrap();
                let mut session = PaidWorkSession::open(
                    case.options.clone(),
                    endpoint.clone(),
                    client_settlement(),
                    case.owner.clone(),
                    SessionOpenMode::Retained,
                    SessionFundingOptions::default(),
                )
                .await
                .unwrap();
                session
                    .with_state(|state| {
                        assert_eq!(state.jobs().count(), 0);
                        assert_eq!(state.terminals().count(), 1);
                        assert_eq!(state.proposal_nonce_high_water(hellas_kernel::Side::A), 1);
                        assert_eq!(
                            state.ledger(hellas_kernel::Side::A).credited_cumulative(),
                            PRICE
                        );
                    })
                    .await
                    .unwrap();
                session.shutdown().await;
                drop(session);
                endpoint.close().await;
            }
            case.provider.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
            assert!(
                stayed_pending,
                "the request waits for funding finality: {result:?}"
            );
            assert!(elapsed > Duration::from_secs(10));
            let events =
                result.expect("the same gateway request completes after funding finalizes");
            assert!(
                events
                    .iter()
                    .any(|event| matches!(event, WorkEvent::Output(OutputEvent::Finished { .. })))
            );
        })
    });
}

/// One gateway request on the daemon's paid backend, flattened to its outcome.
async fn buy(gateway: &hellas_sdk::ExecutorGateway) -> Result<(), String> {
    let job = gateway
        .jobs
        .admit(&hellas_gateway::jobs::Request {
            origin: hellas_gateway::jobs::Origin::Local,
            method: "POST".into(),
            path: "/v1/responses".into(),
        })
        .unwrap();
    let events = gateway
        .fetch(
            "buyer",
            job,
            hellas_gateway::WorkFetchRequest {
                service: "openai".into(),
                method: "responses".into(),
                body: BODY.to_vec(),
            },
        )
        .map_err(|error| error.to_string())?
        .try_collect::<Vec<_>>()
        .await
        .map_err(|error| error.to_string())?;
    assert!(
        events
            .iter()
            .any(|event| matches!(event, WorkEvent::Output(OutputEvent::Finished { .. })))
    );
    Ok(())
}

/// A long-lived payer gateway outlives its channel's job window. Requests
/// are refused while the observer closes and waits out settlement; once the
/// old channel settles, the same gateway funds a replacement and serves again.
#[test]
fn gateway_replaces_a_channel_after_its_job_window_ends() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let options = payer_daemon_options(&case).await;
            // The daemon owns the client wallet the fixture opened.
            drop(case.owner);
            let document = serde_json::from_value(serde_json::json!({
                "backends": {"buyer": {"kind": "paid", "max_in_flight": 1,
                    "max_price": PRICE, "provider": case.options.provider.to_string(),
                    "addresses": case.options.provider_addrs,
                    "acceptance": {"max_deposit": CLIENT_DEPOSIT, "min_response_wait_ms": 1}}}
            }))
            .unwrap();
            let core = hellas_sdk::daemon::Core::open(options, document)
                .await
                .unwrap();
            let gateway = core.execution();
            include_submissions(&mut case.devnet, buy(&gateway))
                .await
                .expect("the first request funds a channel");
            let setups = || async {
                hellas_channel::work_store::discover_setups(
                    &case.options.journal_root(),
                    case.options.config.network(),
                )
                .await
                .unwrap()
                .setups
                .into_iter()
                .map(|setup| setup.setup_id)
                .collect::<Vec<_>>()
            };
            let first = setups().await;
            assert_eq!(first.len(), 1);
            let opened = case.devnet.height();
            eprintln!("channel-expiry: first request served at height {opened}");
            // Requests are spaced while the channel admits work, so its ten
            // jobs of funding outlast the job window; once refused, every block.
            let mut down = gateway.backends()[0].down;
            let mut since_request = 0;
            let mut refused = None;
            let mut recovered = None;
            while case.devnet.height() < opened + 1_000 {
                case.devnet.seal().await;
                since_request += 1;
                let backend = gateway.backends().remove(0);
                if backend.down != down {
                    down = backend.down;
                    eprintln!(
                        "channel-expiry: height {} backend down={down} error={:?}",
                        case.devnet.height(),
                        backend.error
                    );
                }
                if refused.is_none() && !down && since_request < 12 {
                    continue;
                }
                since_request = 0;
                let height = case.devnet.height();
                let result =
                    sealing_while(&mut case.devnet, Duration::from_millis(250), buy(&gateway))
                        .await;
                eprintln!(
                    "channel-expiry: request at height {height} -> {} {result:?}",
                    case.devnet.height()
                );
                match result {
                    Ok(()) if refused.is_some() => {
                        recovered = Some(height);
                        break;
                    }
                    Ok(()) => {}
                    Err(_) => {
                        refused.get_or_insert(height);
                    }
                }
            }
            let replaced = setups().await;
            core.shutdown().await.unwrap();
            case.provider.shutdown().await.unwrap();
            case.endpoint.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
            let refused = refused.expect("the job window ends within the run");
            let recovered = recovered.unwrap_or_else(|| {
                panic!("the gateway still refused work 1000 blocks after its first refusal")
            });
            eprintln!(
                "channel-expiry: outage {} blocks (first refusal at {refused}, first success at {recovered})",
                recovered - refused
            );
            assert_eq!(
                replaced.len(),
                2,
                "the gateway funded a replacement channel"
            );
            assert!(replaced.contains(&first[0]));
        })
    });
}
