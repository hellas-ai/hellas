use super::*;
use futures::{StreamExt as _, TryStreamExt as _};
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
            let gateway = gateway(&case);
            let context = hellas_channel::test_support::context();
            let started = context.current();
            let request = fetch(&gateway);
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

fn gateway(case: &PaidScenario<()>) -> Arc<hellas_sdk::ExecutorGateway> {
    hellas_sdk::ExecutorGateway::new(
        [(
            "test".into(),
            hellas_sdk::BackendEntry {
                backend: hellas_sdk::Backend::paid(
                    Some(case.quote.policy.invocation_policy.clone()),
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
    )
}

fn fetch(
    gateway: &hellas_sdk::ExecutorGateway,
) -> impl Future<Output = Result<Vec<WorkEvent<OutputEvent>>, hellas_gateway::WorkGatewayError>> + use<>
{
    request(gateway).try_collect()
}

fn request(gateway: &hellas_sdk::ExecutorGateway) -> hellas_gateway::WorkFetchStream {
    gateway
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
}

fn buyer_route(options: &PaidWorkOptions) -> hellas_sdk::daemon_config::Document {
    serde_json::from_value(serde_json::json!({
        "backends": {"test": {"kind": "paid", "max_in_flight": 1, "max_price": PRICE,
            "provider": options.provider.to_string(), "addresses": options.provider_addrs,
            "acceptance": {"max_deposit": CLIENT_DEPOSIT, "min_response_wait_ms": 1}}}
    }))
    .unwrap()
}

#[test]
fn disconnect_pays_for_a_started_fetch_and_frees_the_only_worker() {
    run(|runtime| Box::pin(cancel_fetch(runtime, false)));
}

#[test]
fn restart_cancels_a_bodyless_fetch_and_pays_once() {
    run(|runtime| Box::pin(cancel_fetch(runtime, true)));
}

async fn cancel_fetch(runtime: commonware_runtime::tokio::Context, restart: bool) {
    use hellas_rpc::output::{AdaptorEvent, HttpResponseEvent};
    let mut case = paid_fixture_with(
        runtime,
        None,
        true,
        Some(1),
        async |options, endpoint, _, _| {
            hellas_sdk::paid_client::request_paid_quote(
                options,
                endpoint,
                &client_settlement(),
                FRIEND.principal(),
                None,
            )
            .await
            .unwrap()
        },
    )
    .await;
    let options = if restart {
        let options = payer_daemon_options(&case).await;
        case.endpoint.close().await;
        case.endpoint = hellas_sdk::daemon::testing::payer_endpoint(&options).await;
        Some(options)
    } else {
        None
    };
    let gateway = gateway(&case);
    let (hold, mut stopped) = tokio::sync::oneshot::channel();
    *case.upstream.hold_body.lock().unwrap() = Some(hold);
    let mut stream = request(&gateway);
    include_submissions(&mut case.devnet, async {
        while let Some(event) = stream.next().await {
            if matches!(
                event.unwrap(),
                WorkEvent::Output(OutputEvent::Adaptor(AdaptorEvent::Http(
                    HttpResponseEvent::Body { .. }
                )))
            ) {
                return;
            }
        }
        panic!("no streamed body");
    })
    .await;
    let [opened]: [_; 1] = openings(&case.options).await.try_into().unwrap();
    let channel = opened.descriptor().channel();
    let setups = case.options.config.setups(hellas_kernel::Side::A);
    let stored = async || {
        setups
            .channel_for_test(channel, opened.origin().unwrap())
            .await
            .unwrap()
    };
    let completed = async |nonce| {
        loop {
            let state = stored().await;
            if !state
                .jobs()
                .any(|job| job.authorization().proposal_nonce == nonce)
            {
                return state.ledger(hellas_kernel::Side::A).credited_cumulative();
            }
            case.options
                .context
                .sleep(hellas_channel::work::OBSERVATION_SETUP_POLL)
                .await;
        }
    };
    if let Some(options) = options {
        // Lose the transport with the consumer still listening. No Stop is sent.
        case.endpoint.close().await;
        assert!(stream.try_collect::<Vec<_>>().await.is_err());
        gateway.drain().await.unwrap();
        drop(gateway);
        drop(case.owner);
        assert!(matches!(
            stopped.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert_eq!(
            stored().await.jobs().next().unwrap().phase(),
            hellas_channel::work_store::JobPhase::Accepted
        );
        let core = hellas_sdk::daemon::Core::open(options, buyer_route(&case.options))
            .await
            .unwrap();
        assert!(!core.execution().backends()[0].down);
        stopped.await.unwrap_err();
        assert_eq!(completed(1).await, PRICE);
        // The next payment leaves only after the provider has this one.
        fetch(&core.execution()).await.unwrap();
        core.shutdown().await.unwrap();
    } else {
        // The only worker is busy. The second accepted job must stop in the queue.
        let mut queued = request(&gateway);
        assert!(matches!(
            queued.next().await.unwrap().unwrap(),
            WorkEvent::Accepted(_)
        ));
        drop(queued);
        assert_eq!(completed(2).await, 0);
        assert_eq!(case.upstream.calls(), 1);
        drop(stream);
        stopped.await.unwrap_err();
        assert_eq!(completed(1).await, PRICE);
        fetch(&gateway).await.unwrap();
        assert_eq!(completed(3).await, 2 * PRICE);
        gateway.drain().await.unwrap();
        case.endpoint.close().await;
    }
    assert_eq!(case.upstream.calls(), 2);
    assert!(case.provider.close_channel(channel.id()).await);
    let closed = wait_for_channel(&mut case.devnet, channel.edge(), |s| s.record().is_some()).await;
    assert_eq!(closed.record().unwrap().lanes[0], 2 * PRICE);
    case.provider.shutdown().await.unwrap();
    case.relays.shutdown().await;
    case.devnet.shutdown().await;
}

#[test]
fn gateway_funds_only_once_when_open_lands_at_the_admission_cutoff() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            case.devnet.stop_certifying().await;
            // Only seal the funding reshape and Open. The first block still
            // admits a job, the second consumes its last payment margin.
            let mut policy = paid_policy();
            policy.offers.channel_lifetime_blocks = case.quote.deadline_offsets.payment.get() + 2;
            let admin = case.provider.administration().unwrap();
            let caller =
                hellas_authority::test_support::session(&admin.node(), &case.admin_secret).await;
            admin
                .execute(
                    &caller,
                    auth::GrantId([0; 16]),
                    hellas_authority::model::grant::admin::WorkControlCommand::SetPaidPolicy {
                        expected_revision: hellas_admission::Revision(1),
                        policy: Box::new(policy),
                    },
                )
                .await
                .unwrap();
            let gateway = gateway(&case);
            let result = include_submissions(&mut case.devnet, fetch(&gateway)).await;
            assert!(result.is_err());
            let [opened]: [_; 1] = openings(&case.options).await.try_into().unwrap();
            assert_eq!(
                opened.origin().unwrap().height + case.quote.deadline_offsets.payment.get(),
                opened.descriptor().channel().payment_terms().horizon.get()
            );
            check_client_funding(&case.devnet, &case.approvals, 1).await;
            gateway.drain().await.unwrap();
            case.endpoint.close().await;
            case.provider.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

#[test]
fn gateway_turns_over_at_the_horizon_with_a_job_running() {
    run(|runtime| Box::pin(turnover(runtime, false)));
}

#[test]
fn gateway_turns_over_at_the_cap_with_a_job_running() {
    run(|runtime| Box::pin(turnover(runtime, true)));
}

async fn turnover(runtime: commonware_runtime::tokio::Context, cap: bool) {
    let mut case = paid_fixture(runtime).await;
    let options = if cap {
        let options = payer_daemon_options(&case).await;
        case.endpoint.close().await;
        case.endpoint = hellas_sdk::daemon::testing::payer_endpoint(&options).await;
        Some(options)
    } else {
        None
    };
    let gateway = gateway(&case);
    include_submissions(&mut case.devnet, fetch(&gateway))
        .await
        .unwrap();
    let [old]: [_; 1] = openings(&case.options).await.try_into().unwrap();
    let channel = old.descriptor().channel();
    let terms = channel.payment_terms();
    let timing = terms.timing;
    let cutoff =
        terms.horizon.get() - timing.admission - timing.dispatch - timing.delivery - timing.grace;
    let setups = case.options.config.setups(hellas_kernel::Side::A);
    let observed = async |height| {
        while setups
            .progress(old.setup_id())
            .await
            .unwrap()
            .unwrap()
            .height
            < height
        {
            case.options
                .context
                .sleep(hellas_channel::work::OBSERVATION_SETUP_POLL)
                .await;
        }
    };
    use hellas_sdk::daemon::testing::hold_verified_job;

    let jobs = if cap { terms.side[0].cap / PRICE } else { 2 };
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
    let signer = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
    if cap {
        for _ in 1..jobs - 4 {
            fetch(&gateway).await.unwrap();
        }
    } else {
        // Use the last valid anchor. The first response frame still needs the full delivery margin.
        case.devnet.stop_certifying().await;
        let anchor = cutoff - 1;
        case.devnet.seal_through(anchor).await;
        observed(anchor).await;
    }

    case.upstream.pause.store(true, SeqCst);
    let held = fetch(&gateway);
    tokio::pin!(held);
    tokio::select! {
        result = &mut held => panic!("job ended before upstream paused: {result:?}"),
        () = case.upstream.started.notified() => {}
    }
    case.upstream.pause.store(false, SeqCst);
    let unpaid = if cap {
        // Leave one answer on A unpaid. The next request pays for it while the
        // first job waits.
        drop(hold_verified_job(&gateway, "test", &job, &signer).await);
        fetch(&gateway).await.unwrap();
        while setups
            .channel_for_test(channel, old.origin().unwrap())
            .await
            .unwrap()
            .ledger(hellas_kernel::Side::A)
            .credited_cumulative()
            != (jobs - 2) * PRICE
        {
            case.options
                .context
                .sleep(hellas_channel::work::OBSERVATION_SETUP_POLL)
                .await;
        }
        Some(hold_verified_job(&gateway, "test", &job, &signer).await)
    } else {
        case.devnet.seal_through(cutoff).await;
        observed(cutoff).await;
        case.devnet.keep_certifying();
        None
    };
    let next = include_submissions(&mut case.devnet, async {
        tokio::try_join!(fetch(&gateway), fetch(&gateway))
    });
    let (first, second) = tokio::select! {
        result = &mut held => panic!("old job ended before its release: {result:?}"),
        result = next => result.unwrap(),
    };
    for events in [first, second] {
        assert!(
            events
                .iter()
                .any(|e| matches!(e, WorkEvent::Output(OutputEvent::Finished { .. })))
        );
    }
    let opened = openings(&case.options).await;
    assert_eq!(opened.len(), 2);
    assert_eq!(case.approvals.0.lock().unwrap().len(), 2);
    assert!(!gateway.backends()[0].down);
    let new = opened
        .iter()
        .find(|s| s.setup_id() != old.setup_id())
        .unwrap();
    assert_eq!(
        setups
            .channel_for_test(new.descriptor().channel(), new.origin().unwrap())
            .await
            .unwrap()
            .ledger(hellas_kernel::Side::A)
            .credited_cumulative(),
        2 * PRICE
    );
    case.upstream.release.notify_one();
    held.await.unwrap();
    // Crash before A's last payment. Activation alone must settle the full
    // channel, even though B is now the only one with room.
    let check_close = async |devnet: &mut Devnet| {
        let closed = wait_for_channel(devnet, channel.edge(), |s| s.record().is_some()).await;
        let record = closed.record().unwrap();
        assert_eq!(record.lanes[0], PRICE * jobs);
        assert!(record.start_height < terms.horizon.get());
        devnet
            .seal_through(record.start_height + timing.response)
            .await;
        wait_for_channel(devnet, channel.edge(), |s| s.edge().is_none()).await;
    };
    if let Some(unpaid) = unpaid {
        gateway.drain().await.unwrap();
        drop(unpaid);
        drop(gateway);
        drop(case.owner);
        case.endpoint.close().await;
        assert!(
            setups
                .channel_for_test(channel, old.origin().unwrap())
                .await
                .unwrap()
                .jobs()
                .any(|job| job.authorization().proposal_nonce == jobs
                    && job.phase() == hellas_channel::work_store::JobPhase::Verified)
        );
        let document = buyer_route(&case.options);
        let core = hellas_sdk::daemon::Core::open(options.unwrap(), document)
            .await
            .unwrap();
        let backend = &core.execution().backends()[0];
        assert!(!backend.down, "{:?}", backend.error);
        check_close(&mut case.devnet).await;
        core.shutdown().await.unwrap();
    } else {
        check_close(&mut case.devnet).await;
        gateway.drain().await.unwrap();
        case.endpoint.close().await;
    }
    case.provider.shutdown().await.unwrap();
    case.relays.shutdown().await;
    case.devnet.shutdown().await;
}
