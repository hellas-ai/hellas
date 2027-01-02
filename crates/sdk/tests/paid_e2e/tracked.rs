use super::*;
use hellas_sdk::execution::{ExecutionError, ExecutionObservers, Executor, stop_on};
use hellas_sdk::paid_client::PaidClientError;
use hellas_sdk::paid_client::{SessionFundingOptions, SessionOpenMode};

pub(super) fn job() -> hellas_sdk::job::Job {
    hellas_sdk::job::Job::fetch(
        shared_http_target(),
        PRICE,
        hellas_rpc::FetchContract::http().unwrap(),
        "openai".into(),
        "responses".into(),
        BODY.to_vec(),
        Assurance::ProducerSigned,
    )
    .unwrap()
}

fn command(case: &PaidScenario<()>, options: PaidWorkOptions, number: u32) -> Executor {
    let mut executor = hellas_sdk::Backend::paid(
        None,
        options,
        case.endpoint.clone(),
        client_settlement(),
        case.owner.clone(),
    )
    .executor();
    executor.attempt = std::num::NonZeroU32::new(number).unwrap();
    executor
}

#[test]
fn accepted_fetch_resumes_without_replacing_the_job() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            fund(&mut case).await;
            let job = job();
            let upstream = case.upstream.clone();
            upstream.pause.store(true, SeqCst);
            let (accepted, work) = tokio::sync::oneshot::channel();
            let accepted = std::sync::Mutex::new(Some(accepted));
            let run = || command(&case, capped(&case.options, 0), 1);
            let id = {
                let running = execute(
                    run(),
                    &job,
                    ExecutionObservers {
                        accepted: Some(Arc::new(move |proof| {
                            accepted
                                .lock()
                                .unwrap()
                                .take()
                                .unwrap()
                                .send(proof.commitment_id)
                                .unwrap();
                        })),
                        ..Default::default()
                    },
                );
                tokio::pin!(running);
                tokio::select! {
                    result = &mut running => panic!("request ended before interruption: {:?}", result.err()),
                    (id, ()) = async { (work.await.unwrap(), upstream.started.notified().await) } => Digest::from_bytes(id),
                }
            };
            upstream.pause.store(false, SeqCst);
            upstream.release.notify_one();
            let retry = execute(run(), &job, Default::default()).await.unwrap();
            assert_eq!(retry.work_id, id);
            assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
            assert_eq!(upstream.calls(), 1);

            // Only an explicit stop can charge without a transcript.
            upstream.pause.store(true, SeqCst);
            let started = upstream.started.clone();
            let second = || command(&case, capped(&case.options, 0), 2);
            let stopped = second()
                .run(
                    &case.options.context,
                    &job,
                    &ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap(),
                    None,
                    stop_on(async move { started.notified().await }),
                    Default::default(),
                    Box::new(|_| panic!("cancelled work delivered an answer")),
                )
                .await;
            assert!(matches!(
                stopped,
                Err(ExecutionError::Stopped(
                    hellas_sdk::execution::RequestStopped::Disconnected
                ))
            ));
            case.endpoint.close().await;
            assert!(matches!(
                execute(second(), &job, Default::default()).await,
                Err(ExecutionError::Charged)
            ));
            assert_eq!(upstream.calls(), 2);
            case.provider.shutdown().await.unwrap();
            case.provider_content.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

#[test]
fn signed_failure_frees_the_number_and_paid_output_replays_offline() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            fund(&mut case).await;
            let job = job();
            case.upstream.fail.store(true, SeqCst);
            let first = command(&case, case.options.clone(), 1);
            let failed = execute(first, &job, Default::default()).await;
            let Err(ExecutionError::Paid(PaidClientError::InvocationFailed { work_id, .. })) =
                failed
            else {
                panic!("expected a signed failure, got {:?}", failed.err());
            };
            let retry = command(&case, case.options.clone(), 1);
            let result = sealing_while(
                &mut case.devnet,
                PAID_JOB_SEAL_PERIOD,
                execute(retry, &job, Default::default()),
            )
            .await
            .unwrap();
            assert_ne!(work_id, result.work_id);
            let output = result.output.content_id().unwrap();
            let channel = result.paid.unwrap().channel_id;
            let setup_id = result.paid.unwrap().setup_id;
            case.endpoint.close().await;
            let approvals = case.approvals.0.lock().unwrap().len();
            let replay = execute(
                command(&case, case.options.clone(), 1),
                &job,
                Default::default(),
            )
            .await
            .unwrap();
            assert_eq!(replay.output.content_id().unwrap(), output);
            let paid = replay.paid.unwrap();
            assert_eq!((paid.channel_id, paid.setup_id), (channel, setup_id));
            assert_eq!(replay.transcript, result.transcript);
            assert_eq!(case.approvals.0.lock().unwrap().len(), approvals);
            case.provider.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

// Establish fixture funding separately from the numbered requests.
// The SDK owns bounded funding retries on the original connection.
async fn fund(case: &mut PaidScenario<()>) {
    let mut session = include_submissions(
        &mut case.devnet,
        PaidWorkSession::open(
            case.options.clone(),
            case.endpoint.clone(),
            client_settlement(),
            case.owner.clone(),
            SessionOpenMode::Any,
            SessionFundingOptions::default(),
        ),
    )
    .await
    .unwrap();
    session.shutdown().await;
}

/// Preflight failure permits another try. Settlement can time out after delivery.
#[test]
fn executor_retries_after_preflight_replays_and_bounds_settlement() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let job = job();
            let signer = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
            let delivered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let executor = |options, settle| {
                let mut executor = hellas_sdk::Backend::paid(
                    None,
                    options,
                    case.endpoint.clone(),
                    client_settlement(),
                    case.owner.clone(),
                )
                .executor();
                executor.settle = settle;
                executor
            };
            let deliver = || -> hellas_sdk::execution::Delivery<'static> {
                let delivered = delivered.clone();
                Box::new(move |_| {
                    delivered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Box::pin(std::future::ready(Ok(())))
                })
            };
            let context = hellas_channel::test_support::context();
            let pinned = job
                .clone()
                .with_requirements(job.assurance(), None, Some(vec![[0xab; 32].into()]))
                .unwrap();
            let reject_pins = async || {
                let result = executor(case.options.clone(), false)
                    .run(
                        &context,
                        &pinned,
                        &signer,
                        None,
                        stop_on(std::future::pending()),
                        Default::default(),
                        deliver(),
                    )
                    .await;
                assert!(matches!(
                    result,
                    Err(ExecutionError::Paid(PaidClientError::Client(_)))
                ));
            };
            reject_pins().await;
            // A quote obtained under looser requirements cannot authorize funding.
            let cached = hellas_sdk::daemon::testing::open_quoted(
                case.options.clone(),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                &pinned,
                &case.quote,
            )
            .await;
            assert!(matches!(cached, Err(PaidClientError::Client(_))));
            assert!(case.approvals.0.lock().unwrap().is_empty());
            let refused = executor(capped(&case.options, 0), false)
                .run(
                    &context,
                    &job,
                    &signer,
                    None,
                    stop_on(std::future::pending()),
                    Default::default(),
                    deliver(),
                )
                .await;
            assert!(matches!(
                refused,
                Err(ExecutionError::Paid(PaidClientError::TermsRefused(
                    hellas_channel::model::acceptance::TermsRefusal::Funding { .. }
                )))
            ));
            let completed = sealing_while(
                &mut case.devnet,
                PAID_JOB_SEAL_PERIOD,
                Box::pin(executor(case.options.clone(), false).run(
                    &context,
                    &job,
                    &signer,
                    None,
                    stop_on(std::future::pending()),
                    Default::default(),
                    deliver(),
                )),
            )
            .await
            .unwrap();
            reject_pins().await;
            assert_eq!(delivered.load(std::sync::atomic::Ordering::SeqCst), 1);
            // Nothing is sealed while settling: finality never arrives.
            let deadline = context.current() + Duration::from_secs(3);
            let replayed = executor(case.options.clone(), true)
                .run(
                    &context,
                    &job,
                    &signer,
                    Some(deadline),
                    stop_on(std::future::pending()),
                    Default::default(),
                    deliver(),
                )
                .await;
            assert!(matches!(
                replayed,
                Err(ExecutionError::Stopped(
                    hellas_sdk::execution::RequestStopped::Deadline
                ))
            ));
            assert!(context.current() < deadline + Duration::from_secs(1));
            assert_eq!(delivered.load(std::sync::atomic::Ordering::SeqCst), 2);
            let replay = execute(
                executor(case.options.clone(), false),
                &job,
                Default::default(),
            )
            .await
            .unwrap();
            assert_eq!(replay.work_id, completed.work_id);
            case.endpoint.close().await;
            case.provider.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

#[test]
fn numbered_requests_reuse_retained_policy_with_zero_funding_cap() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let job = job();
            let gate = Arc::new(RetryFunding::default());
            let mut denied = command(&case, capped(&case.options, CLIENT_FUNDING), 1);
            denied.funding.approval = Some(gate.clone());
            assert!(execute(denied, &job, Default::default()).await.is_err());
            assert!(case.approvals.0.lock().unwrap().is_empty());
            assert_eq!(gate.calls.load(SeqCst), 1);
            gate.allow.store(true, SeqCst);
            let mut setup = None;
            for n in 1..=2 {
                let mut buy = command(
                    &case,
                    capped(&case.options, if n == 1 { CLIENT_FUNDING } else { 0 }),
                    n,
                );
                buy.funding.approval = Some(gate.clone());
                let completed = sealing_while(
                    &mut case.devnet,
                    PAID_JOB_SEAL_PERIOD,
                    execute(buy, &job, Default::default()),
                )
                .await
                .unwrap();
                let result = completed.paid.unwrap();
                assert_eq!(*setup.get_or_insert(result.setup_id), result.setup_id);
                assert_eq!(result.price, PRICE);
                assert_eq!(gate.calls.load(SeqCst), 2);
                assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
            }
            assert!(
                execute(
                    command(&case, capped(&case.options, 0), 1),
                    &other_contract_job(),
                    Default::default()
                )
                .await
                .is_err()
            );
            case.provider.shutdown().await.unwrap();
            case.provider_content.close().await;
            let mut session = PaidWorkSession::open(
                capped(&case.options, 0),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionOpenMode::Job(&job),
                SessionFundingOptions::default(),
            )
            .await
            .unwrap();
            assert_eq!(Some(session.setup_id()), setup);
            assert_eq!(
                session
                    .with_state(|state| state.ledger(hellas_kernel::Side::A).credited_cumulative())
                    .await
                    .unwrap(),
                2 * PRICE
            );
            session.shutdown().await;
            case.endpoint.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

#[derive(Default)]
struct RetryFunding {
    allow: std::sync::atomic::AtomicBool,
    calls: std::sync::atomic::AtomicUsize,
}
impl hellas_sdk::paid_client::FundingApproval for RetryFunding {
    fn reservation(&self, _: hellas_kernel::NetworkId, _: iroh::EndpointId) -> [u8; 16] {
        [0x41; 16]
    }
    fn reserve(
        &self,
        _: [u8; 16],
        _: u64,
    ) -> futures::future::BoxFuture<'_, Result<(), PaidClientError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.allow.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(())
            } else {
                Err(PaidClientError::InvalidOptions("fixture budget denied"))
            }
        })
    }
    fn recover(
        &self,
        _: [u8; 16],
        _: u64,
    ) -> futures::future::BoxFuture<'_, Result<(), PaidClientError>> {
        Box::pin(async { Ok(()) })
    }
}
