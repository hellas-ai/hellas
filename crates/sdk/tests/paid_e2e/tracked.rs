use super::*;
use commonware_cryptography::{Hasher as _, Sha256};
use hellas_sdk::execution::{
    Acceptance, ExecutionAttempt, ExecutionError, ExecutionObservers, ExecutionResult,
    ExecutionSession, ExecutionTerms, Payment, Terminal,
};
use hellas_sdk::paid_client::{PaidClientError, SessionFundingOptions, SessionOpenMode};

#[test]
fn paid_public_boundaries_reject_another_chain_before_proposal() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            fund(&mut case).await;
            let job = job();
            let b_chain = &case.options.config.chain;
            let mut a_genesis = b_chain.genesis().clone();
            a_genesis.allocations[0].balance += 1;
            let a_genesis_json = serde_json::to_string(&a_genesis).unwrap();
            let mut a_trust = b_chain.trust().clone();
            a_trust.genesis_sha256 = hex::encode(Sha256::hash(&[a_genesis_json.as_bytes()]));
            let a_profile = hellas_chain::genesis::ChainProfile::custom(
                hellas_chain::genesis::CustomChainFile {
                    genesis_json: a_genesis_json,
                    trust: a_trust,
                    validators: b_chain.validators().to_vec(),
                },
            )
            .unwrap();
            let a_chain =
                hellas_chain::chain_dir::ChainDir::open(b_chain.home(), &a_profile).unwrap();
            assert_eq!(a_chain.network_id(), b_chain.network_id());
            assert_ne!(a_chain.state_key(), b_chain.state_key());
            let path = hellas_sdk::transact::PaidAttemptPath::new(
                &a_chain,
                case.options.provider,
                case.owner.principal(),
                job.digest(),
            );
            let mut session = PaidWorkSession::open(
                capped(&case.options, 0),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionOpenMode::Job(&job),
                SessionFundingOptions {
                    on_quote: None,
                    approval: None,
                },
            )
            .await
            .unwrap();
            let proposals_before = session
                .with_state(|state| state.proposal_nonce_high_water(hellas_kernel::Side::A))
                .await
                .unwrap();
            let approvals_before = case.approvals.0.lock().unwrap().len();
            let target = hellas_sdk::execution::ExecutionTarget {
                network: case.options.config.network(),
                provider: case.options.provider,
            };

            let recover_path = path.with_nonce([1; 16]);
            let mut recover_attempt =
                ExecutionAttempt::open_paid(&recover_path, job.input(), PRICE).unwrap();
            recover_attempt.bind_target(target).unwrap();
            let recover_marker = std::fs::read(recover_path.as_path()).unwrap();
            assert!(matches!(
                recover_attempt
                    .settle_paid(&case.options, case.owner.principal(), &client_settlement())
                    .await,
                Err(ExecutionError::Identity)
                    | Err(ExecutionError::Purchase(
                        hellas_sdk::transact::PurchaseError::Identity
                    ))
            ));
            assert_eq!(
                std::fs::read(recover_path.as_path()).unwrap(),
                recover_marker
            );
            assert!(matches!(
                ExecutionSession::Paid(&mut session)
                    .recover(&mut recover_attempt)
                    .await,
                Err(ExecutionError::Identity)
                    | Err(ExecutionError::Purchase(
                        hellas_sdk::transact::PurchaseError::Identity
                    ))
            ));
            assert_eq!(
                std::fs::read(recover_path.as_path()).unwrap(),
                recover_marker
            );

            let execute_path = path.with_nonce([2; 16]);
            let mut execute_attempt =
                ExecutionAttempt::open_paid(&execute_path, job.input(), PRICE).unwrap();
            execute_attempt.bind_target(target).unwrap();
            let execute_marker = std::fs::read(execute_path.as_path()).unwrap();
            let signer = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
            assert!(matches!(
                execute(
                    ExecutionSession::Paid(&mut session),
                    job.input().clone(),
                    ExecutionTerms::Paid { price: PRICE },
                    &signer,
                    ExecutionObservers::default(),
                    Some(&mut execute_attempt),
                )
                .await,
                Err(ExecutionError::Identity)
                    | Err(ExecutionError::Purchase(
                        hellas_sdk::transact::PurchaseError::Identity
                    ))
            ));
            assert_eq!(
                std::fs::read(execute_path.as_path()).unwrap(),
                execute_marker
            );

            assert_eq!(
                session
                    .with_state(|state| state.proposal_nonce_high_water(hellas_kernel::Side::A))
                    .await
                    .unwrap(),
                proposals_before
            );
            assert_eq!(case.approvals.0.lock().unwrap().len(), approvals_before);
            session.shutdown().await;
            case.endpoint.close().await;
            case.provider.shutdown().await.unwrap();
        })
    });
}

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

fn paid_path<S>(
    case: &PaidScenario<S>,
    job: &hellas_sdk::job::Job,
    label: &str,
) -> hellas_sdk::transact::PaidAttemptPath {
    let digest = Digest::hash(label.as_bytes());
    let nonce = digest.as_bytes()[..16].try_into().unwrap();
    hellas_sdk::transact::PaidAttemptPath::new(
        &case.options.config.chain,
        case.options.provider,
        case.owner.principal(),
        job.digest(),
    )
    .with_nonce(nonce)
}

#[test]
fn paid_attempt_reopens_after_input_is_purged() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let upstream = case.upstream.clone();
            fund(&mut case).await;
            let job = job();
            let job_root = case.root.path().join("caller-job");
            job.save(&job_root).await.unwrap();
            let identity_path = case.root.path().join("recovery.json");
            std::fs::write(
                &identity_path,
                serde_json::to_vec(&(job.digest(), job.input().tracking_digest(), job.price()))
                    .unwrap(),
            )
            .unwrap();
            let path = paid_path(&case, &job, "purged-input");
            let mut attempt = ExecutionAttempt::open_paid(&path, job.input(), PRICE).unwrap();
            let mut session = open_attempt(
                &mut attempt,
                job.input(),
                case.options.clone(),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                Default::default(),
            )
            .await
            .unwrap();
            let signer = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
            let (work, nonce) =
                accept_paused(&mut session, &mut attempt, &job, &signer, &upstream).await;
            session.shutdown().await;
            drop(session);
            drop(attempt);
            drop(job);
            std::fs::remove_dir_all(&job_root).unwrap();
            assert!(!job_root.exists());

            let (job, input, price): (Digest, Digest, u64) =
                serde_json::from_slice(&std::fs::read(&identity_path).unwrap()).unwrap();
            let missing = path.with_nonce([0xff; 16]);
            assert!(ExecutionAttempt::reopen_paid(&missing, job, input, price).is_err());
            assert!(!missing.as_path().exists());
            assert!(
                ExecutionAttempt::reopen_paid(&path, Digest::hash(b"other"), input, price).is_err()
            );
            assert!(ExecutionAttempt::reopen_paid(&path, job, input, price + 1).is_err());
            let mut attempt = ExecutionAttempt::reopen_paid(&path, job, input, price).unwrap();
            assert_eq!(attempt.inspect().unwrap().work, Some(work));
            let mut session = PaidWorkSession::open(
                capped(&case.options, 0),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionOpenMode::Retained,
                SessionFundingOptions {
                    on_quote: None,
                    approval: None,
                },
            )
            .await
            .unwrap();
            assert!(
                session
                    .with_state(|state| state.job_by_id(work).unwrap().prepared_input().is_empty())
                    .await
                    .unwrap()
            );
            let facts = ExecutionSession::Paid(&mut session)
                .recover(&mut attempt)
                .await
                .unwrap();
            assert_eq!(facts.work, Some(work));
            assert_eq!(facts.acceptance, Acceptance::Accepted);
            assert_eq!(facts.payment, Payment::Pending);
            assert!(!facts.result_available);
            assert_eq!(
                session
                    .with_state(|state| (
                        state.proposal_nonce_high_water(hellas_kernel::Side::A),
                        state.ledger(hellas_kernel::Side::A).credited_cumulative()
                    ))
                    .await
                    .unwrap(),
                (nonce, 0)
            );
            assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
            assert_eq!(upstream.calls("openai", "responses", BODY), 1);
            let setup_id = session.setup_id();
            session.shutdown().await;
            drop(session);
            sealing_while(
                &mut case.devnet,
                Duration::from_millis(100),
                hellas_sdk::paid_client::settle_channel(
                    &case.options,
                    setup_id,
                    case.owner.principal(),
                    &client_settlement(),
                ),
            )
            .await
            .unwrap();
            // Crash after closing but before recording the purchase outcome.
            drop(attempt);
            let mut attempt = ExecutionAttempt::reopen_paid(&path, job, input, price).unwrap();
            let facts = attempt
                .settle_paid(&case.options, case.owner.principal(), &client_settlement())
                .await
                .unwrap();
            assert_eq!(facts.work, Some(work));
            assert_eq!(facts.payment, Payment::Unpaid);
            assert!(!facts.result_available);
            assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
            assert_eq!(upstream.calls("openai", "responses", BODY), 1);
            drop(attempt);
            let mut attempt = ExecutionAttempt::reopen_paid(&path, job, input, price).unwrap();
            assert_eq!(
                attempt
                    .settle_paid(&case.options, case.owner.principal(), &client_settlement())
                    .await
                    .unwrap()
                    .payment,
                Payment::Unpaid
            );
            upstream
                .pause
                .store(false, std::sync::atomic::Ordering::SeqCst);
            upstream.release.notify_one();
            case.endpoint.close().await;
            case.provider.shutdown().await.unwrap();
            case.provider_content.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

#[test]
fn paid_output_survives_settlement_identity_failure_and_replays_offline() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            fund(&mut case).await;
            let job = job();
            let terms = ExecutionTerms::Paid { price: PRICE };
            let paid_path = paid_path(&case, &job, "retained-paid");
            let path = paid_path.as_path().to_path_buf();
            let mut attempt = ExecutionAttempt::open_paid(&paid_path, job.input(), PRICE).unwrap();
            let mut session = open_attempt(
                &mut attempt,
                job.input(),
                case.options.clone(),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                Default::default(),
            )
            .await
            .unwrap();
            let signer = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
            sealing_while(
                &mut case.devnet,
                PAID_JOB_SEAL_PERIOD,
                execute(
                    ExecutionSession::Paid(&mut session),
                    job.input().clone(),
                    terms,
                    &signer,
                    Default::default(),
                    Some(&mut attempt),
                ),
            )
            .await
            .unwrap();
            assert_eq!(attempt.inspect().unwrap().payment, Payment::Paid);
            let paid_marker = std::fs::read(&path).unwrap();
            let result = attempt.retained_paid_result().unwrap().unwrap();
            let output = result.output.content_id().unwrap();
            let channel = result.paid.unwrap().channel_id;
            let setup_id = result.paid.unwrap().setup_id;
            attempt.reported().unwrap();
            session.shutdown().await;
            drop(session);
            // An actual settlement error must not take already-paid output away.
            let wrong_delegate =
                hellas_kernel::Secp256k1Signer::from_secret_scalar([0x7d; 32]).unwrap();
            assert!(matches!(
                hellas_sdk::paid_client::settle_channel(
                    &case.options,
                    setup_id,
                    case.owner.principal(),
                    &wrong_delegate,
                )
                .await,
                Err(PaidClientError::InputMismatch("settlement client identity"))
            ));
            drop(attempt);
            case.endpoint.close().await;
            let approvals = case.approvals.0.lock().unwrap().len();
            let mut attempt =
                ExecutionAttempt::open_existing_paid(&paid_path, job.input(), PRICE).unwrap();
            let replay = attempt.retained_paid_result().unwrap().unwrap();
            assert_eq!(replay.output.content_id().unwrap(), output);
            let paid = replay.paid.unwrap();
            assert_eq!((paid.channel_id, paid.setup_id), (channel, setup_id));
            attempt.reported().unwrap();
            assert_eq!(case.approvals.0.lock().unwrap().len(), approvals);
            let result_path = path
                .parent()
                .unwrap()
                .join(".hellas-execution")
                .join(format!(
                    "{}.result",
                    hex::encode(
                        Digest::hash(path.file_name().unwrap().as_encoded_bytes()).as_bytes()
                    ),
                ));
            let interrupted = result_path.with_file_name(format!(
                ".{}.interrupted.writing",
                result_path.file_name().unwrap().to_str().unwrap()
            ));
            std::fs::write(&interrupted, b"partial private output").unwrap();
            let other_result = result_path.with_file_name("another-attempt.result");
            std::fs::write(&other_result, b"another attempt's output").unwrap();
            let identity = (job.digest(), job.input().tracking_digest(), job.price());
            drop(job);
            attempt.purge_result().unwrap();
            attempt.purge_result().unwrap();
            assert!(!result_path.exists());
            assert!(!interrupted.exists());
            assert!(other_result.exists());
            assert_eq!(std::fs::read(&path).unwrap(), paid_marker);
            drop(attempt);
            let attempt =
                ExecutionAttempt::reopen_paid(&paid_path, identity.0, identity.1, identity.2)
                    .unwrap();
            let facts = attempt.inspect().unwrap();
            assert_eq!(facts.payment, Payment::Paid);
            assert!(facts.reported);
            assert!(!facts.result_available);
            assert!(matches!(
                attempt.retained_paid_result(),
                Err(ExecutionError::ResultUnavailable)
            ));
            drop(attempt);
            // A crash can leave a paid marker and output without a completion receipt.
            std::fs::remove_file(result_path.with_extension("receipt")).unwrap();
            std::fs::write(&result_path, b"orphan private output").unwrap();
            std::fs::write(&path, paid_marker).unwrap();
            let mut attempt =
                ExecutionAttempt::reopen_paid(&paid_path, identity.0, identity.1, identity.2)
                    .unwrap();
            attempt.purge_result().unwrap();
            assert!(!result_path.exists());
            let facts = attempt.inspect().unwrap();
            assert_eq!(facts.payment, Payment::Paid);
            assert!(!facts.reported);
            assert!(matches!(
                attempt.retained_paid_result(),
                Err(ExecutionError::ResultUnavailable)
            ));
            assert_eq!(case.approvals.0.lock().unwrap().len(), approvals);
            case.provider.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

// Establish fixture funding separately from the tracked attempts under test.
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

/// The command lifecycle through the paid backend: an attempt that fails
/// before spending stays unbound and the same attempt then succeeds; a
/// rerun delivers the retained result without proposing again; and a
/// settlement that cannot finalize still ends at the command deadline,
/// after delivery and its report.
#[test]
fn executor_retries_unspent_attempts_replays_and_bounds_settlement() {
    use hellas_sdk::execution::{Executor, stop_on};
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let job = job();
            let path = paid_path(&case, &job, "executor");
            let signer = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
            let delivered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let executor = |attempt, options, settle| Executor {
                backend: hellas_sdk::Backend::paid(
                    None,
                    options,
                    case.endpoint.clone(),
                    client_settlement(),
                    case.owner.clone(),
                ),
                funding: SessionFundingOptions {
                    on_quote: None,
                    approval: None,
                },
                attempt: Some(attempt),
                settle,
            };
            let deliver = || -> hellas_sdk::execution::Delivery<'static> {
                let delivered = delivered.clone();
                Box::new(move |_| {
                    delivered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Box::pin(std::future::ready(Ok(())))
                })
            };
            let context = hellas_channel::test_support::context();
            let attempt = ExecutionAttempt::open_paid(&path, job.input(), PRICE).unwrap();
            let pinned = job
                .clone()
                .with_requirements(job.assurance(), None, Some(vec![[0xab; 32].into()]))
                .unwrap();
            let reject_pins = async |attempt| {
                let result = executor(attempt, case.options.clone(), false)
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
            reject_pins(attempt).await;
            // A quote obtained under looser requirements cannot authorize funding.
            let cached = hellas_sdk::execution::open_paid_session(
                case.options.clone(),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionFundingOptions::default(),
                hellas_sdk::execution::PaidOpen::Job(&pinned, Some(&case.quote)),
                None,
            )
            .await;
            assert!(matches!(
                cached,
                Err(ExecutionError::Paid(PaidClientError::Client(_)))
            ));
            assert!(case.approvals.0.lock().unwrap().is_empty());
            let attempt = ExecutionAttempt::open_existing_paid(&path, job.input(), PRICE).unwrap();
            let refused = executor(attempt, capped(&case.options, 0), false)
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
            let attempt = ExecutionAttempt::open_existing_paid(&path, job.input(), PRICE).unwrap();
            assert!(!attempt.inspect().unwrap().target_bound);
            let completed = sealing_while(
                &mut case.devnet,
                PAID_JOB_SEAL_PERIOD,
                Box::pin(executor(attempt, case.options.clone(), false).run(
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
            assert!(completed.live.is_some());
            let attempt = ExecutionAttempt::open_existing_paid(&path, job.input(), PRICE).unwrap();
            assert_eq!(attempt.inspect().unwrap().payment, Payment::Paid);
            assert!(attempt.inspect().unwrap().reported);
            reject_pins(attempt).await;
            // Another job on this provider cannot be answered with these bytes.
            let mut input = job.input().clone();
            let hellas_sdk::job::JobInput::Fetch { request, .. } = &mut input else {
                panic!("a Fetch job");
            };
            *request = String::from_utf8(BODY.to_vec())
                .unwrap()
                .replace("4096", "4095")
                .into();
            for (price, input) in [(PRICE, input), (PRICE + 1, job.input().clone())] {
                let other = hellas_sdk::job::Job::from_input(price, input).unwrap();
                let attempt =
                    ExecutionAttempt::open_existing_paid(&path, job.input(), PRICE).unwrap();
                let result = executor(attempt, case.options.clone(), false)
                    .run(
                        &context,
                        &other,
                        &signer,
                        None,
                        stop_on(std::future::pending()),
                        Default::default(),
                        deliver(),
                    )
                    .await;
                assert!(matches!(result, Err(ExecutionError::Identity)));
            }
            assert_eq!(delivered.load(std::sync::atomic::Ordering::SeqCst), 1);
            let attempt = ExecutionAttempt::open_existing_paid(&path, job.input(), PRICE).unwrap();
            // Nothing is sealed while settling: finality never arrives.
            let deadline = context.current() + Duration::from_secs(3);
            let replayed = executor(attempt, case.options.clone(), true)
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
            let attempt = ExecutionAttempt::open_existing_paid(&path, job.input(), PRICE).unwrap();
            assert_eq!(attempt.inspect().unwrap().work, Some(completed.work_id));
            case.endpoint.close().await;
            case.provider.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

#[test]
fn tracked_attempts_reuse_retained_policy_with_zero_funding_cap() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let job = job();
            let terms = ExecutionTerms::Paid { price: PRICE };
            let gate = Arc::new(RetryFunding::default());
            let mut mismatch = ExecutionAttempt::open_paid(
                &paid_path(&case, &job, "target-mismatch"),
                job.input(),
                PRICE,
            )
            .unwrap();
            mismatch
                .bind_target(hellas_sdk::execution::ExecutionTarget {
                    network: case.options.config.network(),
                    provider: case.options.provider,
                })
                .unwrap();
            let mut elsewhere = case.options.clone();
            elsewhere.provider.node = iroh::SecretKey::from_bytes(&[0x77; 32]).public();
            assert!(matches!(
                open_attempt(
                    &mut mismatch,
                    job.input(),
                    capped(&elsewhere, CLIENT_FUNDING),
                    case.endpoint.clone(),
                    client_settlement(),
                    case.owner.clone(),
                    SessionFundingOptions {
                        on_quote: None,
                        approval: Some(gate.clone())
                    }
                )
                .await,
                Err(ExecutionError::Identity)
            ));
            assert_eq!(gate.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
            drop(mismatch);
            let unfunded_path = paid_path(&case, &job, "unfunded");
            let mut unfunded =
                ExecutionAttempt::open_paid(&unfunded_path, job.input(), PRICE).unwrap();
            assert!(matches!(
                open_attempt(
                    &mut unfunded,
                    job.input(),
                    capped(&case.options, 0),
                    case.endpoint.clone(),
                    client_settlement(),
                    case.owner.clone(),
                    SessionFundingOptions {
                        on_quote: None,
                        approval: None
                    },
                )
                .await,
                Err(ExecutionError::Paid(PaidClientError::TermsRefused(
                    hellas_channel::model::acceptance::TermsRefusal::Funding { .. }
                )))
            ));
            assert!(case.approvals.0.lock().unwrap().is_empty());
            assert!(!unfunded.inspect().unwrap().target_bound);
            assert!(
                open_attempt(
                    &mut unfunded,
                    job.input(),
                    capped(&case.options, CLIENT_FUNDING),
                    case.endpoint.clone(),
                    client_settlement(),
                    case.owner.clone(),
                    SessionFundingOptions {
                        on_quote: None,
                        approval: Some(gate.clone())
                    }
                )
                .await
                .is_err()
            );
            assert!(!unfunded.inspect().unwrap().target_bound);
            assert!(case.approvals.0.lock().unwrap().is_empty());
            assert_eq!(gate.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            gate.allow.store(true, std::sync::atomic::Ordering::SeqCst);
            drop(unfunded);
            // Correcting a non-spending preflight failure on this same marker
            // can still open a fresh funded channel, including after restart.
            let mut unfunded =
                ExecutionAttempt::open_existing_paid(&unfunded_path, job.input(), PRICE).unwrap();
            let mut funded = sealing_while(
                &mut case.devnet,
                Duration::from_millis(100),
                open_attempt(
                    &mut unfunded,
                    job.input(),
                    capped(&case.options, CLIENT_FUNDING),
                    case.endpoint.clone(),
                    client_settlement(),
                    case.owner.clone(),
                    SessionFundingOptions {
                        on_quote: None,
                        approval: Some(gate.clone()),
                    },
                ),
            )
            .await
            .unwrap();
            assert!(unfunded.inspect().unwrap().target_bound);
            assert_eq!(gate.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
            funded.shutdown().await;
            drop(funded);
            drop(unfunded);
            let signer = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
            let mut setup_id = None;
            for n in 0..2 {
                let attempt_path = paid_path(&case, &job, &format!("tracked-{n}"));
                let lost_attempt_path = paid_path(&case, &job, &format!("terminal-prefix-{n}"));
                let lost_path = lost_attempt_path.as_path().to_path_buf();
                let marker_path = attempt_path.as_path().to_path_buf();
                let prefix_path = lost_path.clone();
                let mut attempt =
                    ExecutionAttempt::open_paid(&attempt_path, job.input(), PRICE).unwrap();
                let mut session = open_attempt(
                    &mut attempt,
                    job.input(),
                    capped(&case.options, if n == 0 { CLIENT_FUNDING } else { 0 }),
                    case.endpoint.clone(),
                    client_settlement(),
                    case.owner.clone(),
                    SessionFundingOptions {
                        on_quote: None,
                        approval: None,
                    },
                )
                .await
                .unwrap();
                assert_eq!(
                    *setup_id.get_or_insert(session.setup_id()),
                    session.setup_id()
                );
                let Some(ExecutionResult::Paid(result)) = execute(
                    ExecutionSession::Paid(&mut session),
                    job.input().clone(),
                    terms,
                    &signer,
                    ExecutionObservers {
                        accepted: Some(Arc::new(move |_| {
                            // Save the caller's interrupted acceptance prefix;
                            // channel processing then continues to a paid terminal.
                            let prefix: serde_json::Value =
                                serde_json::from_slice(&std::fs::read(&marker_path).unwrap())
                                    .unwrap();
                            write_marker(&prefix_path, &prefix);
                        })),
                        ..Default::default()
                    },
                    Some(&mut attempt),
                )
                .await
                .unwrap()
                .live
                else {
                    panic!("paid result");
                };
                assert_eq!(result.credited_cumulative, PRICE * (n + 1));
                assert_eq!(attempt.inspect().unwrap().payment, Payment::Paid);
                assert!(
                    session
                        .with_state(|state| state.terminal_by_id(result.work_id).is_some())
                        .await
                        .unwrap()
                );
                let mut lost =
                    ExecutionAttempt::open_existing_paid(&lost_attempt_path, job.input(), PRICE)
                        .unwrap();
                let facts = ExecutionSession::Paid(&mut session)
                    .recover(&mut lost)
                    .await
                    .unwrap();
                assert_eq!(facts.work, Some(result.work_id));
                assert_eq!(facts.payment, Payment::Paid);
                assert!(!facts.result_available);
                let recovered = std::fs::read(&lost_path).unwrap();
                assert_eq!(
                    ExecutionSession::Paid(&mut session)
                        .recover(&mut lost)
                        .await
                        .unwrap()
                        .payment,
                    Payment::Paid
                );
                assert_eq!(std::fs::read(&lost_path).unwrap(), recovered);
                assert_eq!(
                    session
                        .with_state(|state| state
                            .ledger(hellas_kernel::Side::A)
                            .credited_cumulative())
                        .await
                        .unwrap(),
                    PRICE * (n + 1)
                );
                assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
                session.shutdown().await;
            }
            // Selection must validate the job against this channel's signed policy.
            let wrong = other_contract_job();
            let mut attempt = ExecutionAttempt::open_paid(
                &paid_path(&case, &wrong, "wrong-policy"),
                wrong.input(),
                PRICE,
            )
            .unwrap();
            assert!(
                open_attempt(
                    &mut attempt,
                    wrong.input(),
                    capped(&case.options, 0),
                    case.endpoint.clone(),
                    client_settlement(),
                    case.owner.clone(),
                    SessionFundingOptions {
                        on_quote: None,
                        approval: None
                    },
                )
                .await
                .is_err()
            );
            assert!(!attempt.inspect().unwrap().target_bound);
            drop(attempt);
            // Retained selection does not require a fresh quote from the provider.
            let offline_path = paid_path(&case, &job, "provider-offline");
            case.provider.shutdown().await.unwrap();
            case.provider_content.close().await;
            let mut attempt =
                ExecutionAttempt::open_paid(&offline_path, job.input(), PRICE).unwrap();
            let mut session = open_attempt(
                &mut attempt,
                job.input(),
                capped(&case.options, 0),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionFundingOptions {
                    on_quote: None,
                    approval: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(Some(session.setup_id()), setup_id);
            assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
            session.shutdown().await;
            case.endpoint.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

#[test]
fn tracked_recovery_requires_attempt_and_request_bindings() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let upstream = case.upstream.clone();
            fund(&mut case).await;
            let job = job();
            let terms = ExecutionTerms::Paid { price: PRICE };
            let interrupted_path = paid_path(&case, &job, "interrupted");
            let path = interrupted_path.as_path().to_path_buf();
            let mut attempt =
                ExecutionAttempt::open_paid(&interrupted_path, job.input(), PRICE).unwrap();
            let mut session = open_attempt(
                &mut attempt,
                job.input(),
                case.options.clone(),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionFundingOptions::default(),
            )
            .await
            .unwrap();
            let signer = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
            let (work, nonce) =
                accept_paused(&mut session, &mut attempt, &job, &signer, &upstream).await;
            let prefix: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert!(prefix["proposal"]["outcome"].is_null());
            assert!(prefix["proposal"]["request_commitment"].is_array());
            assert!(prefix["attempt_nonce"].is_array());
            assert_missing_bindings_refused(&case, &prefix);
            // While input bytes are present, a different caller job must not attach
            // to this acceptance even if its marker names this channel and nonce.
            let other = hellas_sdk::job::Job::fetch(
                shared_http_target(),
                PRICE,
                hellas_rpc::FetchContract::http().unwrap(),
                "openai".into(),
                "responses".into(),
                String::from_utf8_lossy(BODY)
                    .replace(":4096}", ":4095}")
                    .into_bytes(),
                Assurance::ProducerSigned,
            )
            .unwrap();
            let mut wrong_job = prefix.clone();
            wrong_job["job"] = serde_json::json!(other.digest().as_bytes());
            let wrong_paid_path = paid_path(&case, &other, "wrong-job");
            let wrong_path = wrong_paid_path.as_path().to_path_buf();
            write_marker(&wrong_path, &wrong_job);
            let mut wrong_attempt =
                ExecutionAttempt::open_existing_paid(&wrong_paid_path, other.input(), PRICE)
                    .unwrap();
            assert!(
                ExecutionSession::Paid(&mut session)
                    .recover(&mut wrong_attempt)
                    .await
                    .is_err()
            );
            drop(wrong_attempt);
            session.shutdown().await;
            drop(session);
            drop(attempt);
            // The durable prefix retains the original nonce, request commitment
            // and signed acceptance identity without an outcome.
            write_marker(&path, &prefix);
            let mut attempt =
                ExecutionAttempt::open_existing_paid(&interrupted_path, job.input(), PRICE)
                    .unwrap();
            let mut session = open_attempt(
                &mut attempt,
                job.input(),
                capped(&case.options, 0),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionFundingOptions {
                    on_quote: None,
                    approval: None,
                },
            )
            .await
            .unwrap();
            assert!(
                session
                    .with_state(|state| state.job_by_id(work).unwrap().prepared_input().is_empty())
                    .await
                    .unwrap(),
                "this restart exercises metadata-only replay"
            );
            for field in [
                "channel",
                "setup_id",
                "network",
                "provider",
                "nonce",
                "request_commitment",
                "accepted",
            ] {
                let mut wrong = prefix.clone();
                match field {
                    "channel" | "setup_id" | "request_commitment" => {
                        wrong["proposal"][field] = serde_json::to_value([0x55u8; 32]).unwrap()
                    }
                    "nonce" => wrong["proposal"][field] = serde_json::json!(nonce + 1),
                    "accepted" => {
                        wrong["proposal"][field]["work"] =
                            serde_json::to_value([0x55u8; 32]).unwrap()
                    }
                    "network" => wrong["target"][field] = serde_json::json!("wrong-network"),
                    "provider" => {
                        let mut provider = case.options.provider;
                        provider.node = iroh::SecretKey::from_bytes(&[0x77; 32]).public();
                        wrong["target"][field] = serde_json::to_value(provider).unwrap();
                    }
                    _ => unreachable!(),
                }
                let wrong_paid_path = paid_path(&case, &job, &format!("wrong-{field}"));
                let wrong_path = wrong_paid_path.as_path().to_path_buf();
                write_marker(&wrong_path, &wrong);
                let mut wrong_attempt =
                    ExecutionAttempt::open_existing_paid(&wrong_paid_path, job.input(), PRICE)
                        .unwrap();
                assert!(
                    ExecutionSession::Paid(&mut session)
                        .recover(&mut wrong_attempt)
                        .await
                        .is_err(),
                    "{field}"
                );
            }
            let pending_paid_path = paid_path(&case, &job, "no-proof");
            let pending_path = pending_paid_path.as_path().to_path_buf();
            let mut pending = prefix.clone();
            pending["proposal"]["nonce"] = serde_json::json!(nonce + 1);
            pending["proposal"]
                .as_object_mut()
                .unwrap()
                .remove("accepted");
            write_marker(&pending_path, &pending);
            let mut pending_attempt =
                ExecutionAttempt::open_existing_paid(&pending_paid_path, job.input(), PRICE)
                    .unwrap();
            assert_pending(&mut session, &mut pending_attempt, &job, &signer).await;
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&std::fs::read(&pending_path).unwrap())
                    .unwrap(),
                pending
            );
            drop(pending_attempt);
            let facts = ExecutionSession::Paid(&mut session)
                .recover(&mut attempt)
                .await
                .unwrap();
            assert_eq!(facts.work, Some(work));
            assert_eq!(facts.acceptance, Acceptance::Accepted);
            assert_eq!(facts.terminal, Terminal::Unknown);
            assert_eq!(facts.payment, Payment::Pending);
            assert!(!facts.result_available);
            assert!(matches!(
                execute(
                    ExecutionSession::Paid(&mut session),
                    job.input().clone(),
                    terms,
                    &signer,
                    Default::default(),
                    Some(&mut attempt),
                )
                .await,
                Err(ExecutionError::RecoveryRequired)
            ));
            let saved: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(saved, prefix);
            assert_eq!(
                session
                    .with_state(|state| (
                        state.proposal_nonce_high_water(hellas_kernel::Side::A),
                        state.ledger(hellas_kernel::Side::A).credited_cumulative()
                    ))
                    .await
                    .unwrap(),
                (nonce, 0)
            );
            assert_eq!(upstream.calls("openai", "responses", BODY), 1);
            assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
            let setup_id = session.setup_id();
            session.shutdown().await;
            drop(session);
            drop(attempt);
            // A client signature alone does not establish provider acceptance.
            let (unsigned, request_commitment) =
                record_unsigned_proposal(&case, &job, &signer, setup_id, nonce + 1).await;
            pending["proposal"]["request_commitment"] =
                serde_json::json!(request_commitment.as_bytes());
            let unsigned_paid_path = paid_path(&case, &job, "unsigned");
            let unsigned_path = unsigned_paid_path.as_path().to_path_buf();
            write_marker(&unsigned_path, &pending);
            let mut attempt =
                ExecutionAttempt::open_existing_paid(&unsigned_paid_path, job.input(), PRICE)
                    .unwrap();
            let mut session = open_attempt(
                &mut attempt,
                job.input(),
                capped(&case.options, 0),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionFundingOptions {
                    on_quote: None,
                    approval: None,
                },
            )
            .await
            .unwrap();
            assert!(
                session
                    .with_state(|state| state
                        .job_by_id(unsigned)
                        .unwrap()
                        .provider_signature()
                        .is_none())
                    .await
                    .unwrap()
            );
            assert_pending(&mut session, &mut attempt, &job, &signer).await;
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(
                    &std::fs::read(&unsigned_path).unwrap()
                )
                .unwrap(),
                pending
            );
            assert_eq!(
                session
                    .with_state(|state| (
                        state.proposal_nonce_high_water(hellas_kernel::Side::A),
                        state.ledger(hellas_kernel::Side::A).credited_cumulative()
                    ))
                    .await
                    .unwrap(),
                (nonce + 1, 0)
            );
            assert_eq!(upstream.calls("openai", "responses", BODY), 1);
            assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
            upstream
                .pause
                .store(false, std::sync::atomic::Ordering::SeqCst);
            upstream.release.notify_one();
            session.shutdown().await;
            case.endpoint.close().await;
            case.provider.shutdown().await.unwrap();
            case.provider_content.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}

fn write_marker(path: &std::path::Path, record: &serde_json::Value) {
    hellas_private::write_atomically(path, ".writing", &serde_json::to_vec(record).unwrap())
        .unwrap();
}

async fn assert_pending(
    session: &mut PaidWorkSession,
    attempt: &mut ExecutionAttempt,
    job: &hellas_sdk::job::Job,
    signer: &ProducerSigningKey,
) {
    let facts = ExecutionSession::Paid(session)
        .recover(attempt)
        .await
        .unwrap();
    assert_eq!(facts.work, None);
    assert_eq!(facts.acceptance, Acceptance::Unknown);
    assert_eq!(facts.terminal, Terminal::Unknown);
    assert_eq!(facts.payment, Payment::Pending);
    assert!(!facts.result_available);
    assert!(matches!(
        execute(
            ExecutionSession::Paid(session),
            job.input().clone(),
            ExecutionTerms::Paid { price: PRICE },
            signer,
            Default::default(),
            Some(attempt),
        )
        .await,
        Err(ExecutionError::RecoveryRequired)
    ));
}

async fn record_unsigned_proposal(
    case: &PaidScenario<()>,
    job: &hellas_sdk::job::Job,
    signer: &ProducerSigningKey,
    setup_id: hellas_channel::model::bundle::SetupId,
    nonce: u64,
) -> (Digest, Digest) {
    use hellas_channel::work_store::{ChannelRecord, ChannelStore, SetupStore};
    let verifier = hellas_kernel::Secp256k1Verifier::new();
    let setup = SetupStore::open_existing(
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
    let mut channel = ChannelStore::open_existing(
        &case.options.journal_root(),
        descriptor.channel().clone(),
        hellas_kernel::Side::A,
        origin,
        case.options.content.clone(),
        &verifier,
    )
    .await
    .unwrap();
    let input = job
        .prepare(
            signer,
            job.purchase_nonce(descriptor.channel().id(), nonce),
            hellas_auth::PublicKey::Secp256k1(
                descriptor
                    .channel()
                    .signer(hellas_kernel::Side::B)
                    .to_bytes(),
            ),
            descriptor.invocation_policy(),
        )
        .unwrap();
    let (height, payload) = channel.state().cursor();
    let authorization = hellas_channel::job::propose(
        descriptor.channel(),
        hellas_kernel::Side::B,
        descriptor.invocation_policy(),
        descriptor.fixed_price(),
        &input,
        nonce,
        hellas_kernel::WorkAnchor {
            height: hellas_kernel::BlockHeight::new(height),
            payload: hellas_kernel::PayloadHash::from_bytes(payload),
        },
    )
    .unwrap();
    let work = hellas_channel::model::work::work_id(descriptor.channel(), &authorization);
    channel
        .commit(
            ChannelRecord::JobProposed {
                selection: None,
                authorization,
                client_signature: client_settlement().sign(
                    descriptor
                        .channel()
                        .job_consent(work, hellas_kernel::Side::A),
                ),
                prepared_input: input.canonical_bytes().unwrap().into(),

                retained_tree: None,
            },
            &verifier,
        )
        .await
        .unwrap();
    (work, authorization.request_commitment)
}

async fn accept_paused(
    session: &mut PaidWorkSession,
    attempt: &mut ExecutionAttempt,
    job: &hellas_sdk::job::Job,
    signer: &ProducerSigningKey,
    upstream: &PausedFetch,
) -> (Digest, u64) {
    upstream
        .pause
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let accepted = Arc::new(tokio::sync::Notify::new());
    let signal = accepted.clone();
    {
        let running = execute(
            ExecutionSession::Paid(session),
            job.input().clone(),
            ExecutionTerms::Paid { price: PRICE },
            signer,
            ExecutionObservers {
                accepted: Some(Arc::new(move |_| signal.notify_one())),
                ..Default::default()
            },
            Some(attempt),
        );
        tokio::pin!(running);
        tokio::select! {
            result = &mut running => panic!("request ended before interruption: {:?}", result.err()),
            () = async { accepted.notified().await; upstream.started.notified().await; } => {},
        }
    }
    session
        .with_state(|state| {
            let job = state.jobs().next().unwrap();
            assert!(job.provider_signature().is_some());
            assert!(!job.prepared_input().is_empty());
            assert_eq!(
                state.ledger(hellas_kernel::Side::A).credited_cumulative(),
                0
            );
            (job.work_id(), job.authorization().proposal_nonce)
        })
        .await
        .unwrap()
}

/// Identical jobs are the hard case: only the attempt binding differs, so
/// recovery that matched on the job input alone would wrongly attach.
#[test]
fn tracked_recovery_rejects_identical_jobs_at_a_reused_unproposed_nonce() {
    run(reused_nonce_scenario);
}

fn reused_nonce_scenario(
    runtime: commonware_runtime::tokio::Context,
) -> impl std::future::Future<Output = ()> {
    Box::pin(async move {
        let mut case = paid_fixture(runtime).await;
        let upstream = case.upstream.clone();
        fund(&mut case).await;
        let first = job();
        let terms = ExecutionTerms::Paid { price: PRICE };
        let first_paid_path = paid_path(&case, &first, "before-proposal");
        let first_path = first_paid_path.as_path().to_path_buf();
        let mut first_attempt =
            ExecutionAttempt::open_paid(&first_paid_path, first.input(), PRICE).unwrap();
        let mut session = open_attempt(
            &mut first_attempt,
            first.input(),
            capped(&case.options, 0),
            case.endpoint.clone(),
            client_settlement(),
            case.owner.clone(),
            SessionFundingOptions {
                on_quote: None,
                approval: None,
            },
        )
        .await
        .unwrap();
        // Suspending readiness stops public execution after its durable nonce
        // intent but before JobProposed: the pre-proposal crash prefix.
        session.shutdown().await;
        let signer = ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap();
        assert!(
            execute(
                ExecutionSession::Paid(&mut session),
                first.input().clone(),
                terms,
                &signer,
                Default::default(),
                Some(&mut first_attempt)
            )
            .await
            .is_err()
        );
        let first_record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&first_path).unwrap()).unwrap();
        assert_eq!(first_record["proposal"]["nonce"], 1);
        assert!(first_record["proposal"]["outcome"].is_null());
        assert_eq!(
            session
                .with_state(|state| (
                    state.proposal_nonce_high_water(hellas_kernel::Side::A),
                    state.jobs().len()
                ))
                .await
                .unwrap(),
            (0, 0)
        );
        drop(session);
        drop(first_attempt);
        // A deliberate later attempt uses the still-free channel nonce.
        let second = job();
        let second_paid_path = paid_path(&case, &second, "later-attempt");
        let mut second_attempt =
            ExecutionAttempt::open_paid(&second_paid_path, second.input(), PRICE).unwrap();
        let mut session = open_attempt(
            &mut second_attempt,
            second.input(),
            capped(&case.options, 0),
            case.endpoint.clone(),
            client_settlement(),
            case.owner.clone(),
            SessionFundingOptions {
                on_quote: None,
                approval: None,
            },
        )
        .await
        .unwrap();
        let (work, nonce) = accept_paused(
            &mut session,
            &mut second_attempt,
            &second,
            &signer,
            &upstream,
        )
        .await;
        assert_eq!(nonce, 1);
        let second_record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(second_paid_path.as_path()).unwrap()).unwrap();
        assert_ne!(
            first_record["attempt_nonce"],
            second_record["attempt_nonce"]
        );
        assert_ne!(
            first_record["proposal"]["request_commitment"],
            second_record["proposal"]["request_commitment"]
        );
        session.shutdown().await;
        drop(session);
        drop(second_attempt);
        let mut first_attempt =
            ExecutionAttempt::open_existing_paid(&first_paid_path, first.input(), PRICE).unwrap();
        let mut session = open_attempt(
            &mut first_attempt,
            first.input(),
            capped(&case.options, 0),
            case.endpoint.clone(),
            client_settlement(),
            case.owner.clone(),
            SessionFundingOptions {
                on_quote: None,
                approval: None,
            },
        )
        .await
        .unwrap();
        assert!(
            session
                .with_state(|state| state.job_by_id(work).unwrap().prepared_input().is_empty())
                .await
                .unwrap()
        );
        assert!(
            ExecutionSession::Paid(&mut session)
                .recover(&mut first_attempt)
                .await
                .is_err(),
            "another attempt's signed acceptance must not attach to the abandoned nonce intent"
        );
        assert_eq!(first_attempt.inspect().unwrap().work, None);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&first_path).unwrap())
                .unwrap(),
            first_record
        );
        assert_eq!(
            session
                .with_state(|state| (
                    state.proposal_nonce_high_water(hellas_kernel::Side::A),
                    state.ledger(hellas_kernel::Side::A).credited_cumulative()
                ))
                .await
                .unwrap(),
            (1, 0)
        );
        assert_eq!(upstream.calls("openai", "responses", BODY), 1);
        assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
        upstream
            .pause
            .store(false, std::sync::atomic::Ordering::SeqCst);
        upstream.release.notify_one();
        session.shutdown().await;
        case.endpoint.close().await;
        case.provider.shutdown().await.unwrap();
        case.provider_content.close().await;
        case.relays.shutdown().await;
        case.devnet.shutdown().await;
    })
}

fn assert_missing_bindings_refused(case: &PaidScenario<()>, prefix: &serde_json::Value) {
    let job = job();
    for field in ["attempt_nonce", "request_commitment"] {
        let mut record = prefix.clone();
        if field == "attempt_nonce" {
            record.as_object_mut().unwrap().remove(field);
        } else {
            record["proposal"].as_object_mut().unwrap().remove(field);
        }
        let paid_path = paid_path(case, &job, &format!("missing-{field}"));
        let path = paid_path.as_path();
        write_marker(path, &record);
        let before = std::fs::read(path).unwrap();
        assert!(matches!(
            ExecutionAttempt::open_existing_paid(&paid_path, job.input(), PRICE),
            Err(ExecutionError::Purchase(
                hellas_sdk::transact::PurchaseError::Json(_)
            ))
        ));
        assert_eq!(std::fs::read(path).unwrap(), before);
    }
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
