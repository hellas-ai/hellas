use super::*;
use hellas_sdk::engine::{
    Acceptance, ExecutionAttempt, ExecutionError, ExecutionObservers, ExecutionResult,
    ExecutionTerms, Payment, Session, Terminal,
};
use hellas_sdk::paid_client::{PaidClientError, SessionOpenMode};

#[expect(
    clippy::result_large_err,
    reason = "tests match the SDK's own error type"
)]
fn execute_tracked<'a>(
    session: &'a mut PaidWorkSession,
    attempt: &'a mut ExecutionAttempt,
    job: &Job,
    signer: &'a ProducerSigningKey,
) -> impl Future<Output = Result<engine::Completed, ExecutionError>> + use<'a> {
    execute(
        Session::Paid(session),
        job.input().clone(),
        ExecutionTerms::Paid { price: PRICE },
        signer,
        Default::default(),
        Some(attempt),
    )
}

#[test]
fn paid_public_boundaries_reject_another_chain_before_proposal() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            super::settlement_recovery::leave_funded_channel(&mut case).await;
            let job = job();
            let a_chain = alternate_chain(&case.options.config.chain);
            let path = engine::Stored::paid(
                &a_chain,
                case.options.provider,
                case.owner.principal(),
                &job,
                [1; 16],
            );
            let mut session = open_session(
                &capped(&case.options, 0),
                &case.endpoint,
                case.owner.clone(),
                SessionOpenMode::Job(&job),
            )
            .await
            .unwrap();
            let proposals_before = session
                .with_state(|state| state.proposal_nonce_high_water(hellas_kernel::Side::A))
                .await
                .unwrap();
            let approvals_before = case.approvals.0.lock().unwrap().len();
            let target = engine::ExecutionTarget {
                network: case.options.config.network(),
                provider: case.options.provider,
            };

            let recover_path = path.clone();
            let mut recover_attempt = recover_path.open().await.unwrap();
            recover_attempt.bind_target(target).await.unwrap();
            let recover_marker = recover_path.record().await;
            assert!(matches!(
                Session::Paid(&mut session)
                    .recover(&mut recover_attempt)
                    .await,
                Err(ExecutionError::Identity)
                    | Err(ExecutionError::Purchase(engine::PurchaseError::Identity))
            ));
            assert_eq!(recover_path.record().await, recover_marker);

            let execute_path = path.with_id([2; 16]);
            let mut execute_attempt = execute_path.open().await.unwrap();
            execute_attempt.bind_target(target).await.unwrap();
            let execute_marker = execute_path.record().await;
            let signer = client_producer();
            assert!(matches!(
                execute_tracked(&mut session, &mut execute_attempt, &job, &signer).await,
                Err(ExecutionError::Identity)
                    | Err(ExecutionError::Purchase(engine::PurchaseError::Identity))
            ));
            assert_eq!(execute_path.record().await, execute_marker);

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

pub(super) fn job() -> Job {
    job_with_body(BODY.to_vec())
}

fn other_job() -> Job {
    job_with_body(
        String::from_utf8_lossy(BODY)
            .replace(":4096}", ":4095}")
            .into_bytes(),
    )
}

fn job_with_body(body: Vec<u8>) -> Job {
    Job::fetch(
        shared_http_target(),
        PRICE,
        hellas_rpc::FetchContract::http().unwrap(),
        "openai".into(),
        "responses".into(),
        body,
        Assurance::ProducerSigned,
    )
    .unwrap()
}

fn paid_path(case: &PaidScenario, job: &Job, label: &str) -> engine::Stored {
    let id = Digest::hash(label.as_bytes()).as_bytes()[..16]
        .try_into()
        .unwrap();
    engine::Stored::paid(
        &case.options.config.chain,
        case.options.provider,
        case.owner.principal(),
        job,
        id,
    )
}

#[test]
fn paid_attempt_reopens_after_input_is_purged() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let upstream = case.upstream.clone();
            super::settlement_recovery::leave_funded_channel(&mut case).await;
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
            let mut attempt = path.open().await.unwrap();
            let mut session = case
                .tracked(&mut attempt, &job, case.options.clone(), None)
                .await
                .unwrap();
            let signer = client_producer();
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
            let missing = path.with_id([0xff; 16]);
            let other = Digest::hash(b"other");
            for invalid in [
                missing.clone().expecting(job, input, price),
                path.clone().expecting(other, input, price),
                path.clone().expecting(job, other, price),
                path.clone().expecting(job, input, price + 1),
            ] {
                assert!(invalid.reopen().await.is_err());
            }
            assert!(missing.record().await.is_none());
            let path = path.expecting(job, input, price);
            let mut attempt = path.reopen().await.unwrap();
            assert_eq!(attempt.inspect().await.unwrap().work, Some(work));
            let mut session = open_session(
                &capped(&case.options, 0),
                &case.endpoint,
                case.owner.clone(),
                SessionOpenMode::Retained,
            )
            .await
            .unwrap();
            assert!(
                session
                    .with_state(|state| state.job_by_id(work).unwrap().prepared_input().is_empty())
                    .await
                    .unwrap()
            );
            let facts = Session::Paid(&mut session)
                .recover(&mut attempt)
                .await
                .unwrap();
            assert_eq!(facts.work, Some(work));
            assert_eq!(facts.acceptance, Acceptance::Accepted);
            assert_eq!(facts.payment, Payment::Pending);
            assert!(!facts.result_available);
            assert_unpaid(&case, &session, nonce).await;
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
            let attempt = path.reopen().await.unwrap();
            let facts = attempt.inspect().await.unwrap();
            assert_eq!(facts.work, Some(work));
            assert_eq!(facts.payment, Payment::Unpaid);
            assert!(!facts.result_available);
            assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
            assert_eq!(upstream.calls(), 1);
            drop(attempt);
            let attempt = path.reopen().await.unwrap();
            assert_eq!(attempt.inspect().await.unwrap().payment, Payment::Unpaid);
            upstream.resume();
            case.shutdown().await;
        })
    });
}

#[test]
fn paid_output_survives_settlement_identity_failure_and_replays_offline() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            super::settlement_recovery::leave_funded_channel(&mut case).await;
            let job = job();
            let paid_path = paid_path(&case, &job, "retained-paid");
            let mut attempt = paid_path.open().await.unwrap();
            let mut session = case
                .tracked(&mut attempt, &job, case.options.clone(), None)
                .await
                .unwrap();
            let signer = client_producer();
            sealing_while(
                &mut case.devnet,
                PAID_JOB_SEAL_PERIOD,
                execute_tracked(&mut session, &mut attempt, &job, &signer),
            )
            .await
            .unwrap();
            assert_eq!(attempt.inspect().await.unwrap().payment, Payment::Paid);
            let mut paid_record = paid_path.record().await.unwrap();
            let result = attempt.replay(None).await.unwrap().unwrap().0;
            let output = result.output.content_id().unwrap();
            let channel = result.paid.unwrap().channel_id;
            let setup_id = result.paid.unwrap().setup_id;
            attempt.reported().await.unwrap();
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
            let mut attempt = paid_path.reopen().await.unwrap();
            let replay = attempt.replay(None).await.unwrap().unwrap().0;
            assert_eq!(replay.output.content_id().unwrap(), output);
            let paid = replay.paid.unwrap();
            assert_eq!((paid.channel_id, paid.setup_id), (channel, setup_id));
            attempt.reported().await.unwrap();
            assert_eq!(case.approvals.0.lock().unwrap().len(), approvals);
            let catalog = case.options.config.chain.client();
            let log = catalog.join("operations.sqlite-wal");
            let identity = (job.digest(), job.input().tracking_digest(), job.price());
            drop(job);
            attempt.purge_result().await.unwrap();
            attempt.purge_result().await.unwrap();
            assert_eq!(
                log.metadata().unwrap().len(),
                0,
                "purging empties the open log"
            );
            // Each purge commits a new revision without changing any purchase fact.
            paid_record.revision += 2;
            assert_eq!(paid_path.record().await.unwrap(), paid_record);
            drop(attempt);
            let attempt = paid_path
                .clone()
                .expecting(identity.0, identity.1, identity.2)
                .reopen()
                .await
                .unwrap();
            let facts = attempt.inspect().await.unwrap();
            assert_eq!(facts.payment, Payment::Paid);
            assert!(facts.reported);
            assert!(!facts.result_available);
            assert!(matches!(
                attempt.replay(None).await,
                Err(ExecutionError::ResultUnavailable)
            ));
            drop(attempt);
            // A crash can leave a paid outcome without a retained result.
            paid_path.seed(&paid_record).await;
            let mut attempt = paid_path
                .clone()
                .expecting(identity.0, identity.1, identity.2)
                .reopen()
                .await
                .unwrap();
            attempt.purge_result().await.unwrap();
            let facts = attempt.inspect().await.unwrap();
            assert_eq!(facts.payment, Payment::Paid);
            assert!(!facts.reported);
            assert!(matches!(
                attempt.replay(None).await,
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
/// The command lifecycle through the paid backend: an attempt that fails
/// before spending stays unbound and the same attempt then succeeds; a
/// rerun delivers the retained result without proposing again; and a
/// settlement that cannot finalize still ends at the command deadline,
/// after delivery and its report.
#[test]
fn executor_retries_unspent_attempts_replays_and_bounds_settlement() {
    use hellas_client::{ApplePolicy, ClientError::Protocol};
    use hellas_sdk::job::JobError;
    use hellas_sdk::node::{Completed, Error, OperationId, RunOptions, Target, within};
    let scenario = |runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let job = job();
            let path = paid_path(&case, &job, "executor");
            let id = OperationId::from_bytes(
                Digest::hash(b"executor").as_bytes()[..16]
                    .try_into()
                    .unwrap(),
            );
            let context = hellas_channel::test_support::context();
            let target = |options| {
                let owner = case.owner.clone();
                let endpoint = case.endpoint.clone();
                let producer = client_producer();
                Target::paid_from_parts(options, endpoint, client_settlement(), producer, owner)
            };
            let run = async |options, job: &Job, deadline| {
                let (node, target) = target(options);
                let options = RunOptions {
                    deadline,
                    ..Default::default()
                };
                let mut operation = node.submit_with(id, target, job.clone(), options).await?;
                let completed = operation.result().await?;
                operation.report_delivered().await?;
                Ok::<Completed, Error>(completed)
            };
            let failure = |result: Result<Completed, Error>| match result.err().unwrap() {
                Error::Execution(error) => *error,
                error => panic!("{error:?}"),
            };
            let refused = failure(run(capped(&case.options, 0), &job, None).await);
            assert!(matches!(
                refused,
                ExecutionError::Paid(PaidClientError::TermsRefused(
                    hellas_channel::model::acceptance::TermsRefusal::Funding { .. }
                ))
            ));
            // Either side can require Apple evidence. Conflicting pins fail before acquisition.
            let apple = job
                .clone()
                .with_requirements(
                    Assurance::ProducerSigned,
                    Some(vec!["TEAM123456.app".parse().unwrap()]),
                    None,
                )
                .unwrap();
            assert_eq!(apple.digest(), job.digest());
            let approvals = case.approvals.0.lock().unwrap().len();
            assert_eq!(case.options.assurance, Assurance::ProducerSigned);
            let pinned = ApplePolicy::from_requirements(None, Some(&[[0xab; 32].into()])).unwrap();
            let gate = ApplePolicy::from_requirements(
                Some(&[hellas_attestation::DEFAULT_APP_ID.parse().unwrap()]),
                None,
            )
            .unwrap();
            for (policy, input, conflict) in [
                (None, &apple, false),
                (Some(pinned), &job, false),
                (Some(gate.clone()), &job, false),
                (Some(gate), &apple, true),
            ] {
                let mut options = case.options.clone();
                if let Some(policy) = policy {
                    options.apple_policy = policy;
                    assert_eq!(
                        options.trust().required_assurance,
                        Assurance::AppleAppAttest
                    );
                }
                let deadline = Some(context.current() + Duration::from_secs(20));
                let error = failure(run(options, input, deadline).await);
                match (conflict, error) {
                    (true, ExecutionError::Job(JobError::Invalid(reason))) => {
                        assert!(reason.contains("pins conflict"), "{reason}");
                    }
                    (false, ExecutionError::Paid(PaidClientError::Client(Protocol(reason)))) => {
                        assert!(reason.contains("Secure Enclave"), "{reason}");
                    }
                    (_, other) => panic!("unexpected Apple policy refusal {other:?}"),
                }
            }
            assert_eq!(case.approvals.0.lock().unwrap().len(), approvals);
            let attempt = path.reopen().await.unwrap();
            assert!(!attempt.inspect().await.unwrap().target_bound);
            drop(attempt);
            let completed = sealing_while(
                &mut case.devnet,
                PAID_JOB_SEAL_PERIOD,
                run(case.options.clone(), &job, None),
            )
            .await
            .unwrap();
            assert!(completed.live.is_some());
            let other_job = other_job();
            assert_ne!(other_job.digest(), job.digest());
            let mut elsewhere = case.options.clone();
            elsewhere.provider.node = iroh::SecretKey::from_bytes(&[0x77; 32]).public();
            for (options, job) in [(case.options.clone(), &other_job), (elsewhere, &job)] {
                assert!(matches!(
                    failure(run(options, job, None).await),
                    ExecutionError::Purchase(engine::PurchaseError::Identity)
                ));
            }
            let expired = run(case.options.clone(), &job, Some(std::time::UNIX_EPOCH));
            assert!(matches!(
                failure(expired.await),
                ExecutionError::Stopped(hellas_sdk::node::RequestStopped::Deadline)
            ));
            let replayed = run(case.options.clone(), &job, None).await.unwrap();
            assert!(replayed.live.is_none());
            assert_eq!(replayed.work_id, completed.work_id);
            let (node, _) = target(case.options.clone());
            let facts = node.operation(id).await.unwrap().unwrap();
            assert_eq!((facts.payment, facts.reported), (Payment::Paid, true));
            // Nothing is sealed while settling: finality never arrives.
            let deadline = context.current() + Duration::from_secs(3);
            let channel = node.channel(id).await.unwrap();
            let settled = within(&context, Some(deadline), node.settle(channel)).await;
            assert!(matches!(
                settled,
                Err(hellas_sdk::node::RequestStopped::Deadline)
            ));
            assert!(context.current() < deadline + Duration::from_secs(1));
            let facts = node.operation(id).await.unwrap().unwrap();
            assert_eq!(facts.work, Some(completed.work_id));
            assert!(facts.result_available);
            drop(node);
            case.endpoint.close().await;
            case.provider.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    };
    // The full devnet and paid executor exceed libtest's debug stack during funding.
    std::thread::Builder::new()
        .stack_size(4 * 1024 * 1024)
        .spawn(move || run(scenario))
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn tracked_attempts_reuse_retained_policy_with_zero_funding_cap() {
    run(|runtime| {
        Box::pin(async move {
            let mut case = paid_fixture(runtime).await;
            let job = job();
            let gate = Arc::new(RetryFunding::default());
            let mut mismatch = paid_path(&case, &job, "target-mismatch")
                .open()
                .await
                .unwrap();
            mismatch
                .bind_target(engine::ExecutionTarget {
                    network: case.options.config.network(),
                    provider: case.options.provider,
                })
                .await
                .unwrap();
            let mut elsewhere = case.options.clone();
            elsewhere.provider.node = iroh::SecretKey::from_bytes(&[0x77; 32]).public();
            assert!(matches!(
                case.tracked(
                    &mut mismatch,
                    &job,
                    capped(&elsewhere, CLIENT_FUNDING),
                    Some(gate.clone())
                )
                .await,
                Err(ExecutionError::Identity)
            ));
            assert_eq!(gate.calls(), 0);
            drop(mismatch);
            let unfunded_path = paid_path(&case, &job, "unfunded");
            let mut unfunded = unfunded_path.open().await.unwrap();
            assert!(matches!(
                case.tracked(&mut unfunded, &job, capped(&case.options, 0), None)
                    .await,
                Err(ExecutionError::Paid(PaidClientError::TermsRefused(
                    hellas_channel::model::acceptance::TermsRefusal::Funding { .. }
                )))
            ));
            assert!(case.approvals.0.lock().unwrap().is_empty());
            assert!(!unfunded.inspect().await.unwrap().target_bound);
            assert!(
                case.tracked(
                    &mut unfunded,
                    &job,
                    capped(&case.options, CLIENT_FUNDING),
                    Some(gate.clone())
                )
                .await
                .is_err()
            );
            assert!(!unfunded.inspect().await.unwrap().target_bound);
            assert!(case.approvals.0.lock().unwrap().is_empty());
            assert_eq!(gate.calls(), 1);
            gate.allow.store(true, std::sync::atomic::Ordering::SeqCst);
            drop(unfunded);
            // Correcting a non-spending preflight failure on this same marker
            // can still open a fresh funded channel, including after restart.
            let mut unfunded = unfunded_path.reopen().await.unwrap();
            let open = case.tracked(
                &mut unfunded,
                &job,
                capped(&case.options, CLIENT_FUNDING),
                Some(gate.clone()),
            );
            let mut funded = sealing_while(&mut case.devnet, Duration::from_millis(100), open)
                .await
                .unwrap();
            assert!(unfunded.inspect().await.unwrap().target_bound);
            assert_eq!(gate.calls(), 2);
            funded.shutdown().await;
            drop(funded);
            drop(unfunded);
            let signer = client_producer();
            let mut setup_id = None;
            for n in 0..2 {
                let attempt_path = paid_path(&case, &job, &format!("tracked-{n}"));
                let lost_attempt_path = paid_path(&case, &job, &format!("terminal-prefix-{n}"));
                let mut attempt = attempt_path.open().await.unwrap();
                let mut session = case
                    .tracked(
                        &mut attempt,
                        &job,
                        capped(&case.options, if n == 0 { CLIENT_FUNDING } else { 0 }),
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    *setup_id.get_or_insert(session.setup_id()),
                    session.setup_id()
                );
                let Some(ExecutionResult::Paid(result)) =
                    execute_tracked(&mut session, &mut attempt, &job, &signer)
                        .await
                        .unwrap()
                        .live
                else {
                    panic!("paid result");
                };
                assert_eq!(result.credited_cumulative, PRICE * (n + 1));
                assert_eq!(attempt.inspect().await.unwrap().payment, Payment::Paid);
                assert!(
                    session
                        .with_state(|state| state.terminal_by_id(result.work_id).is_some())
                        .await
                        .unwrap()
                );
                // The caller stopped at acceptance; the channel went on to pay.
                let mut prefix = attempt_path.record().await.unwrap();
                assert!(prefix.disposition.take().is_some());
                assert!(prefix.authorization.is_some());
                lost_attempt_path.seed(&prefix).await;
                let mut lost = lost_attempt_path.reopen().await.unwrap();
                let facts = Session::Paid(&mut session)
                    .recover(&mut lost)
                    .await
                    .unwrap();
                assert_eq!(facts.work, Some(result.work_id));
                assert_eq!(facts.payment, Payment::Paid);
                assert!(!facts.result_available);
                let recovered = lost_attempt_path.record().await;
                assert_eq!(
                    Session::Paid(&mut session)
                        .recover(&mut lost)
                        .await
                        .unwrap()
                        .payment,
                    Payment::Paid
                );
                assert_eq!(lost_attempt_path.record().await, recovered);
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
            let mut attempt = paid_path(&case, &wrong, "wrong-policy")
                .open()
                .await
                .unwrap();
            assert!(
                case.tracked(&mut attempt, &wrong, capped(&case.options, 0), None)
                    .await
                    .is_err()
            );
            assert!(!attempt.inspect().await.unwrap().target_bound);
            drop(attempt);
            // Retained selection does not require a fresh quote from the provider.
            let offline_path = paid_path(&case, &job, "provider-offline");
            case.provider.shutdown().await.unwrap();
            case.provider_content.close().await;
            let mut attempt = offline_path.open().await.unwrap();
            assert_eq!(case.options.expected_price, job.price());
            let mut session = engine::open_paid(
                capped(&case.options, 0),
                case.endpoint.clone(),
                client_settlement(),
                case.owner.clone(),
                SessionFundingOptions::default(),
                &job,
                None,
                Some(&mut attempt),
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
            super::settlement_recovery::leave_funded_channel(&mut case).await;
            let job = job();
            let interrupted_path = paid_path(&case, &job, "interrupted");
            let mut attempt = interrupted_path.open().await.unwrap();
            let mut session = case
                .tracked(&mut attempt, &job, case.options.clone(), None)
                .await
                .unwrap();
            let signer = client_producer();
            let (work, nonce) =
                accept_paused(&mut session, &mut attempt, &job, &signer, &upstream).await;
            let prefix = interrupted_path.record().await.unwrap();
            assert!(prefix.disposition.is_none());
            assert_eq!(prefix.request.as_ref().unwrap().len(), 32);
            assert_eq!(prefix.seed.as_ref().unwrap().len(), 32);
            // While input bytes are present, a different caller job must not attach
            // to this acceptance even if its marker names this channel and nonce.
            let other = other_job();
            let mut wrong_job = prefix.clone();
            wrong_job.job = Some(other.digest().as_bytes().into());
            let wrong_paid_path = paid_path(&case, &other, "wrong-job");
            wrong_paid_path.seed(&wrong_job).await;
            let mut wrong_attempt = wrong_paid_path.reopen().await.unwrap();
            assert!(
                Session::Paid(&mut session)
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
            interrupted_path.seed(&prefix).await;
            let mut attempt = interrupted_path.reopen().await.unwrap();
            let mut session = case
                .tracked(&mut attempt, &job, capped(&case.options, 0), None)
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
                let bad = Some(vec![0x55; 32]);
                match field {
                    "channel" => wrong.channel = bad,
                    "setup_id" => wrong.setup = bad,
                    "request_commitment" => wrong.request = bad,
                    "nonce" => wrong.nonce = Some((nonce + 1).to_be_bytes().into()),
                    "accepted" => wrong.work = bad,
                    "network" => wrong.network = "wrong-network".into(),
                    "provider" => {
                        let mut provider = case.options.provider;
                        provider.node = iroh::SecretKey::from_bytes(&[0x77; 32]).public();
                        wrong.provider = provider.to_string();
                    }
                    _ => unreachable!(),
                }
                let wrong_paid_path = paid_path(&case, &job, &format!("wrong-{field}"));
                wrong_paid_path.seed(&wrong).await;
                // Another target is refused on opening, the rest on recovery.
                let refused = match wrong_paid_path.reopen().await {
                    Ok(mut wrong) => Session::Paid(&mut session)
                        .recover(&mut wrong)
                        .await
                        .is_err(),
                    Err(_) => matches!(field, "network" | "provider"),
                };
                assert!(refused, "{field}");
            }
            let pending_paid_path = paid_path(&case, &job, "no-proof");
            let mut pending = prefix.clone();
            pending.nonce = Some((nonce + 1).to_be_bytes().into());
            pending.authorization = None;
            pending.work = None;
            let mut pending = pending_paid_path.seed(&pending).await;
            let mut pending_attempt = pending_paid_path.reopen().await.unwrap();
            assert_pending(&mut session, &mut pending_attempt, &job, &signer).await;
            assert_eq!(pending_paid_path.record().await.unwrap(), pending);
            drop(pending_attempt);
            let facts = Session::Paid(&mut session)
                .recover(&mut attempt)
                .await
                .unwrap();
            assert_eq!(facts.work, Some(work));
            assert_eq!(facts.acceptance, Acceptance::Accepted);
            assert_eq!(facts.terminal, Terminal::Unknown);
            assert_eq!(facts.payment, Payment::Pending);
            assert!(!facts.result_available);
            assert!(matches!(
                execute_tracked(&mut session, &mut attempt, &job, &signer).await,
                Err(ExecutionError::RecoveryRequired)
            ));
            let saved = interrupted_path.record().await.unwrap();
            assert_eq!(saved, prefix);
            assert_unpaid(&case, &session, nonce).await;
            let setup_id = session.setup_id();
            session.shutdown().await;
            drop(session);
            drop(attempt);
            // A client signature alone does not establish provider acceptance.
            let (unsigned, request_commitment) =
                record_unsigned_proposal(&case, &job, &signer, setup_id, nonce + 1).await;
            pending.request = Some(request_commitment.as_bytes().into());
            let unsigned_paid_path = paid_path(&case, &job, "unsigned");
            let pending = unsigned_paid_path.seed(&pending).await;
            let mut attempt = unsigned_paid_path.reopen().await.unwrap();
            let mut session = case
                .tracked(&mut attempt, &job, capped(&case.options, 0), None)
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
            assert_eq!(unsigned_paid_path.record().await.unwrap(), pending);
            assert_unpaid(&case, &session, nonce + 1).await;
            upstream.resume();
            session.shutdown().await;
            case.shutdown().await;
        })
    });
}

async fn assert_unpaid(case: &PaidScenario, session: &PaidWorkSession, nonce: u64) {
    use hellas_kernel::Side::A;
    let high_water = session
        .with_state(|s| {
            (
                s.proposal_nonce_high_water(A),
                s.ledger(A).credited_cumulative(),
            )
        })
        .await
        .unwrap();
    assert_eq!(high_water, (nonce, 0));
    assert_eq!(case.approvals.0.lock().unwrap().len(), 1);
    assert_eq!(case.upstream.calls(), 1);
}

async fn assert_pending(
    session: &mut PaidWorkSession,
    attempt: &mut ExecutionAttempt,
    job: &Job,
    signer: &ProducerSigningKey,
) {
    let facts = Session::Paid(session).recover(attempt).await.unwrap();
    assert_eq!(facts.work, None);
    assert_eq!(facts.acceptance, Acceptance::Unknown);
    assert_eq!(facts.terminal, Terminal::Unknown);
    assert_eq!(facts.payment, Payment::Pending);
    assert!(!facts.result_available);
    assert!(matches!(
        execute_tracked(session, attempt, job, signer).await,
        Err(ExecutionError::RecoveryRequired)
    ));
}

async fn record_unsigned_proposal(
    case: &PaidScenario,
    job: &Job,
    signer: &ProducerSigningKey,
    setup_id: hellas_channel::model::bundle::SetupId,
    nonce: u64,
) -> (Digest, Digest) {
    use hellas_channel::work_store::ChannelRecord;
    let verifier = hellas_kernel::Secp256k1Verifier::new();
    let (descriptor, mut channel) = case.buyer_book(setup_id).await;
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
    job: &Job,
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
            Session::Paid(session),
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
        super::settlement_recovery::leave_funded_channel(&mut case).await;
        let first = job();
        let first_paid_path = paid_path(&case, &first, "before-proposal");
        let mut first_attempt = first_paid_path.open().await.unwrap();
        let mut session = case
            .tracked(&mut first_attempt, &first, capped(&case.options, 0), None)
            .await
            .unwrap();
        // Suspending readiness stops public execution after its durable nonce
        // intent but before JobProposed: the pre-proposal crash prefix.
        session.shutdown().await;
        let signer = client_producer();
        assert!(
            execute_tracked(&mut session, &mut first_attempt, &first, &signer)
                .await
                .is_err()
        );
        let first_record = first_paid_path.record().await.unwrap();
        assert_eq!(first_record.nonce, Some(1u64.to_be_bytes().into()));
        assert!(first_record.disposition.is_none());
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
        let mut second_attempt = second_paid_path.open().await.unwrap();
        let mut session = case
            .tracked(&mut second_attempt, &second, capped(&case.options, 0), None)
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
        let second_record = second_paid_path.record().await.unwrap();
        assert_ne!(first_record.seed, second_record.seed);
        assert_ne!(first_record.request, second_record.request);
        session.shutdown().await;
        drop(session);
        drop(second_attempt);
        let mut first_attempt = first_paid_path.reopen().await.unwrap();
        let mut session = case
            .tracked(&mut first_attempt, &first, capped(&case.options, 0), None)
            .await
            .unwrap();
        assert!(
            session
                .with_state(|state| state.job_by_id(work).unwrap().prepared_input().is_empty())
                .await
                .unwrap()
        );
        assert!(
            Session::Paid(&mut session)
                .recover(&mut first_attempt)
                .await
                .is_err(),
            "another attempt's signed acceptance must not attach to the abandoned nonce intent"
        );
        assert_eq!(first_attempt.inspect().await.unwrap().work, None);
        assert_eq!(first_paid_path.record().await.unwrap(), first_record);
        assert_unpaid(&case, &session, 1).await;
        upstream.resume();
        session.shutdown().await;
        case.shutdown().await;
    })
}

#[derive(Default)]
pub(super) struct RetryFunding {
    pub(super) allow: std::sync::atomic::AtomicBool,
    pub(super) amounts: std::sync::Mutex<Vec<u64>>,
    pub(super) recoveries: std::sync::atomic::AtomicUsize,
}
impl RetryFunding {
    pub(super) fn calls(&self) -> usize {
        self.amounts.lock().unwrap().len()
    }
}
impl hellas_sdk::paid_client::FundingApproval for RetryFunding {
    fn reservation(&self, _: hellas_kernel::NetworkId, _: iroh::EndpointId) -> [u8; 16] {
        [0x41; 16]
    }
    fn reserve(
        &self,
        _: [u8; 16],
        amount: u64,
    ) -> futures::future::BoxFuture<'_, Result<(), PaidClientError>> {
        Box::pin(async move {
            self.amounts.lock().unwrap().push(amount);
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
        Box::pin(async move {
            self.recoveries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
    }
}
