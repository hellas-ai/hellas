//! Running an accepted job: what reaches a backend, what reaches it
//! twice, and what a provider signs about what came back.
//!
//! Every crash here is a real one — the store is dropped and reopened
//! over its own files — and the backend is a double that counts its
//! calls, so "invoked once" is an assertion about a number rather than
//! about a comment.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use support::temp;

use hellas_auth::Digest;
use hellas_auth::{ProducerSigningKey, PublicKey};
use hellas_channel::job::propose as propose_authorization;
use hellas_channel::model::setup::{ReadyChannel, WorkChannelDescriptor};
use hellas_channel::model::work::{WorkAuthorization, result_digest, signing_hash, work_id};
use hellas_channel::test_support::channel::{
    CURSOR, PRICE, PROMPT_TOKENS, advance, bundle, bundle_bytes, client, commit, deadlines,
    descriptor, descriptor_with, fixed_price, invocation_request, manifest, origin, provider,
    provider_producer, work_policy,
};
use hellas_channel::test_support::current;
use hellas_channel::work::{
    BackendFault, PaidEndpoint, RunAdmission, RunError, RunOutcome, WorkBackend, WorkService,
    run_accepted_work,
};
use hellas_channel::work_store::{
    ChannelRecord, ChannelStateError, ChannelStore, JobPhase, JobState, TerminalOutcome,
    WorkStoreError,
};
use hellas_kernel::{Secp256k1Verifier, SigVerifier as _};
use hellas_rpc::OutputEventEnvelope;
use hellas_rpc::protocol::invocation::{InvocationPolicy, InvocationRequest};

#[path = "work_run/fetch.rs"]
mod fetch;
mod support;

// ── Fixture ───────────────────────────────────────────────────────────

/// The last height at which the signed margins still fit before the
/// terminal deadline.
const LAST_DISPATCH: u64 = deadlines().terminal.get() - 2;

fn producer(byte: u8) -> ProducerSigningKey {
    let Ok(key) = ProducerSigningKey::from_secret_bytes([byte; 32]) else {
        panic!("a fixed scalar is a producer key");
    };
    key
}

/// A second policy, differing from the first in one resource limit.
fn other_work_policy() -> InvocationPolicy {
    let mut policy = work_policy();
    policy.limits.max_upload_bytes += 1;
    policy
}

/// One readiness decision, taken at `height` against a healthy channel.
fn ready_at(height: u64) -> ReadyChannel {
    ready_of(descriptor(), height)
}

fn ready_of(descriptor: WorkChannelDescriptor, height: u64) -> ReadyChannel {
    hellas_channel::test_support::channel::ready_of(&descriptor, height)
}

fn ready() -> ReadyChannel {
    ready_at(CURSOR)
}

async fn close_content(service: &WorkService) {
    use hellas_channel::work_close::CloseChannel as _;
    service
        .drive()
        .unwrap()
        .store()
        .await
        .unwrap()
        .content_store()
        .close()
        .await;
}

async fn store_at(root: &std::path::Path, height: u64) -> ChannelStore {
    hellas_channel::test_support::channel::store_at(root, &ready(), hellas_kernel::Side::B, height)
        .await
}

fn endpoint(store: ChannelStore) -> PaidEndpoint {
    let ready = ready_at(store.state().cursor().0);
    match hellas_channel::test_support::channel::endpoint(ready, store, provider()) {
        Ok(endpoint) => endpoint,
        Err(error) => panic!("the fixture provider endpoint binds: {error}"),
    }
}

fn serving(store: ChannelStore) -> WorkService {
    WorkService::new(hellas_channel::test_support::context(), endpoint(store))
}

// ── The prepared inputs a job executes from ───────────────────────────

fn authorization(nonce: u8) -> WorkAuthorization {
    match propose_authorization(
        ready().channel(),
        hellas_kernel::Side::B,
        &work_policy(),
        fixed_price(),
        &bundle(nonce),
        u64::from(nonce),
        hellas_channel::test_support::channel::anchor_at(CURSOR),
    ) {
        Ok(authorization) => authorization,
        Err(error) => panic!("the fixture authorization builds: {error}"),
    }
}

/// Puts one accepted job on the disk, and returns its `work_id`.
///
/// The two records the acceptance exchange writes, written directly:
/// these tests are about what happens *after* both signatures exist, and
/// the exchange that produces them has its own file.
async fn accept(store: &mut ChannelStore, nonce: u8) -> Digest {
    let authorization = authorization(nonce);
    let id = work_id(ready().channel(), &authorization);
    commit(
        store,
        ChannelRecord::JobProposed {
            selection: None,
            authorization,
            client_signature: client().sign(hellas_channel::test_support::channel::job_consent(
                id,
                hellas_kernel::Side::A,
            )),
            prepared_input: bundle_bytes(nonce).into(),

            retained_tree: None,
        },
    )
    .await;
    commit(
        store,
        ChannelRecord::JobAccepted {
            work_id: id,
            provider_signature: provider().sign(
                hellas_channel::test_support::channel::job_consent(id, hellas_kernel::Side::B),
            ),

            retained_tree: None,
        },
    )
    .await;
    id
}

// ── Transcripts ───────────────────────────────────────────────────────

/// The tokens every fixture transcript answers with, unless it says
/// otherwise.
const ANSWER: [u32; 5] = [101, 102, 103, 104, 105];

/// Builds one complete signed invocation transcript for `request`.
///
/// `chunks` is how the answer is split across signed token-delta events.
/// The answer itself is their concatenation, so two different splits are
/// two transcripts of one answer.
fn transcript_for(
    request: &InvocationRequest,
    chunks: &[&[u32]],
    key: &ProducerSigningKey,
) -> Vec<OutputEventEnvelope> {
    hellas_channel::test_support::channel::transcript_chunks(
        request,
        chunks,
        key,
        PROMPT_TOKENS,
        Digest::from_bytes([0x77; 32]),
    )
}

fn answer_transcript(request: &InvocationRequest) -> Vec<OutputEventEnvelope> {
    transcript_for(request, &[&ANSWER[..2], &ANSWER[2..]], &provider_producer())
}

// ── The backend double ────────────────────────────────────────────────

/// What the backend does when it is called.
#[derive(Clone)]
enum Answer {
    /// Sign the answer for whatever request it is handed.
    Transcript,
    /// Sign the answer for a *different* request than the one handed.
    ForAnotherRequest(u8),
    /// Sign the answer under a key this channel does not call the
    /// provider.
    UnderAnotherKey(u8),
    /// Fail.
    Fault(&'static str),
}

/// A backend that counts, and that signs a real transcript when it does
/// not refuse.
///
/// The counter is the whole point: "invoked once" is this number, read
/// after a retry and after a restart.
struct CountingBackend {
    calls: Arc<AtomicUsize>,
    answer: Answer,
}

impl CountingBackend {
    fn new(answer: Answer) -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            answer,
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl WorkBackend for CountingBackend {
    fn try_admit(
        &self,
        backend: &hellas_channel::work::admission::BackendKey,
        _caller: hellas_auth::PublicKey,
    ) -> Result<hellas_channel::work::admission::WorkPermit, hellas_channel::work::BackendFault>
    {
        let domain = backend.domain();
        Err(hellas_channel::work::admission::AdmissionError::Unsupported(domain).into())
    }

    async fn execute(
        &self,
        input: hellas_channel::work::Admitted,
    ) -> Result<Vec<hellas_rpc::OutputEventEnvelope>, hellas_channel::work::BackendFault> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(
            input.invocation().manifest().canonical_bytes(),
            manifest().canonical_bytes()
        );
        let request = &input.invocation().request;
        let answer = self.answer.clone();
        match answer {
            Answer::Transcript => Ok(answer_transcript(request)),
            Answer::ForAnotherRequest(nonce) => Ok(answer_transcript(&invocation_request(nonce))),
            Answer::UnderAnotherKey(byte) => {
                let key = producer(byte);
                let mut foreign = request.clone();
                foreign.runner_public_key = key.public_key();
                Ok(transcript_for(
                    &foreign,
                    &[&ANSWER[..2], &ANSWER[2..]],
                    &key,
                ))
            }
            Answer::Fault(reason) => {
                #[derive(Debug, thiserror::Error)]
                #[error("{0}")]
                struct InjectedFault(&'static str);
                Err(BackendFault::caused_by(InjectedFault(reason)))
            }
        }
    }
}

// ── Reading answers ───────────────────────────────────────────────────

async fn phase_of(service: &WorkService) -> Option<JobPhase> {
    match service
        .with_state(|state| state.jobs().next().map(JobState::phase))
        .await
    {
        Ok(phase) => phase,
        Err(error) => panic!("the endpoint is reachable: {error}"),
    }
}

// ── The identity the whole chain rests on ─────────────────────────────

/// The provider's RPC producer key and its channel party key are one
/// scalar.
///
/// Every test below signs a transcript with the first and checks it
/// against the second. If those were two identities, every one of them
/// would pass by construction and prove nothing about a real provider.
#[test]
fn a_providers_producer_key_is_its_party_key() {
    let PublicKey::Secp256k1(compressed) = provider_producer().public_key() else {
        panic!("producer keys are secp256k1");
    };
    assert_eq!(provider().party_key().to_bytes(), compressed);

    // The control: another scalar is another key, so the comparison
    // above is not satisfied by every pair.
    let PublicKey::Secp256k1(other) = producer(0x23).public_key() else {
        panic!("producer keys are secp256k1");
    };
    assert_ne!(provider().party_key().to_bytes(), other);
}

// ── One accepted job, one invocation ──────────────────────────────────

/// A backend may hand its progress every event it signs, as the executor
/// does. Work run through the shared core still shows progress only the
/// output prefix: the terminal, or the failure, arrives once, in the
/// returned transcript.
#[tokio::test]
async fn admitted_progress_sees_only_the_signed_output_prefix() {
    use hellas_channel::work::{PaidProgress, admission::WorkAdmission, run_admitted};
    use hellas_rpc::protocol::invocation::output::{FailureReason, OutputStream};
    struct EveryEvent(Vec<OutputEventEnvelope>);
    impl WorkBackend for EveryEvent {
        fn try_admit(
            &self,
            backend: &hellas_channel::work::admission::BackendKey,
            _caller: hellas_auth::PublicKey,
        ) -> Result<hellas_channel::work::admission::WorkPermit, BackendFault> {
            let domain = backend.domain();
            Err(hellas_channel::work::admission::AdmissionError::Unsupported(domain).into())
        }
        async fn execute(
            &self,
            _input: hellas_channel::work::Admitted,
        ) -> Result<Vec<OutputEventEnvelope>, BackendFault> {
            unreachable!("run_admitted streams")
        }
        async fn execute_stream(
            &self,
            _input: hellas_channel::work::Admitted,
            progress: PaidProgress,
        ) -> Result<Vec<OutputEventEnvelope>, BackendFault> {
            for event in &self.0 {
                progress(event.clone())?;
            }
            Ok(self.0.clone())
        }
    }
    let request = bundle(1).request;
    let (_, failed) = OutputStream::new(&request, &provider_producer(), 1 << 20)
        .unwrap()
        .fail(FailureReason::Compilation)
        .unwrap();
    for transcript in [answer_transcript(&request), failed] {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let progress: PaidProgress = {
            let seen = seen.clone();
            Arc::new(move |event| {
                seen.lock().unwrap().push(event);
                Ok(())
            })
        };
        let events = run_admitted(
            &EveryEvent(transcript.clone()),
            bundle(1),
            &work_policy(),
            work_policy()
                .admit(
                    &bundle(1),
                    &hellas_channel::test_support::principal(1).1.public_key(),
                )
                .unwrap(),
            hellas_channel::test_support::channel::program_content().await,
            WorkAdmission::payment(
                hellas_auth::ProducerSigningKey::from_secret_bytes([1; 32])
                    .unwrap()
                    .public_key(),
            ),
            progress,
        )
        .await
        .unwrap();
        assert_eq!(events, transcript);
        assert_eq!(*seen.lock().unwrap(), transcript[..transcript.len() - 1]);
    }
}

/// One accepted job reaches the backend once, across a retry and across
/// a restart.
///
/// Three calls, one invocation. The second is the retry a caller makes
/// when its answer was lost; the third is made by a process that has
/// reopened the journal over the same files and knows nothing else.
#[tokio::test]
async fn one_accepted_job_reaches_the_backend_once() {
    let dir = temp();
    let backend = CountingBackend::new(Answer::Transcript);
    let id = {
        let mut store = store_at(dir.path(), CURSOR).await;
        let id = accept(&mut store, 1).await;
        let service = serving(store);

        let outcome = run_accepted_work(&service, &ready(), &backend, id, None).await;
        let RunOutcome::Completed { result, signature } = expect_outcome(outcome) else {
            panic!("the first run invokes and completes");
        };
        assert_eq!(backend.calls(), 1);
        assert_eq!(result.work_id, id);

        // The retry: the same answer, and no second invocation.
        let again = expect_outcome(run_accepted_work(&service, &ready(), &backend, id, None).await);
        assert_eq!(
            again,
            RunOutcome::Ready { result, signature },
            "a retry is answered from the disk",
        );
        assert_eq!(backend.calls(), 1, "the retry invoked nothing");
        close_content(&service).await;
        id
    };

    // Replay in a new endpoint over the same files.
    let service = serving(store_at(dir.path(), CURSOR).await);
    let recovered = expect_outcome(run_accepted_work(&service, &ready(), &backend, id, None).await);
    assert!(
        matches!(recovered, RunOutcome::Ready { .. }),
        "unexpected outcome: {recovered:?}",
    );
    assert_eq!(backend.calls(), 1, "the restart invoked nothing");
}

/// The result the caller is handed is one the disk already holds.
///
/// The ordering rule, checked from the outside: the journal is reopened
/// over its own files by a process that never saw the return value, and
/// what it finds is the same result and the same signature.
#[tokio::test]
async fn a_result_is_on_the_disk_before_its_signature_is_returned() {
    let dir = temp();
    let backend = CountingBackend::new(Answer::Transcript);
    let mut store = store_at(dir.path(), CURSOR).await;
    let id = accept(&mut store, 1).await;
    let service = serving(store);

    let RunOutcome::Completed {
        result, signature, ..
    } = expect_outcome(run_accepted_work(&service, &ready(), &backend, id, None).await)
    else {
        panic!("the run completes");
    };
    close_content(&service).await;
    drop(service);

    let recovered = store_at(dir.path(), CURSOR).await;
    let Some(job) = recovered.state().jobs().next() else {
        panic!("the job is still open");
    };
    assert_eq!(job.phase(), JobPhase::Ready);
    assert_eq!(job.result(), Some(&(result, signature)));

    // And the signature is the provider's over this result's digest,
    // checked here against the channel's key rather than trusted.
    let digest = result_digest(ready().channel(), &result);
    assert!(Secp256k1Verifier::new().verify_sig(
        signature,
        provider().party_key(),
        signing_hash(digest)
    ));
}

/// A marker left by a process that did not come back is never resolved
/// by guessing.
///
/// The crash this is about happens between the running marker and the
/// terminal, which is the one window where nothing local can say whether
/// the backend ran. What a recovered endpoint answers is
/// `Indeterminate`, and what it refuses is a result.
#[tokio::test]
async fn a_marker_a_process_did_not_come_back_from_is_indeterminate() {
    let dir = temp();
    let backend = CountingBackend::new(Answer::Transcript);
    let id = {
        let mut store = store_at(dir.path(), CURSOR).await;
        let id = accept(&mut store, 1).await;
        // Exactly the state `begin_run` leaves before it returns.
        commit(&mut store, ChannelRecord::JobRunning { work_id: id }).await;
        store.content_store().close().await;
        id
    };

    let service = serving(store_at(dir.path(), CURSOR).await);
    let outcome = expect_outcome(run_accepted_work(&service, &ready(), &backend, id, None).await);
    assert_eq!(outcome, RunOutcome::Indeterminate);
    assert_eq!(backend.calls(), 0, "recovery never invokes");
    assert_eq!(
        phase_of(&service).await,
        Some(JobPhase::Running),
        "and never ends"
    );

    // Nor may a result be recorded for it, however well formed.
    let transcript = answer_transcript(&invocation_request(1));
    let refused = service.record_result(id, &transcript).await;
    assert!(
        matches!(
            refused,
            Err(RunError::Store(WorkStoreError::Channel(
                ChannelStateError::Indeterminate
            )))
        ),
        "unexpected answer: {refused:?}",
    );

    // The control: the same transcript on a journal whose marker this
    // process wrote is recorded.
    let other = temp();
    let mut store = store_at(other.path(), CURSOR).await;
    let id = accept(&mut store, 1).await;
    let service = serving(store);
    let RunAdmission::Invoke(_) = expect_admission(service.begin_run(id, &ready()).await) else {
        panic!("an accepted job may run");
    };
    if let Err(error) = service.record_result(id, &transcript).await {
        panic!("this process's own invocation records: {error}");
    }
}

/// A second call while the first is running invokes nothing.
#[tokio::test]
async fn a_job_this_process_is_running_is_not_started_again() {
    let dir = temp();
    let mut store = store_at(dir.path(), CURSOR).await;
    let id = accept(&mut store, 1).await;
    let mut endpoint = endpoint(store);

    let RunAdmission::Invoke(input) =
        expect_admission(endpoint.begin_run(id, &ready(), current()).await)
    else {
        panic!("the first call may invoke");
    };
    // Both bodies come out of the journal, not out of a quote: these are
    // the exact canonical values both parties signed the digest of.
    assert_eq!(&input.invocation().request, &invocation_request(1));
    assert_eq!(
        input.invocation().manifest().canonical_bytes(),
        manifest().canonical_bytes()
    );

    assert!(
        matches!(
            expect_admission(endpoint.begin_run(id, &ready(), current()).await),
            RunAdmission::Running
        ),
        "the second call finds the marker the first wrote"
    );
}

/// A restart executes the job that was accepted, from the bundle the
/// journal kept.
///
/// The transient quote store this bundle came from is gone by
/// construction — this process never had one — so the request handed to
/// the backend can only have come from the disk.
#[tokio::test]
async fn a_restart_runs_the_job_that_was_accepted() {
    let dir = temp();
    let id = {
        let mut store = store_at(dir.path(), CURSOR).await;
        let id = accept(&mut store, 1).await;
        store.content_store().close().await;
        id
    };

    let service = serving(store_at(dir.path(), CURSOR).await);
    let backend = CountingBackend::new(Answer::Transcript);
    let RunOutcome::Completed { result, .. } =
        expect_outcome(run_accepted_work(&service, &ready(), &backend, id, None).await)
    else {
        panic!("the accepted job runs after a restart");
    };
    assert_eq!(backend.calls(), 1);
    assert_eq!(result.work_id, id);
}

// ── The gate in front of the marker ───────────────────────────────────

/// A run whose margins no longer fit before the terminal deadline marks
/// nothing and invokes nothing.
///
/// One block either side of the boundary the signed policy measures. The
/// late case is the one a client could otherwise force by withholding
/// its accepted job until compute can no longer earn payment.
#[tokio::test]
async fn the_last_height_the_margins_fit_is_the_last_that_may_run() {
    for (height, may_run) in [(LAST_DISPATCH, true), (LAST_DISPATCH + 1, false)] {
        let dir = temp();
        // Acceptance happened at the earlier phase boundary. Only after
        // that durable signature exists does the watcher catch the journal
        // up to the dispatch boundary under test.
        let mut store = store_at(dir.path(), CURSOR).await;
        let id = accept(&mut store, 1).await;
        advance(&mut store, height).await;
        let service = serving(store);
        let backend = CountingBackend::new(Answer::Transcript);
        let outcome = run_accepted_work(&service, &ready_at(height), &backend, id, None).await;

        if may_run {
            assert!(
                matches!(outcome, Ok(RunOutcome::Completed { .. })),
                "at {height} the margins still fit: {outcome:?}",
            );
            assert_eq!(backend.calls(), 1);
            continue;
        }
        let Err(RunError::Store(hellas_channel::work_store::WorkStoreError::Channel(
            hellas_channel::work_store::ChannelStateError::DispatchLate { .. },
        ))) = outcome
        else {
            panic!("at {height} the margins do not fit: {outcome:?}");
        };
        assert_eq!(backend.calls(), 0, "nothing was invoked");
        assert_eq!(
            phase_of(&service).await,
            Some(JobPhase::Accepted),
            "and nothing was marked",
        );
    }
}

/// A job with no provider co-signature does not run.
#[tokio::test]
async fn a_job_that_was_never_co_signed_does_not_run() {
    let dir = temp();
    let mut store = store_at(dir.path(), CURSOR).await;
    let authorization = authorization(1);
    let id = work_id(ready().channel(), &authorization);
    commit(
        &mut store,
        ChannelRecord::JobProposed {
            selection: None,
            authorization,
            client_signature: client().sign(hellas_channel::test_support::channel::job_consent(
                id,
                hellas_kernel::Side::A,
            )),
            prepared_input: bundle_bytes(1).into(),

            retained_tree: None,
        },
    )
    .await;
    let service = serving(store);
    let backend = CountingBackend::new(Answer::Transcript);

    let outcome = run_accepted_work(&service, &ready(), &backend, id, None).await;
    assert!(
        matches!(
            outcome,
            Err(RunError::NotAccepted {
                phase: JobPhase::HalfSigned
            })
        ),
        "unexpected outcome: {outcome:?}",
    );
    assert_eq!(backend.calls(), 0);

    // An unaccepted provider scope is discarded on restart. A retry stages
    // the same declared closure before its co-signature authorizes execution.
    close_content(&service).await;
    drop(service);
    let mut store = store_at(dir.path(), CURSOR).await;
    hellas_channel::test_support::channel::seed_content(
        &mut store,
        authorization,
        bundle_bytes(1).into(),
    )
    .await;
    commit(
        &mut store,
        ChannelRecord::JobAccepted {
            work_id: id,
            provider_signature: provider().sign(
                hellas_channel::test_support::channel::job_consent(id, hellas_kernel::Side::B),
            ),

            retained_tree: None,
        },
    )
    .await;
    let service = serving(store);
    assert!(
        matches!(
            run_accepted_work(&service, &ready(), &backend, id, None).await,
            Ok(RunOutcome::Completed { .. })
        ),
        "the same job co-signed runs",
    );
}

/// A run named for another job finds nothing to run.
#[tokio::test]
async fn a_run_named_for_another_job_finds_nothing() {
    let dir = temp();
    let mut store = store_at(dir.path(), CURSOR).await;
    let id = accept(&mut store, 1).await;
    let service = serving(store);
    let backend = CountingBackend::new(Answer::Transcript);

    let other = work_id(ready().channel(), &authorization(2));
    assert_ne!(other, id);
    let outcome = run_accepted_work(&service, &ready(), &backend, other, None).await;
    assert!(
        matches!(outcome, Err(RunError::NoSuchJob)),
        "unexpected outcome: {outcome:?}",
    );
    assert_eq!(backend.calls(), 0);
}

/// A readiness that is not this endpoint's own does not admit a
/// dispatch.
#[tokio::test]
async fn a_dispatch_is_decided_against_this_endpoints_own_channel() {
    let dir = temp();
    let mut store = store_at(dir.path(), CURSOR).await;
    let id = accept(&mut store, 1).await;
    let mut endpoint = endpoint(store);

    // MUTATION: a readiness decided under another execution policy —
    // other measured margins, and therefore another dispatch gate.
    let other = ready_of(descriptor_with(other_work_policy()), CURSOR);
    let refused = endpoint.begin_run(id, &other, current()).await;
    assert!(
        matches!(refused, Err(RunError::Policy)),
        "unexpected answer: {refused:?}",
    );

    // The control: the endpoint's own readiness admits it.
    assert!(
        matches!(
            expect_admission(endpoint.begin_run(id, &ready(), current()).await),
            RunAdmission::Invoke(_)
        ),
        "this endpoint's own readiness admits the dispatch",
    );
}

// ── What a fault costs ────────────────────────────────────────────────

/// A backend fault ends the job and costs this client nothing.
#[tokio::test]
async fn a_backend_fault_is_not_the_clients_debt() {
    let dir = temp();
    let mut store = store_at(dir.path(), CURSOR).await;
    let id = accept(&mut store, 1).await;
    let service = serving(store);
    let backend = CountingBackend::new(Answer::Fault("the weights did not load"));

    let outcome = run_accepted_work(&service, &ready(), &backend, id, None).await;
    let Err(RunError::Backend(fault)) = outcome else {
        panic!("unexpected outcome: {outcome:?}");
    };
    assert!(fault.to_string().contains("the weights did not load"));
    assert_eq!(backend.calls(), 1);

    let (open_job, failed) = service
        .with_state(|state| {
            (
                state.jobs().next().is_some(),
                matches!(
                    state.terminals().next().map(|terminal| &terminal.outcome),
                    Some(TerminalOutcome::Failed { .. })
                ),
            )
        })
        .await
        .expect("the endpoint is reachable");
    assert!(!open_job, "the job was ended");
    assert!(
        failed,
        "the job rests at a failed terminal the provider bears itself",
    );
}

/// A transcript that is not this job's is not signed, and ends the job.
#[tokio::test]
async fn a_backend_that_answers_the_wrong_question_signs_nothing() {
    for answer in [Answer::ForAnotherRequest(2), Answer::UnderAnotherKey(0x23)] {
        let dir = temp();
        let mut store = store_at(dir.path(), CURSOR).await;
        let id = accept(&mut store, 1).await;
        let service = serving(store);
        let backend = CountingBackend::new(answer);

        let outcome = run_accepted_work(&service, &ready(), &backend, id, None).await;
        assert!(
            matches!(outcome, Err(RunError::Transcript(_))),
            "unexpected outcome: {outcome:?}",
        );
        assert_eq!(backend.calls(), 1);

        assert!(
            service
                .with_state(|state| state.jobs().next().is_none())
                .await
                .expect("the endpoint is reachable"),
            "the job was ended",
        );

        // Nothing was signed: reopening finds no result on the disk.
        close_content(&service).await;
        drop(service);
        let recovered = store_at(dir.path(), CURSOR).await;
        assert!(recovered.state().jobs().next().is_none());
    }
}

// ── Fixture plumbing ──────────────────────────────────────────────────

fn expect_outcome(outcome: Result<RunOutcome, RunError>) -> RunOutcome {
    match outcome {
        Ok(outcome) => outcome,
        Err(error) => panic!("the run answers: {error}"),
    }
}

fn expect_admission(admission: Result<RunAdmission, RunError>) -> RunAdmission {
    match admission {
        Ok(admission) => admission,
        Err(error) => panic!("the run is admitted: {error}"),
    }
}

// ── Canonical chain objects, spelled out ──────────────────────────────
