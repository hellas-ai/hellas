//! One channel's durable ledger: what survives a crash, what a restart
//! may still do, and what it may never do twice.
//!
//! Every crash here is a real one: the store is dropped, its files are
//! left exactly as they were, and a new store is opened over them. The
//! assertions are about the second process — never about what the first
//! one intended.

use hellas_channel::test_support::channel as fixture;
use hellas_channel::test_support::channel::{
    client, network, payload_at, provider, transcript_for as transcript_of,
};
use hellas_private::StoreLocation;
use hellas_rpc::protocol::invocation::{InvocationRequest, PreparedInvocation};

use hellas_auth::Digest;
use hellas_channel::model::work::{
    PaidChannel, PaidChannelPolicy, PaidWorkError, PaymentBindingV1, PrivateRecord as _,
    WorkAuthorization, WorkResult, decode_transcript, encode_transcript, next_payment,
    payment_binding_digest, private_policy_commitment, result_digest, work_id,
};
use hellas_channel::work_store::channel::funding::{Clock, FinalizedHeight};
use hellas_channel::work_store::journal::{Journal, JournalError};
use hellas_channel::work_store::{
    ChannelRecord, ChannelStateError, ChannelStore, JobPhase, JobState, SetupOrigin,
    TerminalOutcome, WorkStoreError,
};
use hellas_kernel::{
    ChannelTerms, EdgeId, Encode as _, LaneCert, PartyAuth, PayloadHash, Secp256k1Verifier, Side,
    Sig, TermsHash,
};
use hellas_rpc::OutputEventEnvelope;

mod support;
use support::temp;

// ── Fixture ───────────────────────────────────────────────────────────

const PRICE: u64 = 10;
/// Two jobs' worth of credit, and not three: a limit that is a multiple
/// of the price cannot tell "at the limit" from "one job short of it".
const COMPUTE_LIMIT: u64 = 25;
const DELIVERY_LIMIT: u64 = 25;
const PAYMENT_VALUE: u64 = 1_000;
const SALT: [u8; 32] = [0x5a; 32];

fn channel_policy() -> PaidChannelPolicy {
    limits(COMPUTE_LIMIT, DELIVERY_LIMIT)
}

const fn limits(compute: u64, delivery: u64) -> PaidChannelPolicy {
    hellas_channel::test_support::channel::credit_policy(compute, delivery)
}

fn terms_for(policy: PaidChannelPolicy) -> ChannelTerms {
    let mut terms = fixture::payment_terms();
    terms.side[0].cap = PAYMENT_VALUE;
    terms.private_policy_commitment = private_policy_commitment(network(), &SALT, &policy);
    terms
}

fn channel_on(edge: EdgeId) -> PaidChannel {
    channel_with(edge, channel_policy())
}

/// A channel whose credit policy is the one it commits to, so a test
/// can move one limit without moving the other.
fn channel_with(edge: EdgeId, policy: PaidChannelPolicy) -> PaidChannel {
    let mut terms = terms_for(policy);
    terms.timing.admission = 160;
    terms.timing.dispatch = 38;
    terms.timing.evidence = 201;
    match PaidChannel::new(network(), edge, terms, &SALT, policy) {
        Ok(channel) => channel,
        Err(error) => panic!("the fixture channel opens: {error}"),
    }
}

fn channel() -> PaidChannel {
    channel_on(EdgeId::from_bytes([0xe1; 32]))
}

async fn open(root: &std::path::Path, role: hellas_kernel::Side) -> ChannelStore {
    open_on(root, channel(), role).await
}

async fn open_on(
    root: &std::path::Path,
    channel: PaidChannel,
    role: hellas_kernel::Side,
) -> ChannelStore {
    let content = hellas_channel::test_support::channel::content_store(root).await;
    let origin = origin_of(&channel);
    let location = StoreLocation::for_test(root);
    let store = match ChannelStore::open(
        &location,
        channel,
        role,
        origin,
        content.clone(),
        &Secp256k1Verifier::new(),
    )
    .await
    {
        Ok(store) => store,
        Err(error) => panic!("the fixture store opens: {error}"),
    };
    content.finish_recovery().await.unwrap();
    store
}

/// Where a fixture channel was opened: the block before the one a
/// client records its receipt at, so a fixture cursor record is the
/// contiguous next block and nothing has to be skipped to reach it.
fn origin_of(channel: &PaidChannel) -> SetupOrigin {
    SetupOrigin {
        edge: channel.edge(),
        height: RECEIPT_HEIGHT - 1,
        payload: payload_at(RECEIPT_HEIGHT - 1),
    }
}

fn payload(digest: Digest) -> PayloadHash {
    PayloadHash::from_bytes(digest.into_bytes())
}

// ── The prepared inputs a job executes from ───────────────────────────

/// One job's request. The nonce moves with the proposal nonce, so two
/// jobs on one channel are two different prepared bundles.
fn invocation_request(nonce: u64) -> InvocationRequest {
    let mut request = fixture::invocation_request(0);
    request.nonce[..8].copy_from_slice(&nonce.to_be_bytes());
    request
}
fn bundle(nonce: u64) -> PreparedInvocation {
    let mut prepared = fixture::bundle(0);
    prepared.request = invocation_request(nonce);
    prepared
}
fn terminal_result(
    channel: &PaidChannel,
    authorization: &WorkAuthorization,
    events: &[OutputEventEnvelope],
) -> Result<WorkResult, PaidWorkError> {
    hellas_channel::job::paid_terminal_result(
        channel,
        authorization,
        &fixture::work_policy(),
        &bundle(authorization.proposal_nonce),
        events,
    )
}

fn bundle_bytes(nonce: u64) -> Vec<u8> {
    match bundle(nonce).canonical_bytes() {
        Ok(bytes) => bytes,
        Err(error) => panic!("the fixture bundle encodes: {error}"),
    }
}

fn spool(transcript: &[OutputEventEnvelope]) -> Vec<u8> {
    match encode_transcript(transcript) {
        Ok(bytes) => bytes,
        Err(error) => panic!("the fixture transcript encodes: {error}"),
    }
}

/// Everything one job's records are built from, at one ledger position.
struct Job {
    input: Vec<u8>,
    authorization: WorkAuthorization,
    work_id: Digest,
    consents: [PayloadHash; 2],
    result: WorkResult,
    transcript: Vec<OutputEventEnvelope>,
    binding: PaymentBindingV1,
    certificate: LaneCert,
}

fn job_at(channel: &PaidChannel, nonce: u64, credited: u64) -> Job {
    job_for(channel, Side::B, nonce, PRICE, credited)
}

fn job_for(channel: &PaidChannel, worker: Side, nonce: u64, price: u64, credited: u64) -> Job {
    let producer = hellas_auth::ProducerSigningKey::from_secret_bytes(
        [if worker == Side::A { 0x21 } else { 0x22 }; 32],
    )
    .unwrap();
    let mut input = bundle(nonce);
    input.request.runner_public_key = producer.public_key();
    let policy = fixture::work_policy();
    let authorization = hellas_channel::job::propose(
        channel,
        worker,
        &policy,
        price,
        &input,
        nonce,
        fixture::anchor_at(origin_of(channel).height),
    )
    .unwrap();
    let work_id = work_id(channel, &authorization);
    let transcript = fixture::transcript_chunks(
        &input.request,
        &[&[101, 102, 103]],
        &producer,
        fixture::PROMPT_TOKENS,
        Digest::from_bytes([0x77; 32]),
    );
    let result = hellas_channel::job::paid_terminal_result(
        channel,
        &authorization,
        &policy,
        &input,
        &transcript,
    )
    .unwrap();
    let (certificate, binding) = match next_payment(channel, &authorization, &result, credited) {
        Ok(payment) => payment,
        Err(error) => panic!("the fixture payment builds: {error}"),
    };
    Job {
        input: input.canonical_bytes().unwrap(),
        authorization,
        work_id,
        consents: Side::ALL.map(|side| channel.job_consent(work_id, side)),
        result,
        transcript,
        binding,
        certificate,
    }
}

fn ephemeral_job_at(channel: &PaidChannel, nonce: u8, credited: u64) -> Job {
    let input = fixture::fetch_bundle(nonce);
    let transcript = fixture::fetch_transcript(&input);
    let authorization = hellas_channel::job::propose(
        channel,
        hellas_kernel::Side::B,
        &fixture::fetch_policy(),
        fixture::fixed_price(),
        &input,
        u64::from(nonce),
        fixture::anchor_at(origin_of(channel).height),
    )
    .unwrap();
    let work_id = work_id(channel, &authorization);
    let result = hellas_channel::job::paid_terminal_result(
        channel,
        &authorization,
        &fixture::fetch_policy(),
        &input,
        &transcript,
    )
    .unwrap();
    let (certificate, binding) = next_payment(channel, &authorization, &result, credited).unwrap();
    Job {
        input: input.canonical_bytes().unwrap(),
        authorization,
        work_id,
        consents: Side::ALL.map(|side| channel.job_consent(work_id, side)),
        result,
        transcript,
        binding,
        certificate,
    }
}

fn party_signer(side: Side) -> hellas_kernel::Secp256k1Signer {
    match side {
        Side::A => client(),
        Side::B => provider(),
    }
}

impl Job {
    fn proposed(&self) -> ChannelRecord {
        ChannelRecord::JobProposed {
            selection: None,
            authorization: self.authorization,
            client_signature: party_signer(self.authorization.worker.other())
                .sign(self.consents[self.authorization.worker.other().index()]),
            prepared_input: self.input.clone().into(),

            retained_tree: None,
        }
    }

    fn accepted(&self) -> ChannelRecord {
        ChannelRecord::JobAccepted {
            work_id: self.work_id,
            provider_signature: party_signer(self.authorization.worker)
                .sign(self.consents[self.authorization.worker.index()]),

            retained_tree: None,
        }
    }

    fn result_record(&self, channel: &PaidChannel) -> ChannelRecord {
        ChannelRecord::JobResult {
            work_id: self.work_id,
            result: self.result,
            provider_signature: party_signer(self.authorization.worker)
                .sign(payload(result_digest(channel, &self.result))),
            transcript: spool(&self.transcript).into(),

            retained_tree: None,
        }
    }

    fn paid(&self, channel: &PaidChannel) -> ChannelRecord {
        ChannelRecord::JobTerminated {
            work_id: self.work_id,
            outcome: TerminalOutcome::Certified {
                settlement: None,
                signed_result: Box::new((
                    self.result,
                    party_signer(self.authorization.worker)
                        .sign(payload(result_digest(channel, &self.result))),
                )),
                certificate: self.certificate,
                binding: Box::new(self.binding),
                binding_signature: party_signer(self.authorization.worker.other())
                    .sign(payload(payment_binding_digest(channel, &self.binding))),
                certificate_signature: party_signer(self.authorization.worker.other())
                    .sign(self.certificate.digest(channel.network())),
            },
        }
    }
}

/// The provider's whole sequence for one job, in order.
async fn provider_sequence(channel: &PaidChannel, job: &Job) -> Vec<ChannelRecord> {
    vec![
        job.proposed(),
        job.accepted(),
        ChannelRecord::JobRunning {
            work_id: job.work_id,
        },
        job.result_record(channel),
        ChannelRecord::PlaintextReleased {
            work_id: job.work_id,
        },
        job.paid(channel),
    ]
}

/// The client's whole sequence for the same job.
///
/// It opens with a cursor because a client records a receipt against a
/// finalized height: the terminal deadline is what a late delivery is
/// late against, and a journal with no processed block cannot say.
async fn client_sequence(channel: &PaidChannel, job: &Job) -> Vec<ChannelRecord> {
    vec![
        job.proposed(),
        job.accepted(),
        cursor_at(RECEIPT_HEIGHT),
        job.result_record(channel),
        ChannelRecord::ResultVerified {
            work_id: job.work_id,
        },
        job.paid(channel),
    ]
}

/// A finalized height inside every fixture job's terminal deadline.
const RECEIPT_HEIGHT: u64 = 150;

/// One certified read of the live, uncontested fixture channel at
/// `height`, stamped one second per height.
fn cursor_at(height: u64) -> ChannelRecord {
    ChannelRecord::Anchored {
        recent: true,
        height,
        payload: payload_at(height),
        pending: None,
    }
}

/// Moves one store's cursor to `height` with one read.
async fn advance(store: &mut ChannelStore, height: u64) {
    if store.state().cursor().0 < height {
        commit_all(store, &[cursor_at(height)]).await;
    }
}

// Funding tests stage their actual fixtures through the common upload engine
// before asking the real journal to validate and commit the transition.
async fn commit_with_content<'a, V: hellas_kernel::SigVerifier>(
    store: &'a mut ChannelStore,
    record: ChannelRecord,
    verifier: &V,
) -> Result<&'a hellas_channel::work_store::Channel, WorkStoreError> {
    if let ChannelRecord::JobProposed {
        authorization,
        prepared_input,
        ..
    } = &record
    {
        fixture::seed_content(store, *authorization, prepared_input.clone()).await;
    }
    store.commit(record, verifier).await
}

fn durable_state(
    state: &hellas_channel::work_store::Channel,
) -> hellas_channel::work_store::Channel {
    let mut state = state.clone();
    for job in state.book.jobs.values_mut() {
        job.prepared_input = Default::default();
        job.transcript = Default::default();
    }
    state
}

async fn commit_all(store: &mut ChannelStore, records: &[ChannelRecord]) {
    let verifier = Secp256k1Verifier::new();
    for record in records {
        if let Err(error) = commit_with_content(store, record.clone(), &verifier).await {
            panic!("the fixture record commits: {error}");
        }
    }
}

#[tokio::test]
async fn both_payers_reuse_a_nonce_and_keep_independent_certificates_after_rotation() {
    let mut policy = channel_policy();
    policy.b = policy.a;
    let mut terms = *channel().payment_terms();
    terms.private_policy_commitment = private_policy_commitment(network(), &SALT, &policy);
    terms.side[1].cap = 2 * PRICE;
    terms.side[0].job_price_max = 2 * PRICE;
    let channel = PaidChannel::new(network(), channel().edge(), terms, &SALT, policy).unwrap();
    let root = temp();
    let mut store = open_on(root.path(), channel.clone(), Side::B).await;
    let work_b = job_for(&channel, Side::B, 1, PRICE, 0);
    let work_a = job_for(&channel, Side::A, 1, 2 * PRICE, 0);
    commit_all(&mut store, &provider_sequence(&channel, &work_b).await).await;
    commit_all(&mut store, &client_sequence(&channel, &work_a).await).await;
    store.rotate().await.unwrap();
    store.content_store().close().await;
    drop(store);
    let store = open_on(root.path(), channel, Side::B).await;
    for (payer, job) in [(Side::A, &work_b), (Side::B, &work_a)] {
        assert_eq!(store.state().proposal_nonce_high_water(payer), 1);
        assert_eq!(
            store.state().ledger(payer).credited_cumulative(),
            job.authorization.price
        );
        assert_eq!(
            store.state().banked_certificate(payer).unwrap().0,
            job.certificate
        );
    }
}

#[tokio::test]
async fn a_settled_short_acknowledgement_accounts_for_one_receipt() {
    use hellas_channel::work::PaymentError;
    use hellas_rpc::pb::work::{
        AdmitCertificateResponse, WorkSettledShort, admit_certificate_response::Outcome,
    };

    let root = temp();
    let ready = fixture::ready();
    let channel = ready.channel();
    let mut store = open_on(root.path(), channel.clone(), Side::A).await;
    let first = job_at(channel, 1, 0);
    let second = job_at(channel, 2, PRICE);
    for job in [&first, &second] {
        commit_all(&mut store, &client_sequence(channel, job).await).await;
    }
    let first_deadlines = channel.deadlines(&first.authorization).unwrap();
    let prune_at = first_deadlines
        .terminal
        .get()
        .saturating_add(channel.payment_terms().timing.evidence)
        .max(first_deadlines.payment.get())
        + 1;
    let payment = fixture::payment_object();
    let observed = hellas_channel::model::setup::ObservedChannel {
        settlement: None,
        height: prune_at,
        certified_at_ms: fixture::now_ms(),
        payload: payload_at(prune_at),
        payment: Some(&payment),
        record: None,
    };
    hellas_channel::work_close::observe(
        &mut store,
        &observed,
        &Secp256k1Verifier::new(),
        hellas_channel::test_support::current(),
    )
    .await
    .unwrap();
    assert!(store.state().terminal_by_id(first.work_id).is_none());
    let endpoint = fixture::endpoint(ready, store, client()).unwrap();
    let acknowledge = |paid| {
        endpoint.acknowledged(
            second.work_id,
            &AdmitCertificateResponse {
                outcome: Some(Outcome::SettledShort(WorkSettledShort {
                    signed_cumulative: 2 * PRICE,
                    paid,
                    shortfall: 1,
                })),
            },
        )
    };
    assert!(matches!(
        acknowledge(PRICE - 1),
        Err(PaymentError::SettledShort { shortfall: 1, .. })
    ));
    for paid in [0, 2 * PRICE - 1, u64::MAX] {
        assert!(matches!(
            acknowledge(paid),
            Err(PaymentError::Malformed("settled receipt amounts"))
        ));
    }
}

fn ch_err<T>(r: Result<T, WorkStoreError>) -> ChannelStateError {
    match r {
        Err(WorkStoreError::Channel(e)) => e,
        _ => panic!("expected ChannelStateError"),
    }
}
async fn open_tmp(ch: PaidChannel, role: Side) -> (tempfile::TempDir, ChannelStore) {
    let dir = temp();
    let store = open_on(dir.path(), ch, role).await;
    (dir, store)
}

fn assert_no_payloads(root: &std::path::Path, needles: &[&[u8]]) {
    for e in std::fs::read_dir(root).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            assert_no_payloads(&p, needles);
        } else {
            let b = std::fs::read(&p).unwrap();
            assert!(needles.iter().all(|n| !b.windows(n.len()).any(|w| w == *n)));
        }
    }
}

fn answer(ch: &PaidChannel, rec: &hellas_kernel::ChannelRecord) -> hellas_kernel::Move {
    let (edge, terms) = (
        ch.edge(),
        hellas_kernel::Terms::channel(*ch.payment_terms()),
    );
    let d = hellas_kernel::concede_digest(network(), edge, terms.hash(), rec.start_id, Side::B);
    let auth = PartyAuth::owner(provider().sign(d));
    let action = hellas_kernel::ChannelAction::Concede {
        start_id: rec.start_id,
        side: Side::B,
        auth,
    };
    hellas_kernel::Move {
        edge,
        terms,
        action,
    }
}

struct AcceptAll;
impl hellas_kernel::SigVerifier for AcceptAll {
    fn verify_sig(&self, _: Sig, _: hellas_kernel::Key, _: PayloadHash) -> bool {
        true
    }
}

#[tokio::test]
async fn metadata_journal_never_leaks_payloads_and_credits_after_restart() {
    let (ch, v) = (channel(), Secp256k1Verifier::new());
    let job = ephemeral_job_at(&ch, 1, 0);
    let seq = provider_sequence(&ch, &job).await;
    let out = spool(&job.transcript);
    let needles = [&job.input[..], &out[..], job.transcript[0].payload()];

    let dir = temp();
    let mut s = open(dir.path(), Side::B).await;
    let mut bad = job.proposed();
    if let ChannelRecord::JobProposed { prepared_input, .. } = &mut bad {
        prepared_input.clear();
    }
    assert!(commit_with_content(&mut s, bad, &v).await.is_err() && s.is_empty());
    for rec in &seq[..5] {
        commit_with_content(&mut s, rec.clone(), &v).await.unwrap();
        assert_no_payloads(dir.path(), &needles);
    }
    s.rotate().await.unwrap();
    assert_no_payloads(dir.path(), &needles);
    s.content_store().close().await;
    drop(s);

    let mut s = open(dir.path(), Side::B).await;
    let a = s.state().job_by_id(job.work_id).unwrap();
    assert!(a.prepared_input().is_empty() && a.transcript().is_empty());
    commit_with_content(&mut s, job.paid(&ch), &v)
        .await
        .unwrap();
    s.rotate().await.unwrap();
    assert_no_payloads(dir.path(), &needles);
    s.content_store().close().await;
    drop(s);
    let s = open(dir.path(), Side::B).await;
    assert_eq!(s.state().ledger(Side::A).credited_cumulative(), PRICE);
}

#[tokio::test]
async fn transcript_result_binding_and_restart_recovery() {
    let (ch, v) = (channel(), Secp256k1Verifier::new());
    let job = job_at(&ch, 1, 0);
    let dir = temp();
    let mut s = open(dir.path(), Side::B).await;
    let c_sig = client().sign(job.consents[0]);
    for bad in [bundle_bytes(2), vec![0xff; 8]] {
        let rec = ChannelRecord::JobProposed {
            selection: None,
            authorization: job.authorization,
            client_signature: c_sig,
            prepared_input: bad.into(),
            retained_tree: None,
        };
        let err = commit_with_content(&mut s, rec, &v).await;
        assert!(matches!(ch_err(err), ChannelStateError::Record(_)));
    }
    commit_all(&mut s, &[job.proposed(), job.accepted()]).await;
    let err = commit_with_content(&mut s, job.result_record(&ch), &v).await;
    assert!(matches!(ch_err(err), ChannelStateError::WrongPhase { .. }));
    commit_all(
        &mut s,
        &[ChannelRecord::JobRunning {
            work_id: job.work_id,
        }],
    )
    .await;

    let other_tr = transcript_of(&invocation_request(1), &[201, 202, 203]);
    let mut alt = job.result;
    let mut bytes = alt.canonical_output_digest.into_bytes();
    bytes[0] ^= 1;
    alt.canonical_output_digest = Digest::from_bytes(bytes);
    for (result, tr) in [(job.result, other_tr), (alt, job.transcript.clone())] {
        let provider_signature = provider().sign(payload(result_digest(&ch, &result)));
        let rec = ChannelRecord::JobResult {
            work_id: job.work_id,
            result,
            provider_signature,
            transcript: spool(&tr).into(),
            retained_tree: None,
        };
        let err = commit_with_content(&mut s, rec, &v).await;
        assert!(matches!(
            ch_err(err),
            ChannelStateError::WrongChannel { .. }
        ));
    }
    commit_with_content(&mut s, job.result_record(&ch), &v)
        .await
        .unwrap();
    s.content_store().close().await;
    drop(s);

    let mut rec = open(dir.path(), Side::B).await;
    rec.load_retained_content(job.work_id).await.unwrap();
    let active = rec.state().jobs().next().unwrap();
    assert_eq!(active.phase(), JobPhase::Ready);
    assert_eq!(active.prepared_input(), bundle_bytes(1).as_slice());
    let events = decode_transcript(active.transcript(), 1 << 20).unwrap();
    assert_eq!(
        terminal_result(&ch, &job.authorization, &events),
        Ok(job.result)
    );
}

#[tokio::test]
async fn deadlines_cursor_and_verdict_gates() {
    let (ch, v) = (channel(), Secp256k1Verifier::new());
    let job = job_at(&ch, 1, 0);
    let dl = ch.deadlines(&job.authorization).unwrap();
    let dir = temp();
    let mut s = open(dir.path(), Side::B).await;
    let a = RECEIPT_HEIGHT - 1;
    assert_eq!(s.state().cursor(), (a, payload_at(a)));
    let bad = SetupOrigin {
        edge: EdgeId::from_bytes([0x5e; 32]),
        height: a,
        payload: payload_at(a),
    };
    let loc = StoreLocation::for_test(dir.path().join("x").as_path());
    let err = ChannelStore::open(&loc, ch.clone(), Side::A, bad, s.content_store(), &v).await;
    assert!(matches!(
        ch_err(err),
        ChannelStateError::WrongChannel { .. }
    ));
    commit_all(&mut s, &[cursor_at(a + 1)]).await;
    let err = commit_with_content(&mut s, cursor_at(a), &v).await;
    assert!(matches!(
        ch_err(err),
        ChannelStateError::CursorBehind { .. }
    ));
    let fork = ChannelRecord::Anchored {
        recent: true,
        height: a + 1,
        payload: [9; 32],
        pending: None,
    };
    let err = commit_with_content(&mut s, fork, &v).await;
    assert!(matches!(
        ch_err(err),
        ChannelStateError::CursorNotContiguous { .. }
    ));
    let pend = fixture::contest_at(ch.edge(), RECEIPT_HEIGHT);
    let rec = ChannelRecord::Anchored {
        recent: true,
        height: a + 2,
        payload: payload_at(a + 2),
        pending: Some(pend),
    };
    commit_all(&mut s, &[rec]).await;
    assert!(
        commit_with_content(&mut s, cursor_at(a + 3), &v)
            .await
            .is_err()
    );

    // Acceptance, dispatch, terminal & payment deadline boundaries.
    let ah = dl.acceptance.get() + 1;
    let (_d, mut s) = open_tmp(ch.clone(), Side::B).await;
    advance(&mut s, ah).await;
    commit_all(&mut s, &[job.proposed()]).await;
    let err = commit_with_content(&mut s, job.accepted(), &v).await;
    let (wn, wd) = (
        FinalizedHeight(ah).diagnostic(),
        FinalizedHeight(dl.acceptance.get()).diagnostic(),
    );
    assert!(
        matches!(err, Err(WorkStoreError::Channel(ChannelStateError::AcceptanceLate { now, deadline })) if now == wn && deadline == wd)
    );

    let (_d, mut s) = open_tmp(ch.clone(), Side::B).await;
    commit_all(&mut s, &[job.proposed(), job.accepted()]).await;
    advance(&mut s, dl.dispatch.get() + 1).await;
    let run = ChannelRecord::JobRunning {
        work_id: job.work_id,
    };
    assert!(matches!(
        commit_with_content(&mut s, run, &v).await,
        Err(WorkStoreError::Channel(
            ChannelStateError::DispatchLate { .. }
        ))
    ));

    // Each step is still allowed at its deadline and refused one block later.
    let (_d, mut s) = open_tmp(ch.clone(), Side::A).await;
    commit_all(&mut s, &[job.proposed(), job.accepted()]).await;
    advance(&mut s, dl.terminal.get() + 1).await;
    let err = commit_with_content(&mut s, job.result_record(&ch), &v).await;
    assert!(matches!(ch_err(err), ChannelStateError::ReceiptLate { .. }));
    let (_d, mut s) = open_tmp(ch.clone(), Side::A).await;
    commit_all(&mut s, &[job.proposed(), job.accepted()]).await;
    advance(&mut s, dl.terminal.get()).await;
    let verified = ChannelRecord::ResultVerified {
        work_id: job.work_id,
    };
    commit_all(&mut s, &[job.result_record(&ch), verified]).await;
    advance(&mut s, dl.payment.get()).await;
    commit_all(&mut s, &[job.paid(&ch)]).await;

    // Verdict role/phase gate + payment deadline.
    let (_d, mut ps) = open_tmp(ch.clone(), Side::B).await;
    commit_all(&mut ps, &provider_sequence(&ch, &job).await[..4]).await;
    let ver = ChannelRecord::ResultVerified {
        work_id: job.work_id,
    };
    assert!(matches!(
        commit_with_content(&mut ps, ver.clone(), &v).await,
        Err(WorkStoreError::Channel(ChannelStateError::WrongRole { .. }))
    ));
    let cseq = client_sequence(&ch, &job).await;
    let (_d, mut cs) = open_tmp(ch.clone(), Side::A).await;
    commit_all(&mut cs, &cseq[..3]).await;
    assert!(matches!(
        commit_with_content(&mut cs, ver.clone(), &v).await,
        Err(WorkStoreError::Channel(
            ChannelStateError::WrongPhase { .. }
        ))
    ));
    commit_all(&mut cs, &cseq[3..4]).await;
    assert!(
        commit_with_content(&mut cs, job.paid(&ch), &v)
            .await
            .is_err()
    );
    commit_all(&mut cs, &cseq[4..5]).await;
    let before = cs.len();
    commit_with_content(&mut cs, ver, &v).await.unwrap();
    assert_eq!(
        (cs.len(), cs.state().jobs().next().map(JobState::phase)),
        (before, Some(JobPhase::Verified))
    );
    advance(&mut cs, dl.payment.get() + 1).await;
    assert!(matches!(
        commit_with_content(&mut cs, job.paid(&ch), &v).await,
        Err(WorkStoreError::Channel(
            ChannelStateError::PaymentLate { .. }
        ))
    ));
}

#[tokio::test]
async fn concurrent_jobs_credit_and_restart_indeterminacy() {
    let (ch, v) = (channel(), Secp256k1Verifier::new());

    // Monotonic nonces + interrupted JobRunning stays indeterminate across restart.
    let dir = temp();
    let j2 = job_at(&ch, 2, 0);
    {
        let mut s = open(dir.path(), Side::B).await;
        commit_all(&mut s, &[j2.proposed()]).await;
        let err = commit_with_content(&mut s, job_at(&ch, 1, 0).proposed(), &v).await;
        assert!(matches!(ch_err(err), ChannelStateError::StaleNonce { .. }));
        commit_all(
            &mut s,
            &[
                j2.accepted(),
                ChannelRecord::JobRunning {
                    work_id: j2.work_id,
                },
            ],
        )
        .await;
        s.content_store().close().await;
    }
    let mut s = open(dir.path(), Side::B).await;
    assert!(s.state().is_indeterminate());
    let err = commit_with_content(&mut s, j2.result_record(&ch), &v).await;
    assert!(matches!(ch_err(err), ChannelStateError::Indeterminate));
    let end = ChannelRecord::JobTerminated {
        work_id: j2.work_id,
        outcome: TerminalOutcome::Indeterminate,
    };
    commit_with_content(&mut s, end, &v).await.unwrap();
    assert!(!s.state().is_indeterminate());

    // Compute, delivery, and funded-capacity credit bounds.
    let tc = channel_with(EdgeId::from_bytes([0xe5; 32]), limits(PRICE - 1, 1_000));
    let (_d, mut s) = open_tmp(tc.clone(), Side::B).await;
    let err = commit_with_content(&mut s, job_at(&tc, 1, 0).proposed(), &v).await;
    assert!(matches!(
        ch_err(err),
        ChannelStateError::OverCredit {
            ledger: "compute",
            ..
        }
    ));
    let td = channel_with(EdgeId::from_bytes([0xe3; 32]), limits(1_000, PRICE - 1));
    let (_d, mut s) = open_tmp(td.clone(), Side::B).await;
    let jd = job_at(&td, 1, 0);
    commit_all(&mut s, &provider_sequence(&td, &jd).await[..4]).await;
    let rel = ChannelRecord::PlaintextReleased {
        work_id: jd.work_id,
    };
    assert!(matches!(
        commit_with_content(&mut s, rel, &v).await,
        Err(WorkStoreError::Channel(ChannelStateError::OverCredit {
            ledger: "delivery",
            ..
        }))
    ));

    let mut terms = *ch.payment_terms();
    terms.side[0].cap = PRICE + PRICE / 2;
    let cap_ch = PaidChannel::new(network(), ch.edge(), terms, &SALT, channel_policy()).unwrap();
    let (_d, mut s) = open_tmp(cap_ch.clone(), Side::B).await;
    let (a, b) = (job_at(&cap_ch, 1, 0), job_at(&cap_ch, 2, 0));
    commit_all(&mut s, &[a.proposed()]).await;
    let err = commit_with_content(&mut s, b.proposed(), &v).await;
    assert!(matches!(
        ch_err(err),
        ChannelStateError::OverCredit {
            ledger: "capacity",
            used: 0,
            reserved: PRICE,
            ..
        }
    ));
    // Paying for a job spends the capacity it reserved; it does not free it.
    commit_all(&mut s, &provider_sequence(&cap_ch, &a).await[1..]).await;
    let err = commit_with_content(&mut s, b.proposed(), &v).await;
    assert!(matches!(
        ch_err(err),
        ChannelStateError::OverCredit {
            ledger: "capacity",
            used: PRICE,
            reserved: 0,
            ..
        }
    ));

    // Concurrent interleaved jobs pay once each, survive restart & terminal pruning.
    let dir = temp();
    let (f, g) = (job_at(&ch, 1, 0), job_at(&ch, 2, PRICE));
    let mut s = open(dir.path(), Side::B).await;
    let steps = [
        f.proposed(),
        g.proposed(),
        g.accepted(),
        f.accepted(),
        ChannelRecord::JobRunning { work_id: g.work_id },
        ChannelRecord::JobRunning { work_id: f.work_id },
        g.result_record(&ch),
        f.result_record(&ch),
        ChannelRecord::PlaintextReleased { work_id: g.work_id },
        ChannelRecord::PlaintextReleased { work_id: f.work_id },
        f.paid(&ch),
        g.paid(&ch),
    ];
    commit_all(&mut s, &steps).await;
    let before = s.len();
    commit_with_content(&mut s, g.paid(&ch), &v).await.unwrap();
    assert_eq!(
        (s.len(), s.state().banked_cumulative(Side::A)),
        (before, 2 * PRICE)
    );
    let through =
        ch.deadlines(&f.authorization).unwrap().terminal.get() + ch.payment_terms().timing.evidence;
    commit_all(&mut s, &[cursor_at(through + 1)]).await;
    assert_eq!(s.state().terminals().len(), 1);
}

/// A client that reads a result and lets the payment deadline pass owes its
/// price against every later job. One that never got the result owes nothing.
#[tokio::test]
async fn only_released_work_left_unpaid_uses_up_the_clients_credit() {
    let root = temp();
    let ch = channel();
    let mut s = open(root.path(), Side::B).await;
    let (released, withheld) = (job_at(&ch, 1, 0), job_at(&ch, 2, 0));
    commit_all(&mut s, &provider_sequence(&ch, &released).await[..5]).await;
    commit_all(&mut s, &provider_sequence(&ch, &withheld).await[..4]).await;
    let payment = ch.deadlines(&released.authorization).unwrap().payment.get();
    let edge = fixture::payment_object_for(*ch.payment_terms());
    for height in [payment, payment + 1] {
        hellas_channel::work_close::observe(
            &mut s,
            &fixture::observed_at(height, &edge, None),
            &Secp256k1Verifier::new(),
            hellas_channel::test_support::current(),
        )
        .await
        .unwrap();
        let open = if height > payment { 0 } else { 2 };
        assert_eq!(s.state().jobs().count(), open);
    }
    let outcome = |job: &Job| &s.state().terminal_by_id(job.work_id).unwrap().outcome;
    assert!(matches!(
        outcome(&released),
        TerminalOutcome::ReleasedUnpaid { price: PRICE, .. }
    ));
    assert!(matches!(
        outcome(&withheld),
        TerminalOutcome::Expired { .. }
    ));

    // The debt outlives a compacted journal and a restart.
    s.rotate().await.unwrap();
    s.content_store().close().await;
    drop(s);
    let mut s = open(root.path(), Side::B).await;
    let remaining = COMPUTE_LIMIT - PRICE;
    let over = job_for(&ch, Side::B, 3, remaining + 1, 0);
    let err = commit_with_content(&mut s, over.proposed(), &Secp256k1Verifier::new()).await;
    assert!(matches!(
        ch_err(err),
        ChannelStateError::OverCredit {
            ledger: "compute",
            used: PRICE,
            reserved: 0,
            ..
        }
    ));
    commit_all(&mut s, &[job_for(&ch, Side::B, 3, remaining, 0).proposed()]).await;
}

#[tokio::test]
async fn signatures_payment_mismatches_replay_and_lock() {
    let (ch, v) = (channel(), Secp256k1Verifier::new());
    let job = job_at(&ch, 1, 0);
    let sig_res = provider().sign(payload(result_digest(&ch, &job.result)));
    let p5 = provider_sequence(&ch, &job).await[..5].to_vec();

    // Wrong-party proposal, wrong-channel proposal, and wrong-role step refused.
    let forged = ChannelRecord::JobProposed {
        selection: None,
        authorization: job.authorization,
        client_signature: provider().sign(job.consents[0]),
        prepared_input: bundle_bytes(1).into(),
        retained_tree: None,
    };
    let (_d, mut s) = open_tmp(ch.clone(), Side::B).await;
    assert!(matches!(
        commit_with_content(&mut s, forged.clone(), &v).await,
        Err(WorkStoreError::Channel(
            ChannelStateError::BadSignature { .. }
        ))
    ));
    let other = channel_on(EdgeId::from_bytes([0xe9; 32]));
    let err = commit_with_content(&mut s, job_at(&other, 1, 0).proposed(), &v).await;
    assert!(matches!(
        ch_err(err),
        ChannelStateError::WrongChannel { .. }
    ));

    // Payment binding & certificate field mismatches.
    let z = Digest::from_bytes([0x5e; 32]);
    let cases = [
        (
            "binding work_id",
            PaymentBindingV1 {
                work_id: z,
                ..job.binding
            },
            job.certificate,
        ),
        (
            "certificate cumulative",
            job.binding,
            LaneCert {
                cumulative: PRICE + 1,
                ..job.certificate
            },
        ),
        (
            "certificate terms",
            job.binding,
            LaneCert {
                terms_hash: TermsHash::from_bytes([8; 32]),
                ..job.certificate
            },
        ),
    ];
    for (field, binding, cert) in cases {
        let (_d, mut s) = open_tmp(ch.clone(), Side::B).await;
        commit_all(&mut s, &p5).await;
        let out = TerminalOutcome::Certified {
            settlement: None,
            signed_result: Box::new((job.result, sig_res)),
            certificate: cert,
            binding: Box::new(binding),
            binding_signature: client().sign(payload(payment_binding_digest(&ch, &binding))),
            certificate_signature: client().sign(cert.digest(network())),
        };
        let rec = ChannelRecord::JobTerminated {
            work_id: job.work_id,
            outcome: out,
        };
        let err = commit_with_content(&mut s, rec, &v).await;
        assert!(
            matches!(err, Err(WorkStoreError::Channel(ChannelStateError::Record(PaidWorkError::Mismatch { field: f }))) if f == field)
        );
    }

    // Reopen rechecks signatures; lock rejects second owner; no counterparty journal exists.
    let dir = temp();
    let loc = StoreLocation::for_test(dir.path());
    {
        let content = fixture::content_store(dir.path()).await;
        let mut cred = ChannelStore::open(
            &loc,
            ch.clone(),
            Side::B,
            origin_of(&ch),
            content,
            &AcceptAll,
        )
        .await
        .unwrap();
        cred.content_store().finish_recovery().await.unwrap();
        commit_with_content(&mut cred, forged, &AcceptAll)
            .await
            .unwrap();
        cred.content_store().close().await;
    }
    let content = fixture::content_store(dir.path()).await;
    let err = ChannelStore::open(&loc, ch.clone(), Side::B, origin_of(&ch), content, &v).await;
    assert!(matches!(
        ch_err(err),
        ChannelStateError::BadSignature { .. }
    ));

    let (dir, held) = open_tmp(ch.clone(), Side::B).await;
    let loc = StoreLocation::for_test(dir.path());
    let err = ChannelStore::open(
        &loc,
        ch.clone(),
        Side::B,
        origin_of(&ch),
        held.content_store(),
        &v,
    )
    .await;
    assert!(matches!(
        err,
        Err(WorkStoreError::Journal(JournalError::Locked { .. }))
    ));
    let stems = Journal::stems(&loc).unwrap();
    assert!(
        stems.iter().any(|n| n.starts_with("channel-"))
            && !stems.iter().any(|n| n.starts_with("counterparty"))
    );
}

#[tokio::test]
async fn codec_terminals_close_contest_and_rotation() {
    use hellas_channel::work_store::journal::{MAX_ACTIVE_FRAMES, MAX_ACTIVE_JOURNAL_BYTES};
    let (ch, v) = (channel(), Secp256k1Verifier::new());
    let job = job_at(&ch, 1, 0);

    // Codec exactness & malformed rejection.
    assert_eq!(WorkResult::decode(&job.result.encode()), Ok(job.result));
    let contest = fixture::contest_at(ch.edge(), RECEIPT_HEIGHT);
    let ans = answer(&ch, &contest);
    let mut raw = vec![0; ans.encoded_size()];
    ans.write_to(&mut raw);
    let resp = ChannelRecord::CloseResponded {
        answer: Box::new(ans),
    };
    assert_eq!(resp.encode(), [&[11][..], &raw].concat());
    let run = ChannelRecord::JobRunning {
        work_id: job.work_id,
    };
    let fail = ChannelRecord::JobTerminated {
        work_id: job.work_id,
        outcome: TerminalOutcome::Failed { code: 9 },
    };
    for rec in [
        cursor_at(7),
        resp,
        job.proposed(),
        job.result_record(&ch),
        run,
        job.paid(&ch),
        fail,
    ] {
        assert_eq!(ChannelRecord::decode(&rec.encode()), Ok(rec));
    }
    let paid = job.paid(&ch).encode();
    let over = [&paid[..], &[0]].concat();
    for bad in [&over[..], &paid[..paid.len() - 1], &[12], &[]] {
        assert_eq!(
            ChannelRecord::decode(bad),
            Err(ChannelStateError::Malformed)
        );
    }

    // Close cutoff, terminal refusal, contest idempotence, and bounded repeated rotation.
    let dir = temp();
    let mut s = open(dir.path(), Side::B).await;
    commit_all(&mut s, &[cursor_at(RECEIPT_HEIGHT)]).await;
    commit_all(&mut s, &provider_sequence(&ch, &job).await).await;
    assert!(matches!(
        commit_with_content(&mut s, job.accepted(), &v).await,
        Err(WorkStoreError::Channel(
            ChannelStateError::Terminated { .. }
        ))
    ));
    hellas_channel::work_close::prepare_start(&mut s, &provider())
        .await
        .unwrap();
    let err = commit_with_content(&mut s, job_at(&ch, 2, PRICE).proposed(), &v).await;
    assert!(matches!(ch_err(err), ChannelStateError::Closing { .. }));
    let h = RECEIPT_HEIGHT + 1;
    let c = hellas_kernel::ChannelRecord {
        claim: PRICE,
        lanes: [PRICE, 0],
        ..fixture::contest_at(ch.edge(), h)
    };
    let r = ChannelRecord::CloseResponded {
        answer: Box::new(answer(&ch, &c)),
    };
    assert!(s.commit(r.clone(), &v).await.is_err());
    commit_all(
        &mut s,
        &[ChannelRecord::Anchored {
            recent: true,
            height: h,
            payload: payload_at(h),
            pending: Some(c),
        }],
    )
    .await;
    s.commit(r.clone(), &v).await.unwrap();
    let len = s.len();
    s.commit(r, &v).await.unwrap();
    assert_eq!(s.len(), len);
    commit_all(
        &mut s,
        &[ChannelRecord::EdgeConsumed {
            height: h + 20,
            payload: payload_at(h + 20),
        }],
    )
    .await;
    let start = s.state().cursor().0;
    advance(&mut s, start + 2 * MAX_ACTIVE_FRAMES + 32).await;
    let exp = durable_state(s.state());
    s.content_store().close().await;
    drop(s);
    let bytes: u64 = hellas_channel::test_support::all_files(dir.path())
        .iter()
        .map(|p| std::fs::metadata(p).unwrap().len())
        .sum();
    assert!(bytes < MAX_ACTIVE_JOURNAL_BYTES);
    let reopened = open(dir.path(), Side::B).await;
    assert_eq!(durable_state(reopened.state()), exp);
    assert!(
        reopened.state().edge_consumed().is_some() && reopened.state().close_responded().is_none()
    );

    // ProposalExchange survives rotation; mutated invalid checkpoint rejected on reopen.
    let dir = temp();
    let mut s = open(dir.path(), Side::A).await;
    commit_with_content(&mut s, job.proposed(), &v)
        .await
        .unwrap();
    let ex = ChannelRecord::ProposalExchange {
        work_id: job.work_id,
        pending: true,
    };
    commit_with_content(&mut s, ex, &v).await.unwrap();
    let mut bad = durable_state(s.state());
    s.rotate().await.unwrap();
    s.content_store().close().await;
    drop(s);
    let mut s = open(dir.path(), Side::A).await;
    assert_eq!(durable_state(s.state()), bad);
    assert!(
        commit_with_content(&mut s, job_at(&ch, 2, 0).proposed(), &v)
            .await
            .is_err()
    );
    s.content_store().close().await;
    drop(s);
    bad.book.pending_proposal = Some(Digest::from_bytes([0xff; 32]));
    let loc = StoreLocation::for_test(dir.path());
    let stem = Journal::stems(&loc)
        .unwrap()
        .into_iter()
        .find(|n| n.starts_with("channel-"))
        .unwrap();
    let (id, _) = Journal::inspect(&loc, &stem).await.unwrap();
    let (mut j, _) = Journal::open_existing(&loc, &stem, id).await.unwrap();
    j.rotate(&bad.checkpoint()).await.unwrap();
    drop(j);
    let content = fixture::content_store(dir.path()).await;
    assert!(
        ChannelStore::open(&loc, ch, Side::A, origin_of(&channel()), content, &v)
            .await
            .is_err()
    );
}
