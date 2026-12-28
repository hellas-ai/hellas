//! Run one HTTP answer through both result owners at their actual delivery limits.
use super::*;
use futures::StreamExt;
use hellas_auth::test_support::{Rights, SIGNATURES, actors::PROVIDER};
use hellas_authority::{
    grant_service::{WORK_EXECUTE, allowance_resource},
    model::grant::budget::{BudgetNode, Limit, Meter, Window},
    test_support::{Allowance, Capacity, Node, accept_grant, authority, ids},
};
use hellas_channel::{
    model::work::{decode_transcript, encode_transcript},
    test_support::{channel as paid, context},
    work::{RunAdmission, WorkBackend},
};
use hellas_executor::{
    Executor, ExecutorHandle, ExecutorSpawnConfig, FetchProviderFuture, FetchProviderResponse,
    HttpResponseHead,
};
use hellas_rpc::{
    OutputEventEnvelope,
    pb::work::{
        GrantRefusalCode, StreamResultRequest, WorkRoute,
        accept_work_response::Outcome as Acceptance, work_stream_event::Outcome as Frame,
    },
};
use invocation::{
    Admission,
    fetch::FetchRoutePolicy,
    output::{self, FailureReason, Outcome},
};
use prost::Message;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

#[derive(Default)]
struct Answer(AtomicUsize);

impl HttpTransport for Answer {
    fn run(&self, _: CheckedHttpRequest) -> FetchProviderFuture<'_> {
        self.0.fetch_add(1, SeqCst);
        Box::pin(async {
            Ok(FetchProviderResponse {
                head: HttpResponseHead {
                    framing: hellas_rpc::output::HttpFraming::Length,
                    dropped_non_ascii: false,
                    status: 200,
                    headers: vec![("content-type".into(), "application/json".into())],
                },
                stream: Box::pin(futures::stream::iter([Ok(
                    br#"{"usage":{"prompt_tokens":3,"completion_tokens":2}}"#.to_vec(),
                )])),
            })
        })
    }
}
async fn executor(key: ProducerSigningKey, answer: Arc<Answer>) -> ExecutorHandle {
    let route = BoundHttpRoute::new("http", "fetch", answer).unwrap();
    Executor::spawn_configured(
        ExecutorSpawnConfig::new(Arc::new(key), Some(route)),
        context(),
    )
    .await
    .unwrap()
}

fn limit(policy: &mut InvocationPolicy, frame: u32, spool: u64) {
    let Admission::Fetch { admission } = &mut policy.admissions[0] else {
        unreachable!()
    };
    admission.route = FetchRoutePolicy::sealed_route("http", "fetch").unwrap();
    admission.limits.max_encoded_result_frame = frame;
    admission.limits.max_spool_bytes = spool;
}

async fn record_paid(frame: u32, spool: u64) -> Outcome {
    let root = tempfile::tempdir().unwrap();
    let mut policy = paid::fetch_policy();
    limit(&mut policy, frame, spool);
    let (service, ready, id) = paid::accept_fetch(root.path(), policy).await;
    let backend = executor(paid::provider_producer(), Arc::default()).await;
    let RunAdmission::Invoke(input) = service.begin_run(id, &ready).await.unwrap() else {
        unreachable!()
    };
    let request = input.invocation().request.clone();
    let before = SIGNATURES.get();
    let events = backend.execute(*input).await.unwrap();
    assert_eq!(SIGNATURES.get() - before, events.len());
    // Paid WorkResult.outcome describes payment, not HTTP success.
    service.record_result(id, &events).await.unwrap();
    output::verify(
        &request,
        &request.runner_public_key,
        &events,
        spool as usize,
    )
    .unwrap()
    .outcome
}

async fn grant(
    frame: u32,
    spool: u64,
    expected: Option<Outcome>,
) -> (u32, Vec<OutputEventEnvelope>) {
    let root = tempfile::tempdir().unwrap();
    let mut allowance = Allowance::chat(ids::ALLOWANCE, FRIEND);
    limit(
        &mut allowance.definition.policies[0].invocation_policy,
        frame,
        spool,
    );
    let answer = Arc::new(Answer::default());
    let node = Node::bootstrap(root.path())
        .with_capacity(Capacity::new(1).with_limits(vec![Limit::new(
            Meter::Requests,
            Window::Total,
            1,
        )]))
        .with_allowance(allowance)
        .with_grant(
            ids::FRIEND_GRANT,
            Rights::new(authority(), FRIEND)
                .allow(
                    WORK_EXECUTE,
                    allowance_resource(authority(), ids::ALLOWANCE),
                )
                .valid_until(UnixMillis(u64::MAX))
                .build(),
        )
        .build()
        .await
        .serve(executor(PROVIDER.node_key(), answer.clone()).await);
    let work = node.work(FRIEND, ids::FRIEND_GRANT).await;
    let proposal = node.proposal(FRIEND, ids::ALLOWANCE, 1).await;
    let response = accept_grant(&work, &proposal.request(), &FRIEND.node_key()).await;
    let channel = proposal.authorization.channel_id;
    let Some(expected) = expected else {
        let Some(Acceptance::Refused(refusal)) = response.outcome else {
            panic!("accepted an impossible response cap")
        };
        assert_eq!(
            refusal.grant.unwrap().code,
            GrantRefusalCode::ResponseCap as i32
        );
        assert_eq!(answer.0.load(SeqCst), 0);
        assert_eq!(node.used(BudgetNode::Machine, Meter::Requests).await, 0);
        assert!(
            node.snapshot()
                .await
                .admission(channel, proposal.work())
                .is_none()
        );
        node.service.shutdown().await.unwrap();
        return (0, vec![]);
    };
    assert!(
        matches!(response.outcome, Some(Acceptance::Accepted(_))),
        "{response:?}"
    );
    let mut stream = work.stream(StreamResultRequest {
        route: Some(WorkRoute::grant(channel.0)),
        work_id: proposal.work().as_bytes().to_vec(),
        client_signature: vec![],
    });
    let mut events = Vec::new();
    let mut largest = 0;
    loop {
        let next = stream.next().await.unwrap().unwrap();
        largest = largest.max(next.encoded_len() as u32);
        assert!(largest <= frame);
        let terminal = match next.outcome.unwrap() {
            Frame::Prefix(bytes) => {
                events.extend(decode_transcript(&bytes, spool as usize).unwrap());
                continue;
            }
            Frame::Terminal(t) => t,
            other => panic!("no signed completion: {other:?}"),
        };
        events.extend(decode_transcript(&terminal.terminal_transcript, spool as usize).unwrap());
        break;
    }
    assert!(stream.next().await.is_none());
    assert_eq!(answer.0.load(SeqCst), 1);
    let request = &proposal.input.request;
    assert_eq!(
        output::verify(request, &request.runner_public_key, &events, spool as usize)
            .unwrap()
            .outcome,
        expected
    );
    node.service.shutdown().await.unwrap();
    (largest, events)
}

#[tokio::test]
async fn delivery_limits_cover_paid_recording_and_metered_grant_progress() {
    let failed = Outcome::Failed(FailureReason::OutputLimit);
    const WIDE: u32 = 65536;
    grant(1, WIDE.into(), None).await;
    grant(WIDE, 1, None).await;
    // Both paths carry the same response with fixed-width keys and signatures.
    let (frame, events) = grant(WIDE, WIDE.into(), Some(Outcome::Succeeded)).await;
    assert_eq!(events.len(), 3);
    let retained = events
        .iter()
        .map(|e| e.retained_heap_bytes().unwrap() + 4 * size_of::<OutputEventEnvelope>())
        .sum::<usize>();
    let spool = retained.max(encode_transcript(&events).unwrap().len()) as u64;
    let charges = events.iter().map(|e| 2 * e.payload().len() as u64 + 1024);
    let grant_frame = frame.max(charges.clone().max().unwrap() as u32);
    let grant_spool = spool.max(charges.sum());
    for (f, s, outcome) in [(0, 0, Outcome::Succeeded), (1, 0, failed), (0, 1, failed)] {
        assert_eq!(record_paid(frame - f, spool - s).await, outcome);
        grant(grant_frame - f, grant_spool - s, Some(outcome)).await;
    }
}
