//! Raw response boundaries through the paid seller, buyer and HTTP listener.
use super::*;
use futures::StreamExt as _;
use hellas_gateway::{HttpRoute, HttpTarget, Presentation, Route};

use super::http_fixture::{Mock, Reply, SECRET, access, operation};
pub(super) fn one_permit(target: hellas_sdk::node::Target) -> hellas_sdk::BackendEntry {
    hellas_sdk::BackendEntry {
        target: Ok(target),
        evaluator: None,
        max_in_flight: std::num::NonZeroUsize::MIN,
    }
}

impl PaidScenario {
    pub(super) async fn serve(
        &self,
        authority: &str,
        work: Arc<dyn hellas_gateway::WorkExecutionBackend>,
        jobs: Arc<hellas_gateway::jobs::Jobs>,
        routes: Vec<Route>,
    ) -> hellas_gateway::test_server::Server {
        let (node, access) = access(&self.root.path().join(authority)).await;
        hellas_gateway::test_server::serve(
            node,
            access.bearer(),
            hellas_gateway::ArchiveOptions {
                directory: self.root.path().join("archive"),
                zdr: true,
            },
            work,
            jobs,
            routes,
        )
        .await
        .unwrap()
    }

    /// After drain, verify the actual reopened buyer ledger before stopping the listener.
    pub(super) async fn check_ledger_and_stop(
        mut self,
        server: hellas_gateway::test_server::Server,
        check: impl FnOnce(&hellas_channel::work_store::Channel),
    ) {
        let endpoint = bind_paid_endpoint(self.client_transport.clone())
            .await
            .unwrap();
        let mut session = open_session(
            &self.options,
            &endpoint,
            self.owner.clone(),
            SessionOpenMode::Retained,
        )
        .await
        .unwrap();
        session.with_state(check).await.unwrap();
        session.shutdown().await;
        drop(session);
        endpoint.close().await;
        let listener = server.shutdown().await;
        let provider = self.provider.shutdown().await;
        self.relays.shutdown().await;
        self.devnet.shutdown().await;
        provider.unwrap();
        listener.unwrap();
    }
}

const PATH: &str = "/v1/text-to-speech/voice-a";
/// The largest response the shared resource's paid terms can deliver: its
/// output bound holds the base64 body events.
const LIMIT: usize = 3_000_000;
const BODY_JSON: &str = r#"{"text":"hello","model_id":"hosted-test","voice_settings":{"speed":1}}"#;

fn reply(target: &str) -> Reply {
    let size = target
        .split('?')
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .strip_prefix("bytes=")
        .unwrap()
        .parse()
        .unwrap();
    Reply {
        status: 200,
        content: "audio/mpeg",
        bytes: audio(size),
        chunked: !target.ends_with("&length"),
    }
}
fn route(mock: &Mock, path: &str, method: &str) -> Route {
    Route {
        backends: vec!["test".into()],
        presentation: Presentation::Http {
            targets: [(
                "test".into(),
                HttpTarget {
                    service: "openai".into(),
                    method: "responses".into(),
                    route: HttpRoute {
                        path: path.into(),
                        method: method.into(),
                        url: format!("{}{path}", mock.origin),
                        tls: Some(mock.tls.clone()),
                        headers: vec![],
                        max_response_bytes: LIMIT as u32,
                        models: None,
                        operation: Some(signed_operation()),
                    },
                    formats: vec![],
                },
            )]
            .into(),
        },
    }
}
/// The operation a paid offer signs, with the exact queries this test sends.
fn signed_operation() -> hellas_fetch::resource::Operation {
    let queries = [
        format!("bytes={LIMIT}"),
        format!("bytes={}&length", LIMIT + 1),
        format!("bytes={}", LIMIT + 1),
    ];
    let queries: Vec<&str> = queries.iter().map(String::as_str).collect();
    operation(PATH, &queries, LIMIT as u32)
}
fn audio(size: usize) -> Vec<u8> {
    (0..size).map(|n| (n % 256) as u8).collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExpectedResponse {
    Complete,
    OversizedContentLength,
    OversizedChunked,
}

#[test]
fn http_raw_response_bound_is_deliverable_over_paid_fetch() {
    check_paid_http_response(LIMIT, ExpectedResponse::Complete);
}

#[test]
fn paid_fetch_rejects_an_oversized_content_length() {
    check_paid_http_response(LIMIT + 1, ExpectedResponse::OversizedContentLength);
}

#[test]
fn paid_fetch_cuts_an_oversized_chunked_response() {
    check_paid_http_response(LIMIT + 1, ExpectedResponse::OversizedChunked);
}

fn check_paid_http_response(size: usize, expected: ExpectedResponse) {
    run(move |runtime| {
        Box::pin(async move {
            let mock = Mock::start(reply).await;
            let mut case =
                paid_fixture_for(runtime, Some(mock.backend(vec![signed_operation()]))).await;
            let gateway = buyer_gateway(
                case.quote.policy.invocation_policy.clone(),
                &case.options,
                case.endpoint.clone(),
                case.owner.clone(),
                1,
            );
            let server = case
                .serve(
                    "http-authority",
                    gateway.clone(),
                    gateway.jobs.clone(),
                    vec![route(&mock, PATH, "POST")],
                )
                .await;
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let framing = if expected == ExpectedResponse::OversizedContentLength {
                "&length"
            } else {
                ""
            };
            let request = client
                .post(format!(
                    "http://{}{PATH}?bytes={size}{framing}",
                    server.address()
                ))
                .bearer_auth(server.bearer())
                .header("content-type", "application/json")
                .body(BODY_JSON);
            let response = sealing_while(&mut case.devnet, PAID_JOB_SEAL_PERIOD, request.send())
                .await
                .unwrap();
            match expected {
                ExpectedResponse::Complete => {
                    assert_eq!(response.status(), 200, "size={size}");
                    assert_eq!(response.headers()["content-type"], "audio/mpeg");
                    let mut received = Vec::new();
                    let mut body = response.bytes_stream();
                    while let Some(chunk) = body.next().await {
                        received.extend_from_slice(&chunk.unwrap_or_else(|e| {
                            panic!("size={size} received={} error={e:?}", received.len())
                        }));
                    }
                    assert_eq!(received, audio(size));
                }
                ExpectedResponse::OversizedContentLength => {
                    // Paid, so a client error a client does not retry.
                    assert_eq!(
                        response.status(),
                        422,
                        "known oversize is cut before a successful head"
                    );
                    let body = response.bytes().await.unwrap();
                    assert!(
                        String::from_utf8_lossy(&body).contains("response cut by your cap"),
                        "{body:?}"
                    );
                }
                ExpectedResponse::OversizedChunked => {
                    assert_eq!(
                        response.status(),
                        200,
                        "an unknown length cannot be refused before streaming"
                    );
                    assert!(
                        response.bytes().await.is_err(),
                        "the over-limit stream must not complete successfully"
                    );
                }
            }
            gateway.drain().await.unwrap();
            {
                let seen = mock.seen.lock().unwrap();
                assert_eq!(seen.len(), 1, "{expected:?} size={size}");
                assert!(
                    String::from_utf8_lossy(&seen[0]).contains(&format!("x-hosted-key: {SECRET}"))
                );
            }
            case.check_ledger_and_stop(server, |state| {
                use hellas_channel::model::work::WorkResultOutcome;
                use hellas_channel::work_store::TerminalOutcome;

                // An oversized response signs its sanitised head before
                // the caller's limit cuts it (outcome row 6), so every
                // case pays the fixed price.
                assert_eq!(state.jobs().count() + state.terminals().count(), 1);
                assert_eq!(
                    state
                        .terminals()
                        .filter(|job| matches!(job.outcome, TerminalOutcome::Certified { .. }))
                        .count(),
                    1,
                );
                // A broken response body may leave a live reservation until
                // the signed deadline. It cannot leave a successful result.
                assert!(state.jobs().all(|job| {
                    job.result()
                        .is_none_or(|(result, _)| result.outcome == WorkResultOutcome::Failed)
                }));
                assert_eq!(
                    state.ledger(hellas_kernel::Side::A).credited_cumulative(),
                    PRICE
                );
            })
            .await;
        })
    });
}

/// Records every candidate the router tries.
struct Recorded(
    Arc<hellas_sdk::ExecutorGateway>,
    std::sync::Mutex<Vec<String>>,
);
impl hellas_gateway::WorkExecutionBackend for Recorded {
    fn backends(&self) -> Vec<hellas_gateway::BackendInfo> {
        self.0.backends()
    }
    fn fetch(
        &self,
        backend: &str,
        job: Arc<hellas_gateway::jobs::Job>,
        request: hellas_gateway::WorkFetchRequest,
    ) -> Result<hellas_gateway::WorkFetchStream, hellas_gateway::WorkGatewayError> {
        self.1.lock().unwrap().push(backend.into());
        self.0.fetch(backend, job, request)
    }
    fn run(
        &self,
        _: &str,
        _: Arc<hellas_gateway::jobs::Job>,
        _: hellas_client::model::ComputeJob,
    ) -> Result<
        hellas_gateway::WorkOutputStream<hellas_gateway::ComputeEvent>,
        hellas_gateway::WorkGatewayError,
    > {
        unreachable!("only Fetch is routed")
    }
}

#[test]
fn no_funding_failure_reaches_a_second_candidate() {
    use hellas_sdk::node::{PaidTargetSpec, Target, TargetSpec};
    use std::sync::atomic::Ordering::SeqCst;
    use tower::ServiceExt as _;
    run(|runtime| {
        Box::pin(async move {
            let mock = Mock::start(reply).await;
            let mut case =
                paid_fixture_for(runtime, Some(mock.backend(vec![signed_operation()]))).await;
            // Bounds the last case, whose provider never returns.
            case.options.timeout = Some(Duration::from_secs(20));
            let options = case.options.clone();
            let (node, _) = Target::paid_from_parts(
                options.clone(),
                case.endpoint.clone(),
                client_settlement(),
                client_producer(),
                case.owner.clone(),
            );
            let gate = Arc::new(super::tracked::RetryFunding::default());
            let send = async || {
                let mut backends = std::collections::BTreeMap::new();
                for id in ["test", "second"] {
                    let spec = PaidTargetSpec::new(
                        options.config.chain.clone(),
                        options.provider,
                        options.provider_addrs.clone(),
                        options.assurance,
                        options.apple_policy.clone(),
                        options.expected_price,
                        options.acceptance,
                        options.timeout,
                        None,
                    )
                    .with_funding(
                        hellas_sdk::paid_client::SessionFundingOptions {
                            approval: Some(gate.clone()),
                            on_quote: None,
                        },
                    );
                    let target = node.resolve(TargetSpec::Paid(Box::new(spec))).await;
                    backends.insert(id.to_owned(), one_permit(target.unwrap()));
                }
                let context = hellas_channel::test_support::context();
                let gateway = hellas_sdk::ExecutorGateway::new(
                    backends,
                    Arc::new(client_producer()),
                    context,
                );
                let jobs = gateway.jobs.clone();
                let work = Arc::new(Recorded(gateway, Default::default()));
                let mut route = route(&mock, PATH, "POST");
                route.backends.push("second".into());
                let Presentation::Http { targets } = &mut route.presentation else {
                    unreachable!()
                };
                targets.insert("second".into(), targets["test"].clone());
                let router = hellas_gateway::router::router(
                    vec![route],
                    work.clone(),
                    jobs,
                    Default::default(),
                )
                .await
                .unwrap();
                let request = axum::http::Request::post(format!("{PATH}?bytes={LIMIT}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(BODY_JSON))
                    .unwrap();
                let response = router.oneshot(request).await.unwrap();
                assert!(!response.status().is_success(), "{response:?}");
                work.0.drain().await.unwrap();
                assert_eq!(*work.1.lock().unwrap(), ["test"]);
            };
            let signatures = || case.approvals.0.lock().unwrap().len();

            // The application denies: asked once, nothing signed or funded.
            Box::pin(send()).await;
            assert_eq!((gate.calls(), signatures()), (1, 0));
            // The owner refuses to sign what the application allowed.
            gate.allow.store(true, SeqCst);
            case.approvals.2.store(true, SeqCst);
            Box::pin(send()).await;
            case.approvals.2.store(false, SeqCst);
            assert_eq!((gate.calls(), signatures()), (2, 0));
            Box::pin(check_client_funding(&case.devnet, &case.approvals, 0)).await;

            // The provider disappears once the funding is signed.
            let mut lost = Box::pin(send());
            tokio::select! {
                () = &mut lost => panic!("the request ended before funding"),
                () = case.approvals.1.notified() => {}
            }
            case.provider.shutdown().await.unwrap();
            sealing_while(&mut case.devnet, PAID_JOB_SEAL_PERIOD, lost).await;
            // The approved reservation survived the denied signature. The next
            // request must recover that approval instead of reserving again.
            assert_eq!(
                (gate.calls(), gate.recoveries.load(SeqCst), signatures()),
                (2, 1, 1)
            );
            Box::pin(check_client_funding(&case.devnet, &case.approvals, 1)).await;
            assert!(mock.seen.lock().unwrap().is_empty());

            node.shutdown().await.unwrap();
            case.endpoint.close().await;
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}
