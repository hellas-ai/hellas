//! Raw response boundaries through the paid seller, buyer and HTTP listener.
use super::*;
use futures::StreamExt as _;
use hellas_gateway::{HttpRoute, HttpTarget, Presentation, Route, WorkExecutionBackend as _};

use super::http_fixture::{Mock, Reply, SECRET, access, operation};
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

/// End to end, a response of exactly the bound is delivered and paid for,
/// and one byte more is cut by the caller's cap and still paid for, in both
/// framings. The bound's arithmetic, one under, at and over in both
/// framings, is unit tested where it is enforced: in hellas-providers
/// (`the_signed_byte_limit_admits_its_own_size_and_cuts_one_more`) and at
/// the gateway listener
/// (`the_listener_byte_limit_admits_its_own_size_and_cuts_one_more`).
#[test]
fn http_raw_response_bound_is_deliverable_over_paid_fetch() {
    for (size, expected) in [
        (LIMIT, ExpectedResponse::Complete),
        (LIMIT + 1, ExpectedResponse::OversizedContentLength),
        (LIMIT + 1, ExpectedResponse::OversizedChunked),
    ] {
        // Time spent streaming an earlier body must not exhaust the next channel's admission window.
        check_paid_http_response(size, expected);
    }
}

fn check_paid_http_response(size: usize, expected: ExpectedResponse) {
    run(move |runtime| {
        Box::pin(async move {
            let mock = Mock::start(reply).await;
            let mut case =
                paid_fixture_for(runtime, Some(mock.backend(vec![signed_operation()]))).await;
            let gateway = hellas_sdk::ExecutorGateway::new(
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
                        max_in_flight: std::num::NonZeroUsize::MIN,
                    },
                )]
                .into(),
                Arc::new(ProducerSigningKey::from_secret_bytes([0x21; 32]).unwrap()),
                hellas_channel::test_support::context(),
            );
            let (node, access) = access(&case.root.path().join("http-authority")).await;
            let server = hellas_gateway::test_server::serve(
                node,
                access.bearer(),
                hellas_gateway::ArchiveOptions {
                    directory: case.root.path().join("archive"),
                    zdr: true,
                },
                gateway.clone(),
                gateway.jobs.clone(),
                vec![route(&mock, PATH, "POST")],
            )
            .await
            .unwrap();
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
                .await
                .unwrap();
            session.shutdown().await;
            drop(session);
            endpoint.close().await;
            server.shutdown().await.unwrap();
            case.provider.shutdown().await.unwrap();
            case.relays.shutdown().await;
            case.devnet.shutdown().await;
        })
    });
}
