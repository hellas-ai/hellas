use super::*;
use crate::{Presentation, WorkEvent, WorkFetchRequest, WorkGatewayError};
use futures::StreamExt;

struct Fake {
    backends: Mutex<Vec<BackendInfo>>,
    calls: Mutex<Vec<String>>,
    committed: bool,
    gate: Option<Arc<tokio::sync::Notify>>,
}
impl Fake {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            backends: Mutex::new(
                ["a", "b", "c"]
                    .map(|id| BackendInfo {
                        instance: rand::random(),
                        id: id.into(),
                        evaluator: None,
                        max_in_flight: 4,
                        in_flight: 0,
                        down: false,
                        error: None,
                    })
                    .into(),
            ),
            calls: Default::default(),
            committed: false,
            gate: None,
        })
    }
}
impl WorkExecutionBackend for Fake {
    crate::test_support::no_run!();
    fn backends(&self) -> Vec<BackendInfo> {
        self.backends.lock().unwrap().clone()
    }
    fn fetch(
        &self,
        backend: &str,
        _request_job: Arc<crate::jobs::Job>,
        _: WorkFetchRequest,
    ) -> Result<crate::WorkFetchStream, WorkGatewayError> {
        self.calls.lock().unwrap().push(backend.into());
        if let Some(seen) = &self.gate {
            seen.notify_one();
            return Ok(Box::pin(futures::stream::pending()));
        }
        let event = if backend == "a" {
            let error = WorkGatewayError::Unreachable("offline".into());
            Err(if self.committed {
                error
            } else {
                WorkGatewayError::PreProposal(Box::new(error))
            })
        } else {
            Ok(WorkEvent::Accepted(
                hellas_rpc::provenance::ExecutionProvenance {
                    commitment_id: [1; 32],
                    provider: hellas_auth::PublicKey::Secp256k1([2; 33]),
                },
            ))
        };
        Ok(Box::pin(futures::stream::iter([event])))
    }
}
fn row(backends: &[&str], model: Option<&str>) -> Route {
    crate::test_support::http_route(backends, "/v1/responses", model)
}
fn choose<W: WorkExecutionBackend + 'static>(
    routing: &Arc<Routing>,
    work: &Arc<W>,
    model: Option<&str>,
    session: Option<&str>,
) -> Result<Selection, Unavailable> {
    routing
        .select(
            "/v1/responses",
            "POST",
            Hints {
                model: model.map(str::to_owned),
                session: session.map(|id| ("session-id".into(), id.into())),
                ..Default::default()
            },
            None,
            None,
            crate::test_support::job(),
            work.clone(),
        )
        .map(|(_, selection)| selection)
}
fn err_status<W: WorkExecutionBackend + 'static>(
    r: &Arc<Routing>,
    w: &Arc<W>,
    m: Option<&str>,
    s: Option<&str>,
) -> StatusCode {
    choose(r, w, m, s).err().unwrap().status
}
fn order_of(mut selection: Selection) -> Vec<String> {
    std::iter::from_fn(|| selection.next()).collect()
}

#[tokio::test]
async fn discovery_lists_models_from_native_and_fetch_routes_once() {
    use axum::{body::Body, http::Request};
    use hellas_client::model::{GpuDialect, ModelSpec, evaluator};
    use tower::ServiceExt;
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../client/src/model/whisper/mini");
    let native = Route {
        backends: vec!["a".into()],
        presentation: Presentation::Model {
            model: "speech".into(),
            package: path.clone().into(),
            modality: hellas_client::model::ModelKind::Transcription,
            max_tokens: 1,
        },
    };
    let packages = ModelSpec::from(path.as_path())
        .open_many([evaluator(GpuDialect::Hip, "gfx1151")], None)
        .await
        .unwrap();
    let models = [(path.into(), Ok(packages))].into();
    let (router, errors) = crate::router::with_models(
        vec![
            native,
            row(&["b"], Some("speech")),
            row(&["c"], Some("chat")),
        ],
        &Fake::new().backends(),
        crate::test_support::jobs(),
        Default::default(),
        &models,
    )
    .await
    .unwrap();
    assert!(errors.is_empty());
    let response = router
        .oneshot(Request::get("/v1/models").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["object"], "list");
    let ids: Vec<_> = body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["chat", "speech"]);
}

#[test]
fn routes_match_exact_keys_and_order_by_load_then_rotating_ties() {
    let work = Fake::new();
    let routing = Routing::new(
        vec![row(&["b", "a", "c"], Some("model"))],
        &work.backends(),
        Default::default(),
    )
    .unwrap();
    assert_eq!(
        choose(&routing, &work, None, None).err().unwrap().status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        err_status(&routing, &work, Some("missing"), None),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        routing
            .select(
                "/v1/responses",
                "GET",
                Default::default(),
                None,
                None,
                crate::test_support::job(),
                work.clone()
            )
            .err()
            .unwrap()
            .status,
        StatusCode::NOT_FOUND
    );
    let mut first = choose(&routing, &work, Some("model"), None).unwrap();
    assert_eq!(first.next().as_deref(), Some("b"));
    first.accept("b");
    assert_eq!(
        order_of(choose(&routing, &work, Some("model"), None).unwrap()),
        ["a", "c", "b"]
    );
    work.backends.lock().unwrap()[0].in_flight = 1;
    assert_eq!(
        order_of(choose(&routing, &work, Some("model"), None).unwrap()),
        ["c", "b", "a"]
    );
    work.backends.lock().unwrap()[2].down = true;
    assert_eq!(
        order_of(choose(&routing, &work, Some("model"), None).unwrap()),
        ["b", "a", "c"]
    );
    for backend in work.backends.lock().unwrap().iter_mut() {
        backend.in_flight = 4;
    }
    assert_eq!(
        err_status(&routing, &work, Some("model"), None),
        StatusCode::SERVICE_UNAVAILABLE
    );
}
#[test]
fn duplicate_unknown_and_ambiguous_rows_are_invalid() {
    let work = Fake::new();
    let backends = work.backends();
    for rows in [
        vec![row(&[], None)],
        vec![row(&["missing"], None)],
        vec![row(&["a", "a"], None)],
        vec![row(&["a"], None), row(&["b"], None)],
        vec![row(&["a"], None), row(&["b"], Some("model"))],
    ] {
        assert!(Routing::new(rows, &backends, Default::default()).is_err());
    }
    let routing = Routing::new(
        vec![row(&["a"], Some("one")), row(&["b"], Some("two"))],
        &backends,
        Default::default(),
    )
    .unwrap();
    assert_eq!(
        order_of(choose(&routing, &work, Some("two"), None).unwrap()),
        ["b"]
    );
}
#[test]
fn first_session_selection_is_reserved_until_acceptance_and_pins_thereafter() {
    let work = Fake::new();
    let routing = Routing::new(
        vec![row(&["a", "b"], None)],
        &work.backends(),
        Default::default(),
    )
    .unwrap();
    let pending = choose(&routing, &work, None, Some("session")).unwrap();
    assert_eq!(
        err_status(&routing, &work, None, Some("session")),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(pending);
    let mut first = choose(&routing, &work, None, Some("session")).unwrap();
    assert_eq!(first.next().as_deref(), Some("a"));
    assert_eq!(first.next().as_deref(), Some("b"));
    first.accept("b");
    drop(first);
    assert_eq!(
        order_of(choose(&routing, &work, None, Some("session")).unwrap()),
        ["b"]
    );
    work.backends.lock().unwrap()[1].in_flight = 4;
    assert_eq!(
        err_status(&routing, &work, None, Some("session")),
        StatusCode::SERVICE_UNAVAILABLE
    );
}
#[test]
fn continuation_keys_and_upstream_cooldown_never_move_a_pinned_request() {
    let work = Fake::new();
    let routing = Routing::new(
        vec![row(&["a", "b"], None)],
        &work.backends(),
        Default::default(),
    )
    .unwrap();
    let mut first = choose(&routing, &work, None, None).unwrap();
    first.next();
    first.accept("a");
    first
        .response_binding("/v1/responses")
        .unwrap()
        .observe(&serde_json::json!({"object":"response", "id":"resp", "conversation":"conv"}));
    let follow = |id: &str| {
        routing.select(
            "/v1/responses",
            "POST",
            Hints {
                previous: Some(id.into()),
                ..Default::default()
            },
            None,
            None,
            crate::test_support::job(),
            work.clone(),
        )
    };
    assert_eq!(order_of(follow("resp").unwrap().1), ["a"]);
    assert_eq!(
        follow("unknown").err().unwrap().status,
        StatusCode::CONFLICT
    );
    verified_status(
        &first,
        429,
        &HeaderMap::from_iter([("retry-after".parse().unwrap(), "17".parse().unwrap())]),
    );
    assert_eq!(
        follow("resp").err().unwrap().status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        order_of(choose(&routing, &work, None, None).unwrap()),
        ["b"]
    );
}
#[tokio::test]
async fn failover_stops_at_the_proposal_boundary() {
    for committed in [false, true] {
        let mut work = Fake::new();
        Arc::get_mut(&mut work).unwrap().committed = committed;
        let route = row(&["a", "b"], None);
        let routing =
            Routing::new(vec![route.clone()], &work.backends(), Default::default()).unwrap();
        let execution =
            crate::test_support::execution(work.clone(), route.presentation.clone()).await;
        let mut selection = choose(&routing, &work, None, None).unwrap();
        let result = execution
            .fetch(&mut selection, |_| {
                Ok(WorkFetchRequest {
                    service: "test".into(),
                    method: "responses".into(),
                    body: vec![],
                })
            })
            .await;
        assert_eq!(result.is_err(), committed);
        assert_eq!(
            *work.calls.lock().unwrap(),
            if committed { vec!["a"] } else { vec!["a", "b"] }
        );
        if let Ok(mut stream) = result {
            assert!(matches!(
                stream.next().await,
                Some(Ok(WorkEvent::Accepted(_)))
            ));
        }
    }
}

#[tokio::test]
async fn pinned_pre_proposal_failure_is_not_retried_on_another_backend() {
    let work = Fake::new();
    let route = row(&["a", "b"], None);
    let routing = Routing::new(vec![route.clone()], &work.backends(), Default::default()).unwrap();
    let mut first = choose(&routing, &work, None, Some("session")).unwrap();
    first.next();
    first.accept("a");
    let execution = crate::test_support::execution(work.clone(), route.presentation.clone()).await;
    let mut pinned = choose(&routing, &work, None, Some("session")).unwrap();
    assert!(
        execution
            .fetch(&mut pinned, |_| Ok(WorkFetchRequest {
                service: "test".into(),
                method: "responses".into(),
                body: vec![],
            }))
            .await
            .is_err()
    );
    assert_eq!(*work.calls.lock().unwrap(), ["a"]);
}

#[tokio::test]
async fn compute_is_rendered_for_each_selected_evaluator() {
    use hellas_client::model::{ComputeJob, GpuDialect, ModelPackage, ModelRequest, evaluator};
    const RENDERED: [(GpuDialect, &str); 2] =
        [(GpuDialect::Hip, "gfx1151"), (GpuDialect::Cuda, "sm_120")];
    struct Renderers {
        calls: Mutex<Vec<(String, ComputeJob)>>,
    }
    impl WorkExecutionBackend for Renderers {
        crate::test_support::no_fetch!();
        fn backends(&self) -> Vec<BackendInfo> {
            [("hip", RENDERED[0]), ("cuda", RENDERED[1])]
                .map(|(id, (dialect, arch))| BackendInfo {
                    instance: 1,
                    id: id.into(),
                    evaluator: Some(evaluator(dialect, arch)),
                    max_in_flight: 2,
                    in_flight: 0,
                    down: false,
                    error: None,
                })
                .into()
        }
        fn run(
            &self,
            backend: &str,
            _request_job: Arc<crate::jobs::Job>,
            job: ComputeJob,
        ) -> Result<crate::WorkOutputStream<crate::ComputeEvent>, WorkGatewayError> {
            self.calls.lock().unwrap().push((backend.into(), job));
            if backend == "hip" {
                return Err(WorkGatewayError::PreProposal(Box::new(
                    WorkGatewayError::Busy(crate::WorkGatewayBusy),
                )));
            }
            Ok(Box::pin(futures::stream::iter([Ok(WorkEvent::Accepted(
                hellas_rpc::provenance::ExecutionProvenance {
                    commitment_id: [1; 32],
                    provider: hellas_auth::PublicKey::Secp256k1([2; 33]),
                },
            ))])))
        }
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../client/src/model/package/mini-qwen3.gguf");
    let route = Route {
        backends: vec!["hip".into(), "cuda".into()],
        presentation: Presentation::Model {
            modality: hellas_client::model::ModelKind::Text,
            model: "tiny".into(),
            package: path.clone().into(),
            max_tokens: 1,
        },
    };
    let work = Arc::new(Renderers {
        calls: Default::default(),
    });
    let routing = Routing::new(vec![route.clone()], &work.backends(), Default::default()).unwrap();
    let execution = crate::test_support::execution(work.clone(), route.presentation.clone()).await;
    let request = ModelRequest::Text {
        prompt_ids: &[0],
        max_new: 1,
        stops: &[],
    };
    let (_, mut stream) = execution
        .compute(
            &mut choose(&routing, &work, Some("tiny"), None).unwrap(),
            false,
            |_| request,
        )
        .await
        .unwrap();
    assert!(matches!(
        stream.next().await,
        Some(Ok(WorkEvent::Accepted(_)))
    ));
    let calls = std::mem::take(&mut *work.calls.lock().unwrap());
    assert_eq!(
        calls.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
        ["hip", "cuda"]
    );
    for ((_, actual), (dialect, arch)) in calls.into_iter().zip(RENDERED) {
        let package = ModelPackage::open(&path, &evaluator(dialect, arch))
            .await
            .unwrap();
        let expected = package.render_job(&request).await.unwrap();
        assert_eq!(actual.environment, expected.environment);
        assert_eq!(actual.plan, expected.plan);
        assert_eq!(actual.inputs, expected.inputs);
    }
}

#[test]
fn verified_account_refusals_stay_private_and_throttling_is_model_scoped() {
    let work = Fake::new();
    let routing = Routing::new(
        vec![row(&["a"], Some("one")), row(&["a"], Some("two"))],
        &work.backends(),
        Default::default(),
    )
    .unwrap();
    let mut one = choose(&routing, &work, Some("one"), None).unwrap();
    assert_eq!(one.next().as_deref(), Some("a"));
    for status in [401, 402] {
        verified_status(&one, status, &HeaderMap::new());
        assert!(choose(&routing, &work, Some("one"), None).is_ok());
    }
    verified_status(&one, 429, &HeaderMap::new());
    assert_eq!(
        err_status(&routing, &work, Some("one"), None),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(choose(&routing, &work, Some("two"), None).is_ok());
}

/// A gzip 400 is never decoded: a credit refusal in it pays nothing, as in
/// paid and grant settlement, and briefly blocks the model like any
/// unexplained error rather than charging the buyer for its own error.
#[test]
fn a_compressed_credit_refusal_pays_nothing_and_blocks_the_model() {
    use std::io::Write as _;
    let work = Fake::new();
    let routing = Routing::new(
        vec![row(&["a"], Some("one"))],
        &work.backends(),
        Default::default(),
    )
    .unwrap();
    let mut one = choose(&routing, &work, Some("one"), None).unwrap();
    one.next();
    let refusal = br#"{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits."}}"#;
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(refusal).unwrap();
    let body = gzip.finish().unwrap();
    use base64::Engine as _;
    let exchange = hellas_fetch::usage::ExchangeReader::verified(
        Some(&hellas_fetch::profile::Profile::AnthropicMessagesV1 {
            max_output_tokens: 8,
        }),
        true,
        [
            hellas_fetch::http::HttpResponseEvent::Head {
                dropped_non_ascii: false,
                status: 400,
                headers: vec![
                    ("content-type".into(), "application/json".into()),
                    ("content-encoding".into(), "gzip".into()),
                ],
            },
            hellas_fetch::http::HttpResponseEvent::Body {
                base64: base64::engine::general_purpose::STANDARD.encode(&body),
            },
        ]
        .into_iter()
        .map(Ok::<_, ()>),
        hellas_fetch::outcome::Ending::Complete,
    )
    .unwrap();
    assert_eq!(
        exchange.outcome.payment,
        hellas_fetch::outcome::Payment::Zero
    );
    let backend = one.backend.clone().unwrap();
    HttpObservation {
        instance: one.routing.instances[&backend],
        backend,
        model: one.model.clone(),
        routing: Arc::downgrade(&one.routing),
    }
    .apply(&exchange, one.job.now());
    assert!(choose(&routing, &work, Some("one"), None).is_err());
}

#[test]
fn throttling_without_retry_after_uses_a_bounded_default() {
    let (work, d) = (Fake::new(), Default::default());
    let routing = Routing::new(vec![row(&["a"], None)], &work.backends(), d).unwrap();
    let mut selection = choose(&routing, &work, None, None).unwrap();
    selection.next();
    verified_status(&selection, 429, &HeaderMap::new());
    assert_eq!(
        choose(&routing, &work, None, None).err().unwrap().status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

fn verified_status(selection: &Selection, status: u16, headers: &HeaderMap) {
    let backend = selection.backend.clone().unwrap();
    let observation = HttpObservation {
        instance: selection.routing.instances[&backend],
        backend,
        model: selection.model.clone(),
        routing: Arc::downgrade(&selection.routing),
    };
    let headers = headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap().into()))
        .collect();
    let exchange = hellas_fetch::usage::ExchangeReader::verified(
        None,
        true,
        [Ok::<_, ()>(hellas_fetch::http::HttpResponseEvent::Head {
            dropped_non_ascii: false,
            status,
            headers,
        })]
        .into_iter(),
        hellas_fetch::outcome::Ending::Complete,
    )
    .unwrap();
    observation.apply(&exchange, selection.job.now());
}

#[test]
fn a_late_retry_after_applies_only_to_the_backend_instance_that_sent_it() {
    let memory = Arc::new(RoutingState::default());
    let routes = vec![row(&["a"], None)];
    let work = Fake::new();
    work.backends.lock().unwrap()[0].instance = 1;
    let old = Routing::new(routes.clone(), &work.backends(), memory.clone()).unwrap();
    let mut request = choose(&old, &work, None, None).unwrap();
    request.next();
    let reused = Routing::new(routes.clone(), &work.backends(), memory.clone()).unwrap();
    let replacement = Fake::new();
    replacement.backends.lock().unwrap()[0].instance = 2;
    let replaced = Routing::new(routes, &replacement.backends(), memory).unwrap();

    let headers = HeaderMap::from_iter([("retry-after".parse().unwrap(), "60".parse().unwrap())]);
    verified_status(&request, 429, &headers);
    assert_eq!(
        choose(&reused, &work, None, None).err().unwrap().status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        order_of(choose(&replaced, &replacement, None, None).unwrap()),
        ["a"]
    );
}

#[test]
fn retry_after_uses_only_valid_upstream_durations_and_dates() {
    let now = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    assert_eq!(retry_delay("", now), None);
    for (value, expected) in [
        ("invalid", None),
        ("-2", None),
        ("0", Some(Duration::ZERO)),
        ("3", Some(Duration::from_secs(3))),
    ] {
        assert_eq!(retry_delay(value, now), expected);
    }
    let date = httpdate::fmt_http_date(now + Duration::from_secs(60));
    assert_eq!(retry_delay(&date, now), Some(Duration::from_secs(60)));
}

#[test]
fn snapshot_replacement_retains_pending_sessions_and_continuations() {
    let memory = Arc::new(RoutingState::default());
    let work = Fake::new();
    let backends = work.backends();
    let old = Routing::new(vec![row(&["a", "b"], None)], &backends, memory.clone()).unwrap();
    let mut pending = choose(&old, &work, None, Some("session")).unwrap();
    let next = Routing::new(vec![row(&["b", "a"], None)], &backends, memory.clone()).unwrap();
    assert_eq!(
        err_status(&next, &work, None, Some("session")),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(pending.next().as_deref(), Some("a"));
    pending.accept("a");
    pending
        .response_binding("/v1/responses")
        .unwrap()
        .observe(&serde_json::json!({"object":"response", "id":"retained"}));
    drop(pending);
    assert_eq!(
        order_of(choose(&next, &work, None, Some("session")).unwrap()),
        ["a"]
    );
    let continuation = |routing: &Arc<Routing>| {
        routing.select(
            "/v1/responses",
            "POST",
            Hints {
                previous: Some("retained".into()),
                ..Default::default()
            },
            None,
            None,
            crate::test_support::job(),
            work.clone(),
        )
    };
    assert_eq!(order_of(continuation(&next).unwrap().1), ["a"]);
    let removed = Routing::new(vec![row(&["b"], None)], &backends, memory).unwrap();
    assert_eq!(
        order_of(choose(&removed, &work, None, Some("session")).unwrap()),
        ["b"]
    );
    assert_eq!(
        continuation(&removed).err().unwrap().status,
        StatusCode::CONFLICT
    );
}

#[test]
fn replacing_a_backend_reselects_sessions_and_discards_stale_continuations() {
    let memory = Arc::new(RoutingState::default());
    let work = Fake::new();
    let backends = work.backends();
    let routes = vec![row(&["a", "b"], None)];
    let old = Routing::new(routes.clone(), &backends, memory.clone()).unwrap();
    let mut selection = choose(&old, &work, None, Some("account-session")).unwrap();
    selection.next();
    selection.accept("a");
    selection
        .response_binding("/v1/responses")
        .unwrap()
        .observe(&serde_json::json!({"object":"response", "id":"old-response"}));
    let reused = Routing::new(routes.clone(), &backends, memory.clone()).unwrap();
    assert_eq!(
        order_of(choose(&reused, &work, None, Some("account-session")).unwrap()),
        ["a"]
    );
    let replacement = Fake::new();
    let replaced = Routing::new(routes, &replacement.backends(), memory).unwrap();
    assert_eq!(
        order_of(choose(&replaced, &replacement, None, Some("account-session")).unwrap()).len(),
        2
    );
    assert_eq!(
        replaced
            .select(
                "/v1/responses",
                "POST",
                Hints {
                    previous: Some("old-response".into()),
                    ..Default::default()
                },
                None,
                None,
                crate::test_support::job(),
                replacement.clone(),
            )
            .err()
            .map(|e| e.status),
        Some(StatusCode::CONFLICT)
    );
    let key = (
        None,
        replaced.key("response", &[family("/v1/responses"), "old-response"]),
    );
    assert!(
        !replaced
            .memory
            .state
            .lock()
            .unwrap()
            .bindings
            .contains_key(&key)
    );
    assert!(choose(&replaced, &replacement, None, Some("account-session")).is_ok());
}

#[test]
fn session_pin_outlives_http_selection_once_the_proposal_leaves() {
    let work = Fake::new();
    let routing = Routing::new(
        vec![row(&["a", "b"], None)],
        &work.backends(),
        Default::default(),
    )
    .unwrap();
    let mut selected = choose(&routing, &work, None, Some("disconnected")).unwrap();
    assert_eq!(selected.next().as_deref(), Some("a"));
    let attempt = selected.job.clone();
    attempt
        .proposal()
        .store(true, std::sync::atomic::Ordering::Release);
    drop(selected);
    assert_eq!(
        order_of(choose(&routing, &work, None, Some("disconnected")).unwrap()),
        ["a"]
    );
    drop(attempt);
    assert_eq!(
        order_of(choose(&routing, &work, None, Some("disconnected")).unwrap()),
        ["a"]
    );

    let mut unproposed = choose(&routing, &work, None, Some("unproposed")).unwrap();
    unproposed.next();
    let attempt = unproposed.job.clone();
    drop(unproposed);
    assert_eq!(
        choose(&routing, &work, None, Some("unproposed"))
            .err()
            .map(|e| e.status),
        Some(StatusCode::SERVICE_UNAVAILABLE)
    );
    drop(attempt);
    assert_eq!(
        order_of(choose(&routing, &work, None, Some("unproposed")).unwrap()).len(),
        2
    );
}

#[test]
fn stale_session_and_connection_pins_reselect_after_backend_replacement() {
    let memory = Arc::new(RoutingState::default());
    let routes = vec![row(&["a", "b"], None)];
    let old_work = Fake::new();
    let old = Routing::new(routes.clone(), &old_work.backends(), memory.clone()).unwrap();
    let mut selection = choose(&old, &old_work, None, Some("claude-session")).unwrap();
    selection.next();
    selection.accept("a");
    drop(selection);
    // keep-alive connection pin (no session header, several backends)
    let connection = crate::ConnectionId {
        id: 7,
        alive: Arc::new(()),
    };
    let by_connection = |routing: &Arc<Routing>, work: &Arc<Fake>| {
        routing.select(
            "/v1/responses",
            "POST",
            Hints::default(),
            None,
            Some(&connection),
            crate::test_support::job(),
            work.clone(),
        )
    };
    let (_, mut selection) = by_connection(&old, &old_work).unwrap();
    let first = selection.next().unwrap();
    selection.accept(&first);
    drop(selection);

    // Any Configure that re-opens the backends gives them new instances.
    let new_work = Fake::new();
    let replaced = Routing::new(routes, &new_work.backends(), memory).unwrap();
    let mut statuses = vec![];
    for _ in 0..3 {
        // full context, no previous_response_id: only the soft session hint
        statuses.push(
            choose(&replaced, &new_work, None, Some("claude-session"))
                .err()
                .map(|e| e.status),
        );
        statuses.push(by_connection(&replaced, &new_work).err().map(|e| e.status));
    }
    eprintln!("statuses after replacement: {statuses:?}");
    assert!(
        statuses.iter().all(Option::is_none),
        "stale soft pins must select again: {statuses:?}"
    );
}

#[test]
fn wrong_route_refuses_but_keeps_a_continuation() {
    let work = Fake::new();
    let routing = Routing::new(
        vec![row(&["a"], Some("one")), row(&["b"], Some("two"))],
        &work.backends(),
        Default::default(),
    )
    .unwrap();
    let mut first = choose(&routing, &work, Some("one"), None).unwrap();
    first.next();
    first.accept("a");
    first
        .response_binding("/v1/responses")
        .unwrap()
        .observe(&serde_json::json!({"object":"response", "id":"retained"}));
    let follow = |model: &str| {
        routing.select(
            "/v1/responses",
            "POST",
            Hints {
                model: Some(model.into()),
                previous: Some("retained".into()),
                ..Default::default()
            },
            None,
            None,
            crate::test_support::job(),
            work.clone(),
        )
    };
    assert_eq!(follow("two").err().unwrap().status, StatusCode::CONFLICT);
    assert_eq!(order_of(follow("one").unwrap().1), ["a"]);
}

#[test]
fn a_caller_at_its_binding_share_gives_up_its_least_recent_binding() {
    let (work, d) = (Fake::new(), Default::default());
    let routing = Routing::new(vec![row(&["a"], None)], &work.backends(), d).unwrap();
    let mut selected = choose(&routing, &work, None, None).unwrap();
    selected.next().unwrap();
    let responses = selected.response_binding("/v1/responses").unwrap();
    for id in 0..=MAX_BINDINGS_PER_CALLER {
        responses.observe(&serde_json::json!({"id": id.to_string(), "object": "response"}));
    }
    let newest = (
        None,
        routing.key(
            "response",
            &[
                family("/v1/responses"),
                &MAX_BINDINGS_PER_CALLER.to_string(),
            ],
        ),
    );
    {
        let state = routing.memory.state.lock().unwrap();
        assert_eq!(state.bindings.len(), MAX_BINDINGS_PER_CALLER);
        assert!(state.bindings.contains_key(&newest));
    }
    assert!(choose(&routing, &work, None, Some("new")).is_ok());
}

#[tokio::test]
async fn n4_and_n5_instance_fence_and_pre_proposal_cancellation() {
    use crate::jobs::{Origin, Request as JReq};
    use crate::router::{bind_work, with_models};
    use axum::{body::Body, http::Request};
    use tower::ServiceExt as _;
    let (v1, v2, jobs) = (Fake::new(), Fake::new(), crate::test_support::jobs());
    let (d, m, p) = (Default::default(), Default::default(), "/v1/responses");
    let rows = vec![row(&["a"], None)];
    let (r, e) = with_models(rows, &v1.backends(), jobs.clone(), d, &m)
        .await
        .unwrap();
    let req = Request::post(p)
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let res = bind_work(r, v2.clone()).oneshot(req).await.unwrap();
    assert!(e.is_empty() && res.status() == StatusCode::SERVICE_UNAVAILABLE);
    assert!(v2.calls.lock().unwrap().is_empty());

    let seen = Arc::new(tokio::sync::Notify::new());
    let mut w = Fake::new();
    Arc::get_mut(&mut w).unwrap().gate = Some(seen.clone());
    let jr = JReq {
        origin: Origin::Local,
        method: "POST".into(),
        path: p.into(),
    };
    let (j, d, h) = (
        jobs.admit(&jr).unwrap(),
        Default::default(),
        Hints::default(),
    );
    let rt = Routing::new(vec![row(&["a", "b"], None)], &w.backends(), d).unwrap();
    let (_, mut s) = rt
        .select(p, "POST", h, None, None, j.clone(), w.clone())
        .unwrap();
    let ex = crate::route::RouteExecution {
        packages: Default::default(),
    };
    let f = WorkFetchRequest {
        service: "s".into(),
        method: "m".into(),
        body: vec![],
    };
    let t = tokio::spawn(async move {
        let mut st = ex.fetch(&mut s, |_| Ok(f.clone())).await?;
        st.next().await.transpose()
    });
    seen.notified().await;
    assert!(jobs.cancel(j.id()));
    assert!(matches!(t.await.unwrap(), Err(WorkGatewayError::Busy(_))));
    assert_eq!(*w.calls.lock().unwrap(), ["a"]);
}
