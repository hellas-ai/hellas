//! One exact route table for all HTTP presentations.
use crate::{
    BackendInfo, GatewayResult, Presentation, Route, WorkExecutionBackend, path_error,
    route::RouteExecution, routing::Routing,
};
use axum::{
    Extension, Json, Router, body::Body, extract::Request, http::StatusCode, response::Response,
    routing::get,
};
use hellas_client::model::{ModelPackage, ModelSpec};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub type Models = BTreeMap<ModelSpec, Result<BTreeMap<String, Arc<ModelPackage>>, String>>;
use tower::ServiceExt;

/// Live execution handle bound to each incoming HTTP request alongside its
/// snapshot's router so reloads never split route selection from execution.
#[derive(Clone)]
pub struct ActiveWork(pub Arc<dyn WorkExecutionBackend>);

/// Bind a standalone [`WorkExecutionBackend`] handle onto a router built by [`with_models`].
pub fn bind_work(router: Router, work: Arc<dyn WorkExecutionBackend>) -> Router {
    router.layer(Extension(ActiveWork(work)))
}

pub async fn router(
    routes: Vec<Route>,
    work: Arc<dyn WorkExecutionBackend>,
    jobs: Arc<crate::jobs::Jobs>,
    memory: Arc<crate::RoutingState>,
) -> GatewayResult<Router> {
    let mut evaluators: BTreeMap<ModelSpec, BTreeSet<String>> = BTreeMap::new();
    let backends = work.backends();
    for route in &routes {
        if let Some((_, package)) = route.model_package() {
            for id in &route.backends {
                let evaluator =
                    crate::BackendInfo::evaluator_for(&backends, id).ok_or_else(|| {
                        crate::GatewayError::Presentation(
                            format!("backend {id} has no Compute evaluator").into(),
                        )
                    })?;
                evaluators
                    .entry(package.clone())
                    .or_default()
                    .insert(evaluator.into());
            }
        }
    }
    let mut models = Models::new();
    for (spec, evaluators) in evaluators {
        models.insert(
            spec.clone(),
            Ok(spec
                .open_many(evaluators, None)
                .await
                .map_err(|error| crate::GatewayError::Presentation(error.into()))?),
        );
    }
    let (router, errors) = with_models(routes, &backends, jobs, memory, &models).await?;
    if let Some(error) = errors.into_values().next() {
        return Err(crate::GatewayError::Presentation(error.into()));
    }
    Ok(bind_work(router, work))
}

/// Assemble presentations from prepared packages and validated backend metadata.
/// Failed packages retain their route keys and answer 503 while the operator
/// repairs the live document. Callers attach the live [`ActiveWork`] per request
/// (from one daemon snapshot) or bind one via [`bind_work`].
pub async fn with_models(
    routes: Vec<Route>,
    backends: &[BackendInfo],
    jobs: Arc<crate::jobs::Jobs>,
    memory: Arc<crate::RoutingState>,
    models: &Models,
) -> GatewayResult<(Router, BTreeMap<String, String>)> {
    let routing = Routing::new(routes, backends, memory)?;
    let model_ids: BTreeSet<_> = routing
        .routes
        .iter()
        .flat_map(Route::keys)
        .filter_map(|(_, _, model)| model)
        .collect();
    let discovery = serde_json::json!({
        "object": "list",
        "data": model_ids.into_iter().map(|id| serde_json::json!({
            "id": id, "object": "model", "created": 0, "owned_by": "hellas"
        })).collect::<Vec<_>>()
    });
    let models_methods: BTreeSet<_> = routing
        .routes
        .iter()
        .flat_map(Route::keys)
        .filter_map(|(path, method, _)| (path == "/v1/models").then_some(method))
        .collect();
    let mut presentations = Vec::new();
    let mut errors = BTreeMap::new();
    for route in &routing.routes {
        let prepared: GatewayResult<Router> = async {
            let packages = match route.model_package() {
                Some((_, package)) => models
                    .get(package)
                    .ok_or_else(|| {
                        crate::GatewayError::Presentation("model was not prepared".into())
                    })?
                    .as_ref()
                    .map_err(|error| crate::GatewayError::Presentation(error.clone().into()))?
                    .clone(),
                _ => BTreeMap::new(),
            };
            let execution = Arc::new(RouteExecution { packages });
            Ok(match &route.presentation {
                Presentation::Model {
                    model,
                    package: _,
                    max_tokens,
                    modality,
                } => match modality {
                    hellas_client::model::ModelKind::Text => crate::state::router(Arc::new(
                        crate::state::TextState::open(*max_tokens, execution).await?,
                    )),
                    hellas_client::model::ModelKind::Decision => {
                        crate::decision::router(model.clone(), execution)?
                    }
                    hellas_client::model::ModelKind::Transcription => {
                        crate::audio::router(*max_tokens as usize, execution)?
                    }
                    hellas_client::model::ModelKind::Speech => unreachable!("validated route"),
                    hellas_client::model::ModelKind::Image => {
                        crate::image::router(model.clone(), execution)?
                    }
                },
                Presentation::Http { targets }
                    if targets.values().any(|target| !target.formats.is_empty()) =>
                {
                    crate::dialect::router(targets.clone(), execution)?
                }
                Presentation::Http { targets } => {
                    crate::http_fetch::router(targets.clone(), execution)?
                }
                Presentation::Speech { target, .. } => {
                    crate::speech::router(target.clone(), execution)?
                }
            })
        }
        .await;
        let router = match prepared {
            Ok(router) => router,
            Err(crate::GatewayError::Presentation(error)) => {
                let reason = error.to_string();
                for id in &route.backends {
                    errors.insert(id.clone(), reason.clone());
                }
                Router::new().fallback(move |request: Request| {
                    let reason = reason.clone();
                    async move {
                        path_error(
                            request.uri().path(),
                            StatusCode::SERVICE_UNAVAILABLE,
                            reason,
                        )
                    }
                })
            }
            Err(error) => return Err(error),
        };
        presentations.push(router);
    }
    let decoders: BTreeMap<_, crate::pipeline::Decode> = routing
        .routes
        .iter()
        .filter_map(|route| match route.presentation {
            Presentation::Speech { .. } => Some((
                crate::speech::PATH,
                crate::speech::decode as crate::pipeline::Decode,
            )),
            Presentation::Model {
                modality: hellas_client::model::ModelKind::Transcription,
                ..
            } => Some((
                crate::audio::PATH,
                crate::audio::decode as crate::pipeline::Decode,
            )),
            _ => None,
        })
        .collect();
    let decoders = Arc::new(decoders);
    let handler = move |request| {
        dispatch(
            routing.clone(),
            presentations.clone(),
            decoders.clone(),
            jobs.clone(),
            request,
        )
    };
    let mut router = Router::new().fallback(handler.clone());
    // Explicit GET passthrough wins; discovery must also leave other methods routable.
    if !models_methods.contains("GET") {
        let mut discovery = get(move || async move { Json(discovery) }).fallback(handler.clone());
        if models_methods.contains("HEAD") {
            discovery = discovery.head(handler);
        }
        router = router.route("/v1/models", discovery);
    }
    Ok((
        router.layer(axum::extract::DefaultBodyLimit::disable()),
        errors,
    ))
}

async fn dispatch(
    routing: Arc<Routing>,
    presentations: Vec<Router>,
    decoders: Arc<BTreeMap<&'static str, crate::pipeline::Decode>>,
    jobs: Arc<crate::jobs::Jobs>,
    request: Request,
) -> Response {
    let Some(ActiveWork(work)) = request.extensions().get::<ActiveWork>().cloned() else {
        return path_error(
            request.uri().path(),
            StatusCode::SERVICE_UNAVAILABLE,
            "gateway work backend is not bound",
        );
    };
    let job = match jobs.admit(&crate::jobs::Request {
        origin: request
            .extensions()
            .get::<crate::jobs::Origin>()
            .cloned()
            .unwrap_or(crate::jobs::Origin::Local),
        method: request.method().to_string(),
        path: request.uri().path().into(),
    }) {
        Ok(job) => job,
        Err(error) => return path_error(request.uri().path(), error.status, error.message),
    };
    let limit = request_limit(request.uri().path());
    let (mut parts, body) = request.into_parts();
    let path = parts.uri.path().to_owned();
    let body = match axum::body::to_bytes(body, limit).await {
        Ok(body) => body,
        Err(error) => {
            let status = crate::listener::unread_body(&error);
            let message = if status == StatusCode::REQUEST_TIMEOUT {
                "request body did not arrive in time"
            } else {
                "request body exceeds route limit"
            };
            return path_error(&path, status, message);
        }
    };
    let decoder = decoders.get(path.as_str()).copied().or_else(|| {
        (path == crate::audio::PATH
            && crate::audio::is_multipart(&parts.headers)
            && routing.has_named_route(&path, parts.method.as_str()))
        .then_some(crate::audio::decode as crate::pipeline::Decode)
    });
    let hints = match decoder.filter(|_| parts.method == axum::http::Method::POST) {
        Some(decode) => match decode(&mut parts, &body).await {
            Ok(hints) => hints,
            Err(response) => return *response,
        },
        None => match crate::affinity::Hints::read(&parts.headers, &body) {
            Ok((hints, value)) => {
                parts.extensions.insert(value);
                hints
            }
            Err(message) => return path_error(&path, StatusCode::BAD_REQUEST, message),
        },
    };
    let connection = parts
        .extensions
        .get::<axum::extract::ConnectInfo<crate::ConnectionId>>()
        .map(|c| &c.0);
    let (row, selection) = match routing.select(
        &path,
        parts.method.as_str(),
        hints,
        parts
            .extensions
            .get::<hellas_auth::authority::PrincipalId>()
            .copied(),
        connection,
        job,
        work,
    ) {
        Ok(selected) => selected,
        Err(failure) => {
            let mut response = path_error(&path, failure.status, failure.message);
            if let Some(retry) = failure.retry {
                response
                    .headers_mut()
                    .insert("retry-after", retry.to_string().parse().unwrap());
            }
            return response;
        }
    };
    parts.extensions.insert(selection);
    match presentations[row]
        .clone()
        .oneshot(Request::from_parts(parts, Body::from(body)))
        .await
    {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

/// The route budget applies before archival and extraction.
pub(crate) fn request_limit(path: &str) -> usize {
    if path == crate::audio::PATH {
        crate::audio::MAX_REQUEST_BYTES
    } else if path == crate::image::PATH {
        crate::image::MAX_REQUEST_BYTES
    } else if path == crate::decision::PATH {
        crate::decision::MAX_REQUEST_BYTES
    } else {
        hellas_fetch::http::MAX_FETCH_REQUEST_BODY_BYTES
    }
}
