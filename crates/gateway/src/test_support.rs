use crate::{
    BackendInfo, Presentation, Route, WorkExecutionBackend,
    route::RouteExecution,
    routing::{Routing, Selection},
};
use futures::FutureExt as _;
use std::sync::Arc;

pub fn backend(evaluator: Option<String>) -> Vec<BackendInfo> {
    vec![BackendInfo {
        instance: 1,
        id: "test".into(),
        evaluator,
        max_in_flight: 4,
        in_flight: 0,
        down: false,
        error: None,
    }]
}
pub fn route(presentation: Presentation) -> Route {
    Route {
        backends: vec!["test".into()],
        presentation,
    }
}
/// An untranslated HTTP route at `path` across `backends`, keyed by
/// `model` when named.
pub fn http_route(backends: &[&str], path: &str, model: Option<&str>) -> Route {
    let target = crate::HttpTarget {
        service: "test".into(),
        method: "test".into(),
        route: crate::HttpRoute {
            path: path.into(),
            method: "POST".into(),
            url: format!("https://example.com{path}"),
            tls: None,
            headers: vec![],
            max_response_bytes: 4096,
            models: model.map(|model| vec![model.into()]),
            operation: None,
        },
        formats: vec![],
    };
    Route {
        backends: backends.iter().map(|id| (*id).into()).collect(),
        presentation: Presentation::Http {
            targets: backends
                .iter()
                .map(|id| ((*id).into(), target.clone()))
                .collect(),
        },
    }
}
pub fn selection(work: Arc<dyn WorkExecutionBackend>) -> Selection {
    let routing = Routing::new(
        vec![http_route(&["test"], "/v1/test", None)],
        work,
        Default::default(),
    )
    .unwrap();
    routing
        .select(
            "/v1/test",
            "POST",
            Default::default(),
            None,
            None,
            crate::test_support::job(),
        )
        .now_or_never()
        .expect("a slot is free")
        .unwrap()
        .1
}
pub async fn execution(
    work: Arc<dyn WorkExecutionBackend>,
    presentation: Presentation,
) -> Arc<RouteExecution> {
    let packages = match &presentation {
        Presentation::Model { package, .. } => package
            .open_many(
                work.backends()
                    .into_iter()
                    .filter_map(|backend| backend.evaluator),
                None,
            )
            .await
            .unwrap(),
        _ => Default::default(),
    };
    Arc::new(RouteExecution { work, packages })
}

pub fn chat_tool_history() -> [serde_json::Value; 3] {
    use serde_json::json;

    [None, Some(json!(null)), Some(json!(""))].map(|content| {
        let mut request = json!({"model": "m", "max_tokens": 1, "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "tool_calls": [{"id": "a", "type": "function",
                "function": {"name": "f", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "a", "content": "ok"},
            {"role": "user", "content": "next"}
        ]});
        if let Some(content) = content {
            request["messages"][1]["content"] = content;
        }
        request
    })
}

pub fn jobs() -> Arc<crate::jobs::Jobs> {
    jobs_with(Default::default())
}

pub fn jobs_with(limit: Arc<crate::jobs::RequestLimit>) -> Arc<crate::jobs::Jobs> {
    Arc::new(crate::jobs::Jobs::new(
        limit,
        hellas_channel::test_support::context(),
    ))
}

pub fn job() -> Arc<crate::jobs::Job> {
    jobs()
        .admit(&crate::jobs::Request {
            origin: crate::jobs::Origin::Local,
            method: "POST".into(),
            path: "/test".into(),
        })
        .unwrap()
}

pub(crate) use crate::test_server as server;

/// Test backends that serve only Compute answer Fetch as unsupported.
macro_rules! no_fetch {
    () => {
        crate::test_support::unlimited!();
        fn fetch(
            &self,
            _: &str,
            _: std::sync::Arc<crate::jobs::Job>,
            _: crate::WorkFetchRequest,
        ) -> Result<crate::WorkFetchStream, crate::WorkGatewayError> {
            Err(crate::WorkGatewayError::Unsupported)
        }
    };
}
pub(crate) use no_fetch;

/// Any number of requests may run on a test backend at once.
macro_rules! unlimited {
    () => {
        fn slots(&self, _: &str) -> std::sync::Arc<tokio::sync::Semaphore> {
            tokio::sync::Semaphore::new(tokio::sync::Semaphore::MAX_PERMITS).into()
        }
    };
}
pub(crate) use unlimited;

/// Test backends that serve only Fetch answer Compute as unsupported.
macro_rules! no_run {
    () => {
        fn run(
            &self,
            _: &str,
            _: std::sync::Arc<crate::jobs::Job>,
            _: hellas_client::model::ComputeJob,
        ) -> Result<crate::WorkOutputStream<crate::ComputeEvent>, crate::WorkGatewayError> {
            Err(crate::WorkGatewayError::Unsupported)
        }
    };
}
pub(crate) use no_run;
