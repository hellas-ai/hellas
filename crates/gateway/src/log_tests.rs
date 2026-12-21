//! Error answers reach the operator's log as events.
use axum::http::StatusCode;
use std::sync::{Arc, Mutex};
use tracing::{Event, Level, Metadata, Subscriber, field, span};

/// Each event: its level, target and `status` field.
type Events = Arc<Mutex<Vec<(Level, String, Option<u64>)>>>;

struct Recorder(Events);

struct Status(Option<u64>);
impl field::Visit for Status {
    fn record_u64(&mut self, field: &field::Field, value: u64) {
        if field.name() == "status" {
            self.0 = Some(value);
        }
    }
    fn record_debug(&mut self, field: &field::Field, value: &dyn std::fmt::Debug) {
        assert!(
            !format!("{value:?}").contains("private-fixture"),
            "request data logged in {}",
            field.name()
        );
    }
}

impl Subscriber for Recorder {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut status = Status(None);
        event.record(&mut status);
        let metadata = event.metadata();
        self.0
            .lock()
            .unwrap()
            .push((*metadata.level(), metadata.target().into(), status.0));
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

/// A refusal (here the 401 an unknown `x-api-key` gets, and a busy
/// backend's 503) is an event on the request target that the default filter
/// keeps: refusals at info, server errors as warnings. Before, the gateway
/// recorded them only on request spans, so `--log-file` stayed empty.
#[test]
fn errors_log_status_without_paths_or_seller_messages() {
    let events = Events::default();
    tracing::subscriber::with_default(Recorder(events.clone()), || {
        crate::path_error(
            "/v1/private-fixture",
            StatusCode::UNAUTHORIZED,
            "a current gateway credential is required",
        );
        crate::path_error(
            "/v1/chat/completions",
            StatusCode::SERVICE_UNAVAILABLE,
            "selected backend is temporarily unavailable",
        );
        crate::dispatch::backend_error(
            &hellas_adaptors::openai::chat_completions::OpenAiChatCompletionsAdaptor,
            "chatcmpl",
            hellas_adaptors::BackendError::rejected("seller refused: private-fixture"),
        );
    });
    let events = events.lock().unwrap();
    let logged: Vec<_> = events
        .iter()
        .filter(|(_, target, _)| target == "hellas_request")
        .map(|(level, _, status)| (*level, *status))
        .collect();
    assert_eq!(
        logged,
        [
            (Level::INFO, Some(401)),
            (Level::WARN, Some(503)),
            (Level::INFO, Some(400)),
        ]
    );
}
