//! The text presentation: requests rendered locally into Compute text jobs.
use super::route::RouteExecution;
use crate::ComputeEvent;
use axum::Router;
use axum::extract::State;
use axum::routing::{MethodRouter, post};
use hellas_adaptors::anthropic::AnthropicMessagesAdaptor;
use hellas_adaptors::openai::{
    chat_completions::OpenAiChatCompletionsAdaptor, completions::OpenAiCompletionsAdaptor,
    responses::OpenAiResponsesAdaptor,
};
use hellas_adaptors::{
    BackendError, CanonicalExecution, ExecutionBackend, ExecutionRequest as WireExecutionRequest,
    ResponseFormat, WireAdaptor, seller::Dialect,
};
use hellas_presentation::TextPresentation;
use std::sync::Arc;

/// Reject controls the native executor cannot enforce before creating a job.
fn validate_native_text_request(canonical: &CanonicalExecution) -> Result<(), BackendError> {
    if !canonical.sampling.stop.is_empty() {
        return Err(BackendError::rejected(
            "custom stop sequences are not supported by native text execution",
        ));
    }
    // Native execution always takes the most likely token: temperature 0.
    if let Some(temperature) = canonical.sampling.temperature
        && temperature != 0.0
    {
        return Err(BackendError::rejected(format!(
            "`temperature` {temperature} is not supported: native text execution decodes greedily, as at temperature 0"
        )));
    }
    for (name, present) in [
        ("top_p", canonical.sampling.top_p.is_some()),
        ("logprobs", canonical.sampling.logprobs),
        ("top_logprobs", canonical.sampling.top_logprobs.is_some()),
        ("truncation", canonical.sampling.truncation.is_some()),
    ] {
        if present {
            return Err(BackendError::rejected(format!(
                "`{name}` is not supported by native text execution"
            )));
        }
    }
    if let Some(format) = &canonical.response_format {
        let unsupported = match format {
            ResponseFormat::Text => None,
            ResponseFormat::JsonObject => Some("json_object"),
            ResponseFormat::JsonSchema { .. } => Some("json_schema"),
            ResponseFormat::Raw(_) => Some("raw"),
        };
        if let Some(name) = unsupported {
            return Err(BackendError::rejected(format!(
                "response format `{name}` is not supported by native text execution"
            )));
        }
    }
    Ok(())
}

/// The paths the text presentation serves.
pub(super) const PATHS: [&str; 4] = [
    "/v1/chat/completions",
    "/v1/responses",
    ANTHROPIC_PATH,
    "/v1/completions",
];

/// The path served in the Anthropic Messages wire format.
pub(super) const ANTHROPIC_PATH: &str = "/v1/messages";

pub(super) fn router(state: Arc<TextState>) -> Router {
    text_router(state, |state, selection, _| {
        super::backend::GatewayBackend::new(state, selection)
    })
}

/// Serve every text protocol on the backend `backend` makes for each request,
/// given the dialect the request arrived in, if it is a seller's dialect.
pub(super) fn text_router<S, B>(
    state: Arc<S>,
    backend: fn(Arc<S>, crate::routing::Selection, Option<Dialect>) -> B,
) -> Router
where
    S: Send + Sync + 'static,
    B: ExecutionBackend + Send + 'static,
{
    Router::new()
        .route(
            PATHS[0],
            text(
                OpenAiChatCompletionsAdaptor,
                "OpenAI Chat Completions",
                "chatcmpl",
                Some(Dialect::OpenaiChat),
                backend,
            ),
        )
        .route(
            PATHS[1],
            text(
                OpenAiResponsesAdaptor,
                "OpenAI Responses",
                "resp",
                Some(Dialect::OpenaiResponses),
                backend,
            ),
        )
        .route(
            PATHS[2],
            text(
                AnthropicMessagesAdaptor,
                "Anthropic Messages",
                "msg",
                Some(Dialect::AnthropicMessages),
                backend,
            ),
        )
        .route(
            PATHS[3],
            text(
                OpenAiCompletionsAdaptor,
                "OpenAI Completions",
                "cmpl",
                None,
                backend,
            ),
        )
        .with_state(state)
}

/// Serve `adaptor`'s wire format on the backend made for each request.
fn text<A, S, B>(
    adaptor: A,
    surface: &'static str,
    id: &'static str,
    dialect: Option<Dialect>,
    backend: fn(Arc<S>, crate::routing::Selection, Option<Dialect>) -> B,
) -> MethodRouter<Arc<S>>
where
    A: WireAdaptor + Copy + Send + Sync + 'static,
    A::ParsedRequest: Send + 'static,
    A::StreamState: Send + 'static,
    S: Send + Sync + 'static,
    B: ExecutionBackend + Send + 'static,
{
    post(
        move |State(state): State<Arc<S>>,
              axum::Extension(selection): axum::Extension<crate::routing::Selection>,
              axum::Extension(body): axum::Extension<serde_json::Value>| async move {
            let context = super::dispatch::render_context(id, selection.job.now());
            let backend = backend(state, selection, dialect);
            super::dispatch::serve(adaptor, surface, context, backend, body).await
        },
    )
}

pub(super) struct TextState {
    pub(super) inference_metrics: super::backend::telemetry::InferenceMetrics,
    default_max_tokens: u32,
    presentation: Arc<TextPresentation>,
    execution: Arc<RouteExecution>,
}

pub(super) type TextEvents = crate::WorkOutputStream<ComputeEvent>;

pub(super) struct PreparedGeneration {
    pub(super) chat: Option<hellas_presentation::chat::ChatTurn>,
    pub(super) prepared: TextEvents,
    pub(super) prompt_tokens: u32,
    pub(super) presentation: Arc<TextPresentation>,
}

impl TextState {
    pub(super) async fn open(
        default_max_tokens: u32,
        execution: Arc<RouteExecution>,
    ) -> crate::GatewayResult<Self> {
        if default_max_tokens == 0 {
            return Err(crate::GatewayConfigError::MaxTokens.into());
        }
        execution.require_kind(hellas_client::model::ModelKind::Text)?;
        let package = execution
            .packages
            .values()
            .next()
            .ok_or_else(|| crate::GatewayError::Presentation("missing text model".into()))?
            .clone();
        let presentation =
            tokio::task::spawn_blocking(move || TextPresentation::from_gguf(package.gguf_path()?))
                .await
                .map_err(crate::GatewayError::Task)?
                .map_err(|error| crate::GatewayError::Presentation(error.into()))?;
        Ok(Self {
            inference_metrics: super::backend::telemetry::InferenceMetrics::new(),
            default_max_tokens,
            presentation: Arc::new(presentation),
            execution,
        })
    }

    pub(super) async fn prepare_wire_execution(
        &self,
        req: &WireExecutionRequest,
        selection: &mut crate::routing::Selection,
    ) -> Result<PreparedGeneration, BackendError> {
        let canonical = &req.canonical;
        validate_native_text_request(canonical)?;
        // A budget beyond the terms is cut to them; generation then ends
        // with the format's ordinary length stop.
        let max_tokens = canonical
            .sampling
            .max_output_tokens
            .unwrap_or(self.default_max_tokens);
        let chat = self.presentation.prepare(canonical).map_err(|err| {
            BackendError::rejected(format!("Failed to prepare model input: {err:#}"))
        })?;
        let prompt_tokens = chat.input_ids.len() as u32;
        let prompt = chat
            .input_ids
            .into_iter()
            .map(u64::from)
            .collect::<Vec<_>>();
        let (_, prepared) = self
            .execution
            .compute(selection, true, |steps| {
                hellas_client::model::ModelRequest::Text {
                    prompt_ids: &prompt,
                    max_new: u64::from(max_tokens).min(steps.unwrap_or(u64::MAX)),
                    stops: &[],
                }
            })
            .await?;
        Ok(PreparedGeneration {
            chat: Some(chat.turn),
            prepared,
            prompt_tokens,
            presentation: self.presentation.clone(),
        })
    }
}

#[cfg(test)]
mod tests;
