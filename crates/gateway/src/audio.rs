//! Multipart transcription request and response shapes.
use super::{
    GatewayError, GatewayResult, json_error,
    pipeline::{self, Operation, Reply},
    route::RouteExecution,
};
use axum::response::sse::Event;
use axum::{
    Extension, Router,
    body::{Body, Bytes},
    extract::{FromRequest, Multipart, Request, State},
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::post,
};
use hellas_adaptors::openai::audio_transcriptions::TranscriptionForm;
use hellas_client::model::{ModelRequest, ModelResponse, wav};
use hellas_rpc::{
    protocol::invocation::output::{ArtifactChunk, InvocationOutput},
    provenance::ExecutionProvenance,
};
use std::{convert::Infallible, sync::Arc};
pub(super) const PATH: &str = "/v1/audio/transcriptions";
pub(super) const MAX_REQUEST_BYTES: usize = wav::MAX_WAV_BYTES + (64 << 10);

pub(super) fn is_multipart(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("multipart/form-data"))
}

struct AudioState {
    max_tokens: usize,
    /// Every renderer publishes the text while it is generated. Otherwise
    /// `stream` is ignored, as OpenAI ignores it for whisper-1.
    streams: bool,
    work: Arc<RouteExecution>,
}

pub(super) fn router(max_tokens: usize, work: Arc<RouteExecution>) -> GatewayResult<Router> {
    work.require_kind(hellas_client::model::ModelKind::Transcription)?;
    let capacity = work
        .packages
        .values()
        .map(|package| package.transcription_capacity())
        .min()
        .flatten()
        .ok_or_else(|| {
            GatewayError::Presentation("audio route needs a transcription model".into())
        })?;
    if max_tokens == 0 || max_tokens > capacity {
        return Err(super::GatewayConfigError::MaxTokens.into());
    }
    let streams = work
        .packages
        .values()
        .all(|package| package.transcript_stream().is_some());
    Ok(Router::new()
        .route(PATH, post(handle))
        .with_state(Arc::new(AudioState {
            max_tokens,
            streams,
            work,
        })))
}

#[derive(Clone)]
struct AudioRequest {
    file: Bytes,
    language: Option<String>,
    text: bool,
    stream: bool,
}

pub(super) fn decode<'a>(
    parts: &'a mut Parts,
    body: &'a Bytes,
) -> futures::future::BoxFuture<'a, Result<crate::affinity::Hints, Box<Response>>> {
    Box::pin(async move {
        let mut multipart = Multipart::from_request(
            Request::from_parts(parts.clone(), Body::from(body.clone())),
            &(),
        )
        .await
        .map_err(IntoResponse::into_response)?;
        let mut form = TranscriptionForm::default();
        let multipart_error = |error: axum::extract::multipart::MultipartError| {
            json_error(error.status(), error.body_text())
        };
        while let Some(field) = multipart.next_field().await.map_err(multipart_error)? {
            let name = field.name().unwrap_or_default().to_owned();
            form.admit(&name).map_err(crate::request_error)?;
            let bytes = field.bytes().await.map_err(multipart_error)?;
            if name == "file" && bytes.len() > wav::MAX_WAV_BYTES {
                return Err(Box::new(StatusCode::PAYLOAD_TOO_LARGE.into_response()));
            }
            form.insert(&name, bytes.into())
                .map_err(crate::request_error)?;
        }
        let model = form.model().map_err(crate::request_error)?.to_owned();
        let request = form.finish(&model).map_err(crate::request_error)?;
        parts.extensions.insert(AudioRequest {
            file: Bytes::from(request.file),
            language: request.language,
            text: request.text,
            stream: request.stream,
        });
        Ok(crate::affinity::Hints {
            model: Some(model),
            ..Default::default()
        })
    })
}

async fn handle(
    State(state): State<Arc<AudioState>>,
    Extension(selected): Extension<crate::routing::Selection>,
    Extension(AudioRequest {
        file,
        language,
        text,
        stream,
    }): Extension<AudioRequest>,
) -> Response {
    let samples = match tokio::task::spawn_blocking(move || wav::decode(&file)).await {
        Ok(Ok(samples)) => samples,
        Ok(Err(error)) => return json_error(StatusCode::BAD_REQUEST, error.to_string()),
        Err(error) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    if stream && state.streams {
        return streamed(&state, selected, &samples, language.as_deref()).await;
    }
    pipeline::buffered(
        &state.work,
        selected,
        Operation::Compute(ModelRequest::Transcription {
            samples: &samples,
            language: language.as_deref(),
            max_new_tokens: state.max_tokens,
        }),
        move |output| match output {
            ModelResponse::Transcription(result) if text => Ok(Reply::PlainText(result.text)),
            ModelResponse::Transcription(result) => {
                Ok(Reply::Json(serde_json::json!({"text":result.text})))
            }
            _ => Err(pipeline::invalid_output("unexpected model response")),
        },
    )
    .await
}
/// Run the job and answer with its text as it is generated: OpenAI's
/// `transcript.text.delta` events, then `transcript.text.done` with the
/// whole text and, once the provider signed it, the `hellas` provenance.
async fn streamed(
    state: &AudioState,
    mut selected: crate::routing::Selection,
    samples: &[f32],
    language: Option<&str>,
) -> Response {
    let started = state
        .work
        .compute(&mut selected, false, |_| ModelRequest::Transcription {
            samples,
            language,
            max_new_tokens: state.max_tokens,
        })
        .await;
    let (package, mut events) = match started {
        Ok(started) => started,
        Err(error) => return crate::work_error(error),
    };
    let Some(decoder) = package.transcript_stream() else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "transcription renderer does not stream",
        );
    };
    let accepted = crate::accepted(&mut events).await;
    let mut response = crate::sse_response(transcript_events(events, accepted.clone(), decoder));
    if let Some(accepted) = accepted {
        response.extensions_mut().insert(accepted);
    }
    response
}

/// What a streamed transcription needs from the model's text decoder.
/// Errors keep their full chain as the message.
trait TextChunks: Send + 'static {
    fn push(&mut self, chunk: &ArtifactChunk) -> Result<String, String>;
    /// The text not yet returned and the whole text.
    fn finish(self, output: &InvocationOutput) -> Result<(String, String), String>;
}
impl TextChunks for hellas_client::model::TranscriptStream {
    fn push(&mut self, chunk: &ArtifactChunk) -> Result<String, String> {
        self.push(chunk).map_err(|error| format!("{error:#}"))
    }
    fn finish(self, output: &InvocationOutput) -> Result<(String, String), String> {
        let (rest, transcript) = self.finish(output).map_err(|error| format!("{error:#}"))?;
        Ok((rest, transcript.text))
    }
}

fn transcript_events(
    mut events: crate::WorkOutputStream<crate::ComputeEvent>,
    accepted: Option<ExecutionProvenance>,
    mut decoder: impl TextChunks,
) -> impl futures::Stream<Item = Result<Event, Infallible>> + Send + 'static {
    use futures::StreamExt as _;
    let delta = |delta: String| {
        crate::sse_data(&serde_json::json!({"type": "transcript.text.delta", "delta": delta}))
    };
    // The response has started, so a failure is an `error` event in the
    // OpenAI error shape, which clients raise on.
    let failure = |message: String| {
        crate::sse_event_data("error", &hellas_adaptors::openai::error_json(message))
    };
    async_stream::stream! {
        let mut signed = None;
        while let Some(event) = events.next().await {
            match event {
                Ok(crate::WorkEvent::Accepted(_)) => {}
                Ok(crate::WorkEvent::Transcript(transcript)) => signed = Some(transcript),
                Ok(crate::WorkEvent::Output(crate::ComputeEvent::Output(chunk))) => {
                    match decoder.push(&chunk) {
                        Ok(text) if text.is_empty() => {}
                        Ok(text) => yield Ok(delta(text)),
                        Err(error) => {
                            yield Ok(failure(error));
                            return;
                        }
                    }
                }
                Ok(crate::WorkEvent::Output(crate::ComputeEvent::Done { output, .. })) => {
                    match decoder.finish(&output) {
                        Ok((rest, text)) => {
                            if !rest.is_empty() {
                                yield Ok(delta(rest));
                            }
                            let mut done = serde_json::json!({"type": "transcript.text.done", "text": text});
                            if let Some(transcript) = &signed {
                                done["hellas"] = serde_json::to_value(
                                    crate::backend::provenance::completed_provenance(accepted.as_ref(), transcript),
                                )
                                .expect("provenance serializes");
                            }
                            yield Ok(crate::sse_data(&done));
                        }
                        Err(error) => {
                            yield Ok(failure(error));
                        }
                    }
                    return;
                }
                Err(error) => {
                    let error: hellas_adaptors::BackendError = error.into();
                    yield Ok(failure(error.to_string()));
                    return;
                }
            }
        }
        yield Ok(failure("execution stream ended without terminal outcome".into()));
    }
}

#[cfg(test)]
mod tests;
