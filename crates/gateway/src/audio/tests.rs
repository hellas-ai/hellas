use super::*;
use crate::{ComputeEvent, WorkEvent};
use crate::{WorkExecutionBackend, WorkGatewayError, WorkOutputStream, WorkShutdownError};
use axum::body::Body;
use hellas_rpc::{
    JsonBytes,
    protocol::invocation::{
        Artifact,
        compute::RunMetadata,
        output::{ArtifactChunk, InvocationOutput, Outcome},
    },
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tower::ServiceExt;

#[derive(Default)]
struct Fake {
    calls: AtomicUsize,
    started: tokio::sync::Notify,
    provenance: Option<(hellas_rpc::provenance::ExecutionProvenance, Vec<u8>)>,
    invalid_output: Option<Outcome>,
    truncated: bool,
}
impl WorkExecutionBackend for Fake {
    crate::test_support::no_fetch!();
    fn backends(&self) -> Vec<crate::BackendInfo> {
        crate::test_support::backend({
            Some(hellas_client::model::evaluator(
                hellas_client::model::GpuDialect::Hip,
                "gfx1151",
            ))
        })
    }
    fn run(
        &self,
        _backend: &str,
        _request_job: Arc<crate::jobs::Job>,
        job: hellas_client::model::ComputeJob,
    ) -> Result<WorkOutputStream<ComputeEvent>, WorkGatewayError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.started.notify_one();
        assert_eq!(job.plan.calls[0].entry, "whisper.setup");
        assert_eq!(job.plan.calls[1].entry, "whisper.transcribe");
        assert!(job.plan.step.is_none());
        assert_eq!(
            job.inputs
                .iter()
                .find(|a| a.name == "features")
                .unwrap()
                .bytes
                .as_bytes()
                .len(),
            960000
        );
        let artifact = Artifact::new(
            "transcription",
            "catena.bytes.v1",
            [2u64, 5, u64::from(!self.truncated), 0, 1, 0, 0]
                .into_iter()
                .flat_map(u64::to_le_bytes)
                .collect(),
        );
        let chunk = ArtifactChunk {
            name: artifact.name.clone(),
            format: artifact.format.clone(),
            offset: 0,
            bytes: artifact.bytes.clone(),
        };
        let mut output = InvocationOutput {
            outcome: Outcome::Succeeded,
            artifacts: vec![artifact],
            metadata: JsonBytes(
                hellas_rpc::canonical_dag_cbor(&RunMetadata {
                    steps: 0,
                    stop: None,
                })
                .unwrap(),
            ),
        };
        if let Some(outcome) = self.invalid_output {
            output.outcome = outcome;
            output.artifacts.clear();
        }
        let events = [
            ComputeEvent::Output(chunk),
            ComputeEvent::Done {
                output,
                provider: hellas_auth::ProducerSigningKey::from_secret_bytes([9; 32])
                    .unwrap()
                    .public_key(),
            },
        ];
        let provenance = self.provenance.clone();
        Ok(Box::pin(async_stream::stream! {
            for source in &job.environment.sources {
                let reader = job.content.0.open_verified(&job.content.1, *source, None).await.unwrap().unwrap();
                let bytes = reader.read_all(*source, &job.content.0.ram_pool()).await.unwrap();
                assert!(!bytes.is_empty());
            }
            if let Some((accepted, _)) = &provenance {
                yield Ok(WorkEvent::Accepted(accepted.clone()));
            }
            for event in events {
                if matches!(event, ComputeEvent::Done { .. }) && let Some((_, transcript)) = &provenance {
                    yield Ok(WorkEvent::Transcript(transcript.clone()));
                }
                yield Ok(WorkEvent::Output(event));
            }
        }))
    }
    fn drain(&self) -> futures::future::BoxFuture<'_, Result<(), WorkShutdownError>> {
        Box::pin(async { Ok(()) })
    }
}
fn options(name: &str) -> crate::Route {
    crate::test_support::route(crate::Presentation::Model {
        modality: hellas_client::model::ModelKind::Transcription,
        model: name.into(),
        package: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../client/src/model/whisper/mini")
            .into(),
        max_tokens: 4,
    })
}
async fn app(names: &[&str], work: Arc<Fake>) -> Router {
    crate::router::router(
        names.iter().map(|n| options(n)).collect(),
        work,
        crate::test_support::jobs(),
        Default::default(),
    )
    .await
    .unwrap()
    .layer(crate::provenance_layer::ProvenanceLayer)
}
fn wav(rate: u32, frames: usize) -> Vec<u8> {
    let bytes = frames as u32 * 2;
    let mut result = Vec::new();
    result.extend(b"RIFF");
    result.extend((36 + bytes).to_le_bytes());
    result.extend(b"WAVEfmt ");
    result.extend(16u32.to_le_bytes());
    result.extend(1u16.to_le_bytes());
    result.extend(1u16.to_le_bytes());
    result.extend(rate.to_le_bytes());
    result.extend((rate * 2).to_le_bytes());
    result.extend(2u16.to_le_bytes());
    result.extend(16u16.to_le_bytes());
    result.extend(b"data");
    result.extend(bytes.to_le_bytes());
    result.resize(44 + bytes as usize, 0);
    result
}
fn request(fields: &[(&str, &[u8])]) -> Request {
    let mut body = Vec::new();
    for (name, data) in fields {
        body.extend(
            format!("--audio-boundary\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n")
                .as_bytes(),
        );
        body.extend_from_slice(data);
        body.extend(b"\r\n");
    }
    body.extend(b"--audio-boundary--\r\n");
    Request::post(PATH)
        .header(
            "content-type",
            "multipart/form-data; boundary=audio-boundary",
        )
        .body(Body::from(body))
        .unwrap()
}
#[tokio::test]
async fn transcriptions_carry_provenance_through_archive_in_both_formats() {
    use base64::Engine as _;
    use hellas_rpc::provenance::{
        COMMITMENT_KEY, ExecutionProvenance, PROVIDER_KEY, TRANSCRIPT_KEY, encode_public_key,
    };
    use http_body_util::BodyExt as _;
    let accepted = ExecutionProvenance {
        commitment_id: [0xab; 32],
        provider: hellas_auth::ProducerSigningKey::from_secret_bytes([9; 32])
            .unwrap()
            .public_key(),
    };
    let transcript = b"exact canonical signed bytes".to_vec();
    let encoded = base64::engine::general_purpose::STANDARD.encode(&transcript);
    let fake = Arc::new(Fake {
        provenance: Some((accepted.clone(), transcript)),
        ..Default::default()
    });
    let base = app(&["tiny"], fake.clone()).await;
    let root = tempfile::tempdir().unwrap();
    for zdr in [false, true] {
        let policy = crate::archive::Policy::new(
            crate::ArchiveOptions {
                directory: root.path().join(if zdr { "zdr" } else { "retaining" }),
                zdr,
            },
            crate::test_support::jobs(),
        );
        policy.prepare();
        let app = base.clone().layer(axum::middleware::from_fn_with_state(
            policy,
            crate::archive::record,
        ));
        for format in ["json", "text"] {
            let response = app
                .clone()
                .oneshot(request(&[
                    ("model", b"tiny"),
                    ("file", &wav(16000, 160)),
                    ("language", b"en"),
                    ("response_format", format.as_bytes()),
                ]))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[COMMITMENT_KEY], "ab".repeat(32));
            assert_eq!(
                response.headers()[PROVIDER_KEY],
                encode_public_key(&accepted.provider)
            );
            if format == "text" {
                assert_eq!(response.headers()["trailer"], TRANSCRIPT_KEY);
            }
            let collected = response.into_body().collect().await.unwrap();
            if format == "text" {
                assert_eq!(collected.trailers().unwrap()[TRANSCRIPT_KEY], encoded);
                assert_eq!(&collected.to_bytes()[..], b"hi there");
            } else {
                let value: serde_json::Value =
                    serde_json::from_slice(&collected.to_bytes()).unwrap();
                assert_eq!(
                    value,
                    serde_json::json!({"text": "hi there", "hellas": {
                        "commitment": "ab".repeat(32), "provider": encode_public_key(&accepted.provider), "transcript": encoded,
                    }})
                );
            }
        }
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn truncated_transcription_is_rejected_in_both_formats() {
    let fake = Arc::new(Fake {
        truncated: true,
        ..Default::default()
    });
    let app = app(&["tiny"], fake).await;
    for format in ["json", "text"] {
        let response = app
            .clone()
            .oneshot(request(&[
                ("model", b"tiny"),
                ("file", &wav(16000, 160)),
                ("response_format", format.as_bytes()),
            ]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body["error"]["message"],
            "transcription reached the token limit; retry a shorter recording"
        );
        assert!(body.get("text").is_none());
    }
}

#[tokio::test]
async fn completed_transcription_errors_preserve_the_verified_transcript() {
    use base64::Engine as _;
    use hellas_rpc::provenance::{COMMITMENT_KEY, ExecutionProvenance};
    for outcome in [
        Outcome::Succeeded,
        Outcome::Failed(hellas_rpc::protocol::invocation::output::FailureReason::Execution),
    ] {
        let fake = Arc::new(Fake {
            invalid_output: Some(outcome),
            provenance: Some((
                ExecutionProvenance {
                    commitment_id: [0xab; 32],
                    provider: hellas_auth::ProducerSigningKey::from_secret_bytes([9; 32])
                        .unwrap()
                        .public_key(),
                },
                b"verified transcript".to_vec(),
            )),
            ..Default::default()
        });
        let app = app(&["tiny"], fake).await;
        for format in ["json", "text"] {
            let response = app
                .clone()
                .oneshot(request(&[
                    ("model", b"tiny"),
                    ("file", &wav(16000, 160)),
                    ("response_format", format.as_bytes()),
                ]))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(response.headers()[COMMITMENT_KEY], "ab".repeat(32));
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(value["error"]["message"].is_string());
            assert_eq!(
                value["hellas"]["transcript"],
                base64::engine::general_purpose::STANDARD.encode(b"verified transcript")
            );
        }
    }
}

#[tokio::test]
async fn shared_audio_path_uses_multipart_model_and_its_own_body_limit() {
    let fake = Arc::new(Fake::default());
    let base = app(&["tiny", "second"], fake.clone()).await;
    let root = tempfile::tempdir().unwrap();
    for zdr in [false, true] {
        let policy = crate::archive::Policy::new(
            crate::ArchiveOptions {
                directory: root.path().join(if zdr { "zdr" } else { "retaining" }),
                zdr,
            },
            crate::test_support::jobs(),
        );
        policy.prepare();
        let app = base.clone().layer(axum::middleware::from_fn_with_state(
            policy,
            crate::archive::record,
        ));
        // Valid 30s mono 48kHz WAV exceeds axum's ordinary 2 MiB limit.
        let large = wav(48000, 48000 * 30);
        let response = app
            .clone()
            .oneshot(request(&[("file", &large), ("model", b"second")]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(request(&[("file", &large), ("model", b"missing")]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let response = app
            .clone()
            .oneshot(request(&[("model", b"tiny"), ("model", b"second")]))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(
            !response
                .headers()
                .contains_key(hellas_rpc::provenance::COMMITMENT_KEY)
        );
        assert!(
            !response
                .headers()
                .contains_key(hellas_rpc::provenance::PROVIDER_KEY)
        );
        let ordinary = Request::post("/v1/completions")
            .body(Body::from(vec![
                0;
                hellas_fetch::http::MAX_FETCH_REQUEST_BODY_BYTES
                    + 1
            ]))
            .unwrap();
        assert_eq!(
            app.oneshot(ordinary).await.unwrap().status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }
    assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
}
#[tokio::test]
async fn malformed_audio_and_unsupported_options_never_reach_work() {
    let fake = Arc::new(Fake::default());
    let app = app(&["tiny"], fake.clone()).await;
    let wav = wav(16000, 400);
    for fields in [
        vec![("model", &b"tiny"[..]), ("file", &b"not wav"[..])],
        vec![
            ("model", &b"tiny"[..]),
            ("file", &wav[..]),
            ("language", &b"xx"[..]),
        ],
    ] {
        let response = app.clone().oneshot(request(&fields)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let response = app
        .oneshot(request(&[
            ("model", b"tiny"),
            ("file", &vec![0; MAX_REQUEST_BYTES]),
        ]))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn invalid_family_and_capacity_are_startup_errors() {
    let mut route = options("tiny");
    let crate::Presentation::Model { max_tokens, .. } = &mut route.presentation else {
        unreachable!()
    };
    *max_tokens = 5;
    assert!(
        crate::router::router(
            vec![route],
            Arc::new(Fake::default()),
            crate::test_support::jobs(),
            Default::default()
        )
        .await
        .is_err()
    );
}
#[tokio::test]
async fn zdr_accepts_large_valid_multipart_wav() {
    let fake = Arc::new(Fake::default());
    let base = app(&["tiny"], fake.clone()).await;
    let root = tempfile::tempdir().unwrap();
    let policy = crate::archive::Policy::new(
        crate::ArchiveOptions {
            directory: root.path().into(),
            zdr: true,
        },
        crate::test_support::jobs(),
    );
    policy.prepare();
    let app = base.layer(axum::middleware::from_fn_with_state(
        policy,
        crate::archive::record,
    ));
    // Six seconds of stereo 32-bit PCM at 192 kHz is valid and exceeds 8 MiB.
    let frames = 192_000u32 * 6;
    let bytes = frames * 8;
    let mut wav = Vec::new();
    wav.extend(b"RIFF");
    wav.extend((36 + bytes).to_le_bytes());
    wav.extend(b"WAVEfmt ");
    wav.extend(16u32.to_le_bytes());
    wav.extend(1u16.to_le_bytes());
    wav.extend(2u16.to_le_bytes());
    wav.extend(192_000u32.to_le_bytes());
    wav.extend((192_000u32 * 8).to_le_bytes());
    wav.extend(8u16.to_le_bytes());
    wav.extend(32u16.to_le_bytes());
    wav.extend(b"data");
    wav.extend(bytes.to_le_bytes());
    wav.resize(44 + bytes as usize, 0);
    assert!(wav.len() > 8 * 1024 * 1024);
    let response = app
        .oneshot(request(&[("file", &wav), ("model", b"tiny")]))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn whisper_ignores_stream_as_openai_does_for_whisper_1() {
    let fake = Arc::new(Fake::default());
    let response = app(&["tiny"], fake.clone())
        .await
        .oneshot(request(&[
            ("model", b"tiny"),
            ("file", &wav(16000, 160)),
            ("stream", b"true"),
        ]))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/json");
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["text"], "hi there");
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

/// Token IDs as text: each u64le word is one character.
struct Letters {
    bytes: Vec<u8>,
}
impl TextChunks for Letters {
    fn push(&mut self, chunk: &ArtifactChunk) -> Result<String, String> {
        if chunk.name != "emitted" {
            return Ok(String::new());
        }
        self.bytes.extend_from_slice(chunk.bytes.as_bytes());
        Ok(chunk
            .bytes
            .as_bytes()
            .as_chunks::<8>()
            .0
            .iter()
            .map(|word| char::from(word[0]))
            .collect())
    }
    fn finish(self, output: &InvocationOutput) -> Result<(String, String), String> {
        if !output.is_success() {
            return Err("transcription failed".into());
        }
        let text = self
            .bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|w| char::from(w[0]));
        Ok(("!".into(), text.collect()))
    }
}

fn chunk(name: &str, offset: u64, text: &str) -> ComputeEvent {
    ComputeEvent::Output(ArtifactChunk {
        name: name.into(),
        format: "catena.u64le.v1".into(),
        offset,
        bytes: JsonBytes(
            text.bytes()
                .flat_map(|b| u64::from(b).to_le_bytes())
                .collect(),
        ),
    })
}

fn done(outcome: Outcome) -> ComputeEvent {
    ComputeEvent::Done {
        output: InvocationOutput {
            outcome,
            artifacts: vec![],
            metadata: JsonBytes(vec![]),
        },
        provider: hellas_auth::ProducerSigningKey::from_secret_bytes([9; 32])
            .unwrap()
            .public_key(),
    }
}

async fn sse(events: Vec<Result<WorkEvent<ComputeEvent>, WorkGatewayError>>) -> Vec<String> {
    use futures::StreamExt as _;
    let accepted = hellas_rpc::provenance::ExecutionProvenance {
        commitment_id: [0xab; 32],
        provider: hellas_auth::ProducerSigningKey::from_secret_bytes([9; 32])
            .unwrap()
            .public_key(),
    };
    let stream = transcript_events(
        Box::pin(futures::stream::iter(events)),
        Some(accepted),
        Letters { bytes: Vec::new() },
    );
    let response = crate::sse_response(stream.boxed());
    let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
    String::from_utf8(body.to_vec())
        .unwrap()
        .split("\n\n")
        .filter(|event| !event.is_empty())
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn streamed_transcripts_send_deltas_then_the_signed_whole() {
    use base64::Engine as _;
    let events = sse(vec![
        Ok(WorkEvent::Output(chunk("emitted", 0, "hi"))),
        Ok(WorkEvent::Output(chunk("control", 0, "\0"))),
        Ok(WorkEvent::Output(chunk("emitted", 16, " you"))),
        Ok(WorkEvent::Transcript(b"signed".to_vec())),
        Ok(WorkEvent::Output(done(Outcome::Succeeded))),
    ])
    .await;
    let data: Vec<serde_json::Value> = events
        .iter()
        .map(|event| serde_json::from_str(event.strip_prefix("data: ").unwrap()).unwrap())
        .collect();
    let deltas: Vec<_> = data[..3]
        .iter()
        .map(|d| d["delta"].as_str().unwrap())
        .collect();
    assert_eq!(deltas, ["hi", " you", "!"]);
    assert!(
        data[..3]
            .iter()
            .all(|d| d["type"] == "transcript.text.delta")
    );
    assert_eq!(data[3]["type"], "transcript.text.done");
    assert_eq!(data[3]["text"], "hi you");
    assert_eq!(data[3]["hellas"]["commitment"], "ab".repeat(32));
    assert_eq!(
        data[3]["hellas"]["transcript"],
        base64::engine::general_purpose::STANDARD.encode(b"signed")
    );
    assert_eq!(data.len(), 4);
}

#[tokio::test]
async fn streamed_transcript_failures_end_with_an_error_event() {
    use hellas_rpc::protocol::invocation::output::FailureReason;
    for (events, message) in [
        (
            vec![
                Ok(WorkEvent::Output(chunk("emitted", 0, "hi"))),
                Ok(WorkEvent::Output(done(Outcome::Failed(
                    FailureReason::Execution,
                )))),
            ],
            "transcription failed",
        ),
        (
            vec![Ok(WorkEvent::Output(chunk("emitted", 0, "hi")))],
            "execution stream ended without terminal outcome",
        ),
        (
            vec![Err(WorkGatewayError::Execution(
                "provider went away".into(),
            ))],
            "provider went away",
        ),
    ] {
        let events = sse(events).await;
        let last = events.last().unwrap();
        let data = last.strip_prefix("event: error\ndata: ").unwrap();
        let value: serde_json::Value = serde_json::from_str(data).unwrap();
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap()
                .contains(message),
            "{value}"
        );
        assert!(!events.iter().any(|e| e.contains("transcript.text.done")));
    }
}
