//! Model families render the same opaque program-and-bytes Compute contract.
use super::{
    ModelSpec,
    flux::{Flux, ImageRequest},
    lfm3_audio::{self, Lfm3Audio, TranscriptStream},
    native,
    qwen3::Qwen3,
    source,
    speech::{Audio, Speech},
    whisper::Whisper,
};
use anyhow::{Context, Result, bail, ensure};
use hellas_rpc::ProgramManifest;
use hellas_rpc::protocol::invocation::{
    Artifact,
    compute::{Environment, Plan},
    output::InvocationOutput,
};
use hellas_store::content::{DiskStore, LocalStore, Scope};
use std::{path::Path, sync::Arc};

enum Family {
    Qwen3(Arc<Qwen3>),
    Lfm3Audio(Arc<Lfm3Audio>),
    Whisper(Arc<Whisper>),
    Flux(Arc<Flux>),
    Speech(Arc<Speech>),
}

pub struct ModelPackage {
    family: Family,
    evaluator: String,
}

/// What a model path serves, from its layout alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelKind {
    /// A local or pinned Hub text GGUF.
    Text,
    /// A streamed audio chat job with text, PCM and control chunks.
    AudioChat,
    /// A local or pinned Hub d1 GGUF.
    Decision,
    /// A local or pinned Whisper checkpoint, or an LFM3-Audio pair.
    Transcription,
    /// A local or pinned Flux checkpoint.
    Image,
    /// A local or pinned speech checkpoint.
    Speech,
}

impl ModelKind {
    pub fn of(path: &Path) -> Result<Self> {
        Ok(Self::named(path)?.0)
    }
    /// Gateway and request name, taken from the selected model file.
    pub fn named(path: &Path) -> Result<(Self, String)> {
        source::Source::open(&path.into())?.named()
    }
}

pub(super) fn model_name(path: &Path) -> Result<&str> {
    path.file_stem()
        .and_then(|s| s.to_str())
        .context("model needs a UTF-8 name")
}

#[derive(Clone, Copy)]
pub enum ModelRequest<'a> {
    AudioChat(super::AudioChatRequest<'a>),
    Speech {
        text: &'a str,
        voice: &'a str,
        speed: f32,
    },
    Image(ImageRequest<'a>),
    Text {
        prompt_ids: &'a [u64],
        max_new: u64,
        stops: &'a [u64],
    },
    /// One complete prompt per question; see [`super::decision`].
    Decision {
        prompts: &'a [Vec<u64>],
    },
    Transcription {
        samples: &'a [f32],
        language: Option<&'a str>,
        max_new_tokens: usize,
    },
}

/// One request, ready for `Job::compute` on any admitting provider.
pub struct ComputeJob {
    pub environment: Environment,
    pub plan: Plan,
    pub inputs: Vec<Artifact>,
    /// Always includes the environment and rendered program. Weight assets are
    /// ordinary content-addressed objects held by the provider.
    pub content: (LocalStore, Scope),
}

#[derive(Debug)]
pub enum ModelResponse {
    Tokens(Vec<u32>),
    /// Final-position vocabulary logits of each decision prompt.
    Logits(Vec<Vec<f32>>),
    Transcription(catena_models::harness::Transcript),
    Image(catena_models::harness::Picture),
    Speech(Audio),
}

impl ModelPackage {
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn flux_fixture(model: Flux, evaluator: &str) -> Self {
        Self {
            family: Family::Flux(Arc::new(model)),
            evaluator: evaluator.into(),
        }
    }

    /// GGUF metadata used by this package's tokenizer and template.
    pub fn gguf_path(&self) -> Result<&Path> {
        match &self.family {
            Family::Lfm3Audio(model) => Ok(model.path()),
            Family::Qwen3(model) => Ok(model.path.metadata()),
            _ => bail!("model package is not GGUF"),
        }
    }

    pub fn gguf_name(&self) -> Result<&str> {
        match &self.family {
            Family::Lfm3Audio(model) => model_name(model.path()),
            Family::Qwen3(model) => model_name(&model.path.source),
            _ => bail!("model package is not GGUF"),
        }
    }
    pub async fn open(path: &Path, evaluator: &str) -> Result<Self> {
        ModelSpec::from(path).open(evaluator, None).await
    }
}

impl ModelSpec {
    /// Identify the model without selecting an evaluator or generating programs.
    pub async fn identify(&self) -> Result<hellas_rpc::ContentId> {
        match self.resolve(None).await? {
            source::Resolved::Gguf(gguf) => Ok(super::qwen3::model(gguf.weights)?.content_id()?),
            source::Resolved::Lfm3Audio(pair) => Ok(pair.model()?.content_id()?),
            source::Resolved::Native(_, native) => Ok(native.model.content_id()?),
        }
    }
    pub async fn open(&self, evaluator: &str, store: Option<&DiskStore>) -> Result<ModelPackage> {
        let dialect = super::renderer(evaluator)?;
        let source = self.resolve(store).await?;
        ModelPackage::open_resolved(&source, evaluator, dialect).await
    }

    /// Open each distinct renderer once, sharing one resolved weight identity.
    pub async fn open_many(
        &self,
        evaluators: impl IntoIterator<Item = String>,
        store: Option<&DiskStore>,
    ) -> Result<std::collections::BTreeMap<String, Arc<ModelPackage>>> {
        let evaluators: std::collections::BTreeSet<_> = evaluators.into_iter().collect();
        let evaluators = evaluators
            .into_iter()
            .map(|evaluator| {
                let dialect = super::renderer(&evaluator)?;
                Ok((evaluator, dialect))
            })
            .collect::<Result<Vec<_>>>()?;
        if evaluators.is_empty() {
            return Ok(Default::default());
        }
        let source = self.resolve(store).await?;
        let mut packages = std::collections::BTreeMap::new();
        for (evaluator, dialect) in evaluators {
            let package = ModelPackage::open_resolved(&source, &evaluator, dialect).await?;
            packages.insert(evaluator, Arc::new(package));
        }
        Ok(packages)
    }

    async fn resolve(&self, store: Option<&DiskStore>) -> Result<source::Resolved> {
        let (spec, store) = (self.clone(), store.cloned());
        tokio::task::spawn_blocking(move || source::Source::open(&spec)?.resolve(store.as_ref()))
            .await?
    }
}

impl ModelPackage {
    pub(super) async fn open_resolved(
        source: &source::Resolved,
        evaluator: &str,
        dialect: super::GpuDialect,
    ) -> Result<Self> {
        Ok(Self {
            evaluator: evaluator.into(),
            family: match source {
                source::Resolved::Native(
                    kind @ (native::Kind::OmniVoice | native::Kind::Mms | native::Kind::Phonon),
                    source,
                ) => Family::Speech(Arc::new(
                    Speech::open_native(source.clone(), *kind, dialect).await?,
                )),
                source::Resolved::Native(native::Kind::Flux, source) => Family::Flux(Arc::new({
                    let source = source.clone();
                    tokio::task::spawn_blocking(move || Flux::open(source, dialect)).await??
                })),
                source::Resolved::Native(native::Kind::Whisper, source) => {
                    Family::Whisper(Arc::new(Whisper::open(source.clone(), dialect).await?))
                }
                source::Resolved::Lfm3Audio(pair) => {
                    Family::Lfm3Audio(Arc::new(Lfm3Audio::open(pair.clone(), dialect).await?))
                }
                source::Resolved::Gguf(source::Gguf {
                    path,
                    header,
                    weights,
                    ..
                }) => Family::Qwen3(Arc::new(
                    Qwen3::open(path.clone(), dialect, *weights, header.clone()).await?,
                )),
            },
        })
    }
    pub(super) fn decisions(&self) -> Result<&catena_models::systemone::Decisions> {
        match &self.family {
            Family::Qwen3(model) => model.decisions(),
            _ => bail!("model does not answer decisions"),
        }
    }
    /// The canonical assets shared by all programs this package renders.
    pub fn model(&self) -> &hellas_rpc::protocol::invocation::compute::Model {
        match &self.family {
            Family::Flux(flux) => &flux.native().model,
            Family::Qwen3(model) => &model.environment().model,
            Family::Lfm3Audio(model) => &model.environment().model,
            Family::Whisper(model) => &model.environment().model,
            Family::Speech(model) => &model.environment().model,
        }
    }
    /// The exact programs this package can render for its evaluator.
    pub fn programs(&self) -> Result<Vec<ProgramManifest>> {
        let environment = match &self.family {
            Family::Lfm3Audio(model) => model.environment(),
            Family::Whisper(model) => model.environment(),
            Family::Speech(model) => model.environment(),
            Family::Qwen3(model) => model.environment(),
            Family::Flux(model) => return model.programs(&self.evaluator),
        };
        Ok(vec![environment.manifest(&self.evaluator)?])
    }

    /// The Catena sources in the same order as `programs`. Read the exact
    /// bytes shipped with jobs, without preparing an inference request.
    pub async fn program_sources(&self) -> Result<Vec<String>> {
        let (environment, content) = match &self.family {
            Family::Whisper(model) => (model.environment(), &model.content),
            Family::Speech(model) => (model.environment(), &model.content),
            Family::Qwen3(model) => (model.environment(), &model.content),
            Family::Flux(model) => return model.sources().collect(),
        };
        let [source] = environment.sources[..] else {
            bail!("expected one source per rendered program");
        };
        let bytes = hellas_channel::content::read(
            &content.0,
            &content.1,
            source,
            hellas_rpc::protocol::invocation::compute::MAX_SOURCE_BYTES,
        )
        .await?;
        Ok(vec![std::str::from_utf8(&bytes)?.to_owned()])
    }

    /// Provider policy for exact rendered programs and their known setup contracts.
    pub fn compute_admissions(&self) -> Result<Vec<hellas_rpc::protocol::invocation::Admission>> {
        use hellas_rpc::protocol::invocation::Admission;
        let setup;
        let entries: &[&str] = match &self.family {
            Family::Lfm3Audio(model) => {
                setup = model.setup_entries();
                &setup
            }
            Family::Whisper(_) => &["whisper.setup"],
            Family::Flux(_) => &["flux.setup-text", "flux.setup-denoise", "flux.setup-vae"],
            Family::Speech(model) => model.setup_entries(),
            _ => &[],
        };
        self.programs()?
            .iter()
            .map(|manifest| Ok(Admission::exact(manifest, entries)?))
            .collect()
    }
    /// Whether this package renders requests of `kind`: its own kind, and
    /// transcription for an audio chat pair.
    pub fn serves(&self, kind: ModelKind) -> bool {
        self.kind() == kind
            || matches!(
                (&self.family, kind),
                (Family::Lfm3Audio(_), ModelKind::Transcription)
            )
    }
    pub fn kind(&self) -> ModelKind {
        match &self.family {
            Family::Whisper(_) => ModelKind::Transcription,
            Family::Speech(_) => ModelKind::Speech,
            Family::Qwen3(model) if model.is_decision() => ModelKind::Decision,
            Family::Lfm3Audio(_) => ModelKind::AudioChat,
            Family::Qwen3(_) => ModelKind::Text,
            Family::Flux(_) => ModelKind::Image,
        }
    }
    /// Maximum generated tokens when this is a transcription model.
    pub fn transcription_capacity(&self) -> Option<usize> {
        match &self.family {
            Family::Whisper(model) => Some(model.transcription_capacity()),
            Family::Lfm3Audio(model) => Some(model.transcription_capacity()),
            Family::Qwen3(_) | Family::Flux(_) | Family::Speech(_) => None,
        }
    }
    /// The text of a transcription job as its chunks arrive, for models
    /// that publish it while generating.
    pub fn transcript_stream(&self) -> Option<TranscriptStream> {
        match &self.family {
            Family::Lfm3Audio(model) => Some(TranscriptStream::new(model.clone())),
            _ => None,
        }
    }
    pub async fn render_job(&self, request: &ModelRequest<'_>) -> Result<ComputeJob> {
        match (&self.family, request) {
            (Family::Lfm3Audio(model), ModelRequest::AudioChat(request)) => {
                let model = model.clone();
                let super::AudioChatRequest {
                    messages,
                    waveform,
                    tools,
                    seed,
                    max_positions,
                    decode_every,
                } = *request;
                let messages = messages.to_vec();
                let waveform = waveform.map(<[f32]>::to_vec);
                let tools = tools.to_vec();
                // Log-mel processing and prompt tokenization are CPU-bound.
                tokio::task::spawn_blocking(move || {
                    model.render(super::AudioChatRequest {
                        messages: &messages,
                        waveform: waveform.as_deref(),
                        tools: &tools,
                        seed,
                        max_positions,
                        decode_every,
                    })
                })
                .await?
            }
            (Family::Speech(model), ModelRequest::Speech { text, voice, speed }) => {
                let voice = voice.to_string();
                let model = model.clone();
                let (text, speed) = (text.to_string(), *speed);
                tokio::task::spawn_blocking(move || model.render_job(&text, &voice, speed)).await?
            }
            (Family::Flux(model), ModelRequest::Image(request)) => {
                let render = model.clone();
                let prompt = request.prompt.to_owned();
                let (seed, width, height, steps) =
                    (request.seed, request.width, request.height, request.steps);
                let rendered = tokio::task::spawn_blocking(move || {
                    render.render(&ImageRequest {
                        prompt: &prompt,
                        seed,
                        width,
                        height,
                        steps,
                    })
                })
                .await??;
                model.job(rendered).await
            }
            (
                Family::Qwen3(model),
                ModelRequest::Text {
                    prompt_ids,
                    max_new,
                    stops,
                },
            ) => {
                let model = model.clone();
                let (prompt, max_new, stops) = (prompt_ids.to_vec(), *max_new, stops.to_vec());
                tokio::task::spawn_blocking(move || model.render_job(&prompt, max_new, &stops))
                    .await?
            }
            (Family::Qwen3(model), ModelRequest::Decision { prompts }) => {
                let (model, prompts) = (model.clone(), prompts.to_vec());
                tokio::task::spawn_blocking(move || model.render_decisions(&prompts)).await?
            }
            (
                Family::Lfm3Audio(model),
                ModelRequest::Transcription {
                    samples,
                    language,
                    max_new_tokens,
                },
            ) => {
                let model = model.clone();
                let (samples, language, max_tokens) = (
                    samples.to_vec(),
                    language.map(str::to_owned),
                    *max_new_tokens,
                );
                tokio::task::spawn_blocking(move || {
                    model.render_transcription(catena_models::harness::Transcribe {
                        samples: &samples,
                        language: language.as_deref(),
                        max_tokens,
                    })
                })
                .await?
            }
            (
                Family::Whisper(model),
                ModelRequest::Transcription {
                    samples,
                    language,
                    max_new_tokens,
                },
            ) => {
                let model = model.clone();
                let (samples, language, max_new_tokens) = (
                    samples.to_vec(),
                    language.map(str::to_owned),
                    *max_new_tokens,
                );
                tokio::task::spawn_blocking(move || {
                    model.render_job(&samples, language.as_deref(), max_new_tokens)
                })
                .await?
            }
            _ => bail!("request does not match model family"),
        }
    }
    pub fn decode(&self, output: &InvocationOutput) -> Result<ModelResponse> {
        ensure!(
            output.is_success(),
            "model job failed: {:?}",
            output.outcome
        );
        match &self.family {
            // Chat publishes speech; consume its stream as chunks instead.
            Family::Lfm3Audio(_) if output.artifacts.iter().any(|a| a.name == "audio") => {
                bail!("consume the audio chat stream as chunks")
            }
            Family::Lfm3Audio(model) => Ok(ModelResponse::Transcription(
                lfm3_audio::decode_transcript(model.clone(), output)?,
            )),
            Family::Speech(model) => Ok(ModelResponse::Speech(model.decode(output)?)),
            Family::Flux(model) => Ok(ModelResponse::Image(model.decode(output)?)),
            Family::Whisper(model) => Ok(ModelResponse::Transcription(model.decode(output)?)),
            Family::Qwen3(model) if model.is_decision() => {
                Ok(ModelResponse::Logits(model.decode_logits(output)?))
            }
            Family::Qwen3(_) => {
                let artifact = output
                    .artifacts
                    .iter()
                    .find(|a| a.name == "emitted")
                    .ok_or_else(|| anyhow::anyhow!("missing emitted tokens"))?;
                ensure!(
                    artifact.format == "catena.u64le.v1"
                        && artifact.bytes.as_bytes().len().is_multiple_of(8),
                    "invalid token artifact"
                );
                let tokens = artifact
                    .bytes
                    .as_bytes()
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .copied()
                    .map(u64::from_le_bytes)
                    .map(u32::try_from)
                    .collect::<Result<_, _>>()?;
                Ok(ModelResponse::Tokens(tokens))
            }
        }
    }
}

#[cfg(test)]
mod tests;
