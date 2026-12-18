//! Local BF16 speech checkpoint rendered as a single streamed Compute job.
//! The caller supplies the conversation on every request. Only model setup
//! can be shared between jobs on the worker.
use super::{
    GpuDialect, gguf,
    harness::{self, Assets, Remote},
    package::ComputeJob,
    program,
    source::Gguf,
};
use anyhow::{Context, Result, bail, ensure};
use catena_models::{
    harness::{Tensor, Transcribe, Transcript, U64LE},
    lfm3_audio::{ChatRequest, Checkpoint, REPLY_BUDGET, TextStream, Voice},
};
use hellas_rpc::protocol::invocation::{
    compute::{Arg, Environment, Model, NamedAsset},
    output::{ArtifactChunk, InvocationOutput},
};
use std::{path::Path, sync::Arc};

pub(super) const MAIN: &str = "LFM3-Audio-2B-BF16.gguf";
pub(super) const PROJECTOR: &str = "mmproj-LFM3-Audio-2B-BF16.gguf";

pub(super) fn codebook_range(
    file: &mut std::fs::File,
) -> std::io::Result<(gguf::Header, std::ops::Range<u64>)> {
    use std::io::{Error, ErrorKind};
    let header = gguf::read_header(file).map_err(Error::other)?;
    let table = header
        .tensors
        .iter()
        .find(|t| t.name == "a.gen.wav.quant.first.codebook.weight")
        .filter(|t| t.dtype == gguf::Dtype::F32 && t.shape == [2016, 4])
        .ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidData,
                "missing or invalid LFM3-Audio FSQ table",
            )
        })?;
    let range = table.offset..table.offset + table.bytes;
    Ok((header, range))
}

pub(super) struct Pair {
    pub main: Gguf,
    pub projector: Gguf,
    pub codebook: Vec<u8>,
}
impl Pair {
    pub fn model(&self) -> Result<Model> {
        Ok(Model::new(vec![
            NamedAsset {
                name: MAIN.into(),
                object: self.main.weights,
            },
            NamedAsset {
                name: PROJECTOR.into(),
                object: self.projector.weights,
            },
        ])?)
    }
}
impl Assets for Pair {
    fn asset(&self, tensor: &Tensor) -> Result<Arg> {
        let (asset, file) = match tensor.file.as_str() {
            MAIN => (MAIN, &self.main),
            PROJECTOR => (PROJECTOR, &self.projector),
            name => bail!("unbound LFM3-Audio asset {name}"),
        };
        harness::Gguf {
            asset,
            header: file.header.clone(),
        }
        .asset(tensor)
    }
}

pub(super) struct Lfm3Audio {
    voice: Voice,
    remote: Remote<Arc<Pair>>,
}

impl Lfm3Audio {
    pub async fn open(pair: Arc<Pair>, dialect: GpuDialect) -> Result<Self> {
        let (voice, rendered, pair) = tokio::task::spawn_blocking(move || -> Result<_> {
            let checkpoint =
                Checkpoint::from_gguf(&pair.main.path.source, &pair.projector.path.source)?;
            let mut voice = checkpoint.voice(&checkpoint.tensors(), dialect)?;
            // The GGUF inspection plan has one F32 output, the FSQ table.
            voice.inspected(&[("inspect-0".into(), pair.codebook.clone())])?;
            let rendered = program::render(&voice.program().source, dialect)?;
            Ok((voice, rendered, pair))
        })
        .await??;
        let environment = program::environment(&rendered, pair.model()?).await?;
        let remote = Remote::new(environment, pair, voice.program());
        Ok(Self { voice, remote })
    }
    pub fn environment(&self) -> &Environment {
        self.remote.environment()
    }
    pub fn path(&self) -> &Path {
        self.remote.assets().main.path.metadata()
    }
    pub fn setup_entries(&self) -> Vec<&str> {
        self.voice
            .program()
            .setup
            .iter()
            .map(|call| call.entry.as_str())
            .collect()
    }
    pub fn render(&self, request: ChatRequest<'_>) -> Result<ComputeJob> {
        let (plan, _) = self.voice.plan_chat(request)?;
        self.remote.job(plan)
    }
    /// The most text tokens one transcription job may make.
    pub fn transcription_capacity(&self) -> usize {
        REPLY_BUDGET as usize
    }
    pub fn render_transcription(&self, request: Transcribe<'_>) -> Result<ComputeJob> {
        let (plan, _) = self.voice.plan_transcription(request)?;
        self.remote.job(plan)
    }
}

/// End-of-turn tokens. A transcription the model ended itself closes with
/// one; a job that ran out of tokens does not.
const EOS: [u64; 2] = [124_900, 125_014];

/// The text of one streamed transcription job, from its signed chunks as
/// they arrive, checked against the job's output when it completes.
pub struct TranscriptStream {
    model: Arc<Lfm3Audio>,
    text: TextStream,
    emitted: Vec<u8>,
    control: Vec<u8>,
}

impl TranscriptStream {
    pub(super) fn new(model: Arc<Lfm3Audio>) -> Self {
        Self {
            model,
            text: TextStream::default(),
            emitted: Vec::new(),
            control: Vec::new(),
        }
    }

    /// Take the next chunk and return the newly settled text, if any.
    pub fn push(&mut self, chunk: &ArtifactChunk) -> Result<String> {
        let received = match chunk.name.as_str() {
            "emitted" => &mut self.emitted,
            "control" => &mut self.control,
            // The completion streams the final progress buffer as bytes;
            // `finish` checks it against the signed output.
            "progress" => return Ok(String::new()),
            name => bail!("unexpected transcription output {name}"),
        };
        ensure!(
            chunk.format == U64LE,
            "unexpected transcription chunk format {}",
            chunk.format
        );
        ensure!(
            chunk.offset == received.len() as u64,
            "noncontiguous {} bytes",
            chunk.name
        );
        let whole = received.len() / 8;
        received.extend_from_slice(chunk.bytes.as_bytes());
        if chunk.name != "emitted" {
            return Ok(String::new());
        }
        let tokens: Vec<u64> = self.emitted[whole * 8..]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|word| u64::from_le_bytes(*word))
            .collect();
        self.text.push(&self.model.voice, &tokens)
    }

    /// Check the completed job's signed output against the chunks taken,
    /// and return the text not yet returned and the whole transcript.
    pub fn finish(self, output: &InvocationOutput) -> Result<(String, Transcript)> {
        ensure!(
            output.is_success(),
            "transcription failed: {:?}",
            output.outcome
        );
        let artifact = |name: &str| {
            output
                .artifacts
                .iter()
                .find(|a| a.name == name)
                .map(|a| a.bytes.as_bytes())
        };
        // A step publishes no empty chunk, so a reply without text has no
        // emitted artifact.
        ensure!(
            artifact("emitted").unwrap_or_default() == self.emitted
                && artifact("control") == Some(&self.control[..])
                && output
                    .artifacts
                    .iter()
                    .all(|a| matches!(a.name.as_str(), "emitted" | "control" | "progress")),
            "transcription output differs from its stream"
        );
        let words = |bytes: &[u8]| -> Vec<u64> {
            bytes
                .as_chunks::<8>()
                .0
                .iter()
                .map(|word| u64::from_le_bytes(*word))
                .collect()
        };
        let control = words(&self.control);
        ensure!(
            self.control.len().is_multiple_of(8)
                && control
                    .split_last()
                    .is_some_and(|(&last, rest)| last == 1 && rest.iter().all(|&value| value == 0)),
            "transcription did not close"
        );
        let progress = words(artifact("progress").context("missing transcription progress")?);
        let tokens = self.text.tokens();
        ensure!(
            self.emitted.len().is_multiple_of(8)
                && matches!(progress.as_slice(), [texts, 0, _, 1, ..] if *texts == tokens.len() as u64),
            "invalid transcription progress"
        );
        ensure!(
            tokens.last().is_some_and(|token| EOS.contains(token)),
            "transcription reached the token limit; retry a shorter recording"
        );
        let (rest, text) = self.text.finish(&self.model.voice)?;
        let tokens = tokens
            .iter()
            .map(|&token| u32::try_from(token))
            .collect::<Result<_, _>>()?;
        Ok((
            rest,
            Transcript {
                text,
                tokens,
                language: String::new(),
            },
        ))
    }
}

/// Decode a completed transcription job's output in one piece.
pub(super) fn decode_transcript(
    model: Arc<Lfm3Audio>,
    output: &InvocationOutput,
) -> Result<Transcript> {
    let mut stream = TranscriptStream::new(model);
    for name in ["control", "emitted"] {
        if let Some(artifact) = output.artifacts.iter().find(|a| a.name == name) {
            stream.push(&ArtifactChunk {
                name: artifact.name.clone(),
                format: artifact.format.clone(),
                offset: 0,
                bytes: artifact.bytes.clone(),
            })?;
        }
    }
    Ok(stream.finish(output)?.1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ModelKind, ModelRequest, ModelSpec, evaluator};
    use hellas_rpc::protocol::invocation::Limits;

    #[test]
    fn local_audio_requires_a_pair_and_no_other_companions() -> Result<()> {
        use super::super::source::Source;
        let root = tempfile::tempdir()?;
        let mut spec = ModelSpec::from(root.path());
        std::fs::write(root.path().join(PROJECTOR), [])?;
        assert!(Source::open(&spec).is_err());
        std::fs::write(root.path().join(MAIN), [])?;
        assert_eq!(
            ModelKind::named(root.path())?,
            (ModelKind::AudioChat, "LFM3-Audio-2B-BF16".into())
        );
        assert_eq!(Source::open(&spec)?.files()?.local.len(), 2);
        spec.codec = Some(root.path().into());
        assert!(Source::open(&spec).is_err());
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires LFM3_MODEL_DIR, no GPU"]
    async fn inspection_uses_the_hashed_codebook() -> Result<()> {
        use super::super::source::{Resolved, Source};
        let spec = ModelSpec::from(std::env::var("LFM3_MODEL_DIR")?);
        let Resolved::Lfm3Audio(mut pair) = Source::open(&spec)?.resolve(None)? else {
            panic!("expected an audio pair")
        };
        Arc::get_mut(&mut pair).unwrap().codebook.fill(0);
        let Err(error) = Lfm3Audio::open(pair, GpuDialect::Hip).await else {
            panic!("accepted an invalid FSQ table")
        };
        assert!(
            error.to_string().contains("FSQ table is incompatible"),
            "{error:#}"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires LFM3_MODEL_DIR, LFM3_AUDIO_WAV, no GPU"]
    async fn render_amd_audio_chat() -> Result<()> {
        let spec = ModelSpec::from(std::env::var("LFM3_MODEL_DIR")?);
        let expected = spec.identify().await?;
        let pkg = spec
            .open(&evaluator(GpuDialect::Hip, "gfx1151"), None)
            .await?;
        assert_eq!(pkg.model().content_id()?, expected);
        assert_eq!(pkg.kind(), ModelKind::AudioChat);
        assert_eq!(pkg.compute_admissions()?.len(), 1);
        let samples = catena_models::lfm3_audio::audio::read_wav(Path::new(&std::env::var(
            "LFM3_AUDIO_WAV",
        )?))?;
        let messages = [serde_json::json!({"role":"user","content":[{"type":"audio"}]})];
        use hellas_auth::ProducerSigningKey;
        use hellas_rpc::{
            Assurance, JsonBytes,
            protocol::invocation::{
                InvocationInput, InvocationPolicy, InvocationRequest, PreparedInvocation,
            },
        };
        // The worker defaults to 4 MiB output. A larger allowance must be
        // explicitly scoped to this program for full-length conversations.
        let stock = Limits {
            max_upload_bytes: 8 << 20,
            max_output_bytes: 4 << 20,
            max_steps: 4096,
            execution_timeout_ms: 120_000,
        };
        let manifest = pkg.programs()?.remove(0);
        for (expected_positions, output_limit) in [(1024, 17 << 20), (247, 4 << 20)] {
            let policy = InvocationPolicy {
                admissions: pkg.compute_admissions()?,
                limits: Limits {
                    max_output_bytes: output_limit,
                    ..stock
                },
            };
            let positions =
                crate::model::audio_chat_reply_limit(stock.max_steps, output_limit, 2).unwrap();
            assert_eq!(positions, expected_positions);
            let job = pkg
                .render_job(&ModelRequest::AudioChat(ChatRequest {
                    messages: &messages,
                    waveform: Some(&samples),
                    tools: &[],
                    seed: 42,
                    max_positions: positions,
                    decode_every: 2,
                }))
                .await?;
            let step = job.plan.step.as_ref().unwrap();
            assert_eq!(
                step.chunks
                    .iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>(),
                ["emitted", "audio", "control"]
            );
            assert_eq!(job.plan.validate_bounds(&stock).is_ok(), positions == 247);
            let max = job.plan.validate_bounds(&policy.limits)?;
            let input = InvocationInput {
                parameters: JsonBytes(job.plan.canonical_bytes()?),
                artifacts: job.inputs,
            };
            let source_bytes = job
                .environment
                .sources
                .iter()
                .map(|s| s.bytes())
                .sum::<u64>();
            eprintln!(
                "model={expected} program={} positions={positions} calls={} steps={} max_output={max} assets={} sources={source_bytes} plan={}",
                manifest.content_id(),
                job.plan.calls.len(),
                step.max_steps,
                pkg.model()
                    .assets
                    .iter()
                    .map(|a| a.object.bytes())
                    .sum::<u64>(),
                input.parameters.as_bytes().len()
            );
            policy.content_closure(&manifest, &job.environment.canonical_bytes()?, None)?;
            let prepared = PreparedInvocation::new(
                InvocationRequest {
                    execution_environment: manifest.content_id(),
                    input: input.content_id()?,
                    runner_public_key: ProducerSigningKey::from_secret_bytes([17; 32])?
                        .public_key(),
                    nonce: [31; 32],
                    assurance: Assurance::ProducerSigned,
                    retain: false,
                },
                &manifest,
                input,
                policy.canonical_bytes()?,
            )?;
            policy.admit(
                &prepared,
                &ProducerSigningKey::from_secret_bytes([9; 32])?.public_key(),
            )?;
        }
        Ok(())
    }

    /// JFK's sentence as the CUDA job emitted it, closed by `<|im_end|>`.
    const JFK: [u64; 27] = [
        3982, 600, 20, 1226, 14135, 7211, 20, 2951, 513, 1119, 679, 2873, 510, 611, 374, 509, 22,
        17887, 1119, 509, 510, 611, 374, 679, 2873, 22, 124900,
    ];
    const JFK_TEXT: &str = "And so, my fellow Americans, ask not what your country can do for you. Ask what you can do for your country.";

    /// The job's chunks, as four text tokens and a control word per step,
    /// and its completed output.
    fn job_output(tokens: &[u64]) -> (Vec<ArtifactChunk>, InvocationOutput) {
        use hellas_rpc::{
            JsonBytes,
            protocol::invocation::{Artifact, compute::RunMetadata, output::Outcome},
        };
        let bytes =
            |words: &[u64]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
        let steps = tokens.chunks(4).count();
        let mut chunks = Vec::new();
        for (step, words) in tokens.chunks(4).enumerate() {
            let control = u64::from(step + 1 == steps);
            for (name, offset, value) in [
                ("emitted", step * 32, bytes(words)),
                ("control", step * 8, bytes(&[control])),
            ] {
                chunks.push(ArtifactChunk {
                    name: name.into(),
                    format: U64LE.into(),
                    offset: offset as u64,
                    bytes: JsonBytes(value),
                });
            }
        }
        let mut control = vec![0; steps];
        *control.last_mut().unwrap() = 1;
        let progress = [
            tokens.len() as u64,
            0,
            156 + tokens.len() as u64,
            1,
            5,
            0,
            3,
            0,
            124900,
        ];
        // The completion replays the progress buffer, which is a byte buffer.
        chunks.push(ArtifactChunk {
            name: "progress".into(),
            format: "catena.bytes.v1".into(),
            offset: 0,
            bytes: JsonBytes(bytes(&progress)),
        });
        let output = InvocationOutput {
            outcome: Outcome::Succeeded,
            artifacts: vec![
                Artifact::new("control", U64LE, bytes(&control)),
                Artifact::new("emitted", U64LE, bytes(tokens)),
                Artifact::new("progress", "catena.bytes.v1", bytes(&progress)),
            ],
            metadata: JsonBytes(
                hellas_rpc::canonical_dag_cbor(&RunMetadata {
                    steps: steps as u64,
                    stop: None,
                })
                .unwrap(),
            ),
        };
        (chunks, output)
    }

    /// The pair renders a text-only job under the chat program's exact
    /// admission, within the stock worker limits, and its signed output
    /// decodes to the same text streamed or buffered.
    #[tokio::test]
    #[ignore = "requires LFM3_MODEL_DIR, LFM3_AUDIO_WAV, no GPU"]
    async fn transcription_renders_under_the_chat_admission_and_decodes() -> Result<()> {
        use crate::model::{ModelResponse, wav};
        use hellas_auth::ProducerSigningKey;
        use hellas_rpc::{
            Assurance, JsonBytes,
            protocol::invocation::{
                InvocationInput, InvocationPolicy, InvocationRequest, PreparedInvocation,
            },
        };
        let spec = ModelSpec::from(std::env::var("LFM3_MODEL_DIR")?);
        let pkg = spec
            .open(&evaluator(GpuDialect::Cuda, "sm_89"), None)
            .await?;
        assert_eq!(pkg.kind(), ModelKind::AudioChat);
        assert!(pkg.serves(ModelKind::Transcription) && !pkg.serves(ModelKind::Text));
        assert_eq!(pkg.transcription_capacity(), Some(1024));
        let samples = wav::decode(&std::fs::read(std::env::var("LFM3_AUDIO_WAV")?)?)?;
        let job = pkg
            .render_job(&ModelRequest::Transcription {
                samples: &samples,
                language: Some("English"),
                max_new_tokens: 1024,
            })
            .await?;
        let step = job.plan.step.as_ref().unwrap();
        let names: Vec<_> = step.chunks.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["emitted", "control"]);
        assert_eq!(step.max_steps, 257);
        let stock = Limits {
            max_upload_bytes: 8 << 20,
            max_output_bytes: 4 << 20,
            max_steps: 4096,
            execution_timeout_ms: 120_000,
        };
        let max = job.plan.validate_bounds(&stock)?;
        let policy = InvocationPolicy {
            admissions: pkg.compute_admissions()?,
            limits: stock,
        };
        let manifest = pkg.programs()?.remove(0);
        assert_eq!(
            manifest.content_id(),
            job.environment
                .manifest(&evaluator(GpuDialect::Cuda, "sm_89"))?
                .content_id()
        );
        policy.content_closure(&manifest, &job.environment.canonical_bytes()?, None)?;
        let input = InvocationInput {
            parameters: JsonBytes(job.plan.canonical_bytes()?),
            artifacts: job.inputs,
        };
        eprintln!(
            "program={} max_output={max} plan={} inputs={}",
            manifest.content_id(),
            input.parameters.as_bytes().len(),
            input
                .artifacts
                .iter()
                .map(|a| a.bytes.as_bytes().len())
                .sum::<usize>()
        );
        let prepared = PreparedInvocation::new(
            InvocationRequest {
                execution_environment: manifest.content_id(),
                input: input.content_id()?,
                runner_public_key: ProducerSigningKey::from_secret_bytes([17; 32])?.public_key(),
                nonce: [31; 32],
                assurance: Assurance::ProducerSigned,
                retain: false,
            },
            &manifest,
            input,
            policy.canonical_bytes()?,
        )?;
        policy.admit(
            &prepared,
            &ProducerSigningKey::from_secret_bytes([9; 32])?.public_key(),
        )?;

        let (chunks, output) = job_output(&JFK);
        let ModelResponse::Transcription(buffered) = pkg.decode(&output)? else {
            panic!("expected a transcription")
        };
        assert_eq!(buffered.text, JFK_TEXT);
        let mut stream = pkg.transcript_stream().unwrap();
        let mut text = String::new();
        for chunk in &chunks {
            text.push_str(&stream.push(chunk)?);
        }
        let (rest, whole) = stream.finish(&output)?;
        text.push_str(&rest);
        assert_eq!((text.as_str(), whole.text.as_str()), (JFK_TEXT, JFK_TEXT));

        // Out-of-order bytes, a different signed output, an unclosed control
        // stream and a reply cut at the token limit are all refused.
        let mut stream = pkg.transcript_stream().unwrap();
        assert!(stream.push(&chunks[2]).is_err());
        let mut tampered = output.clone();
        tampered.artifacts[1].bytes.0[0] ^= 1;
        let mut stream = pkg.transcript_stream().unwrap();
        for chunk in &chunks {
            stream.push(chunk)?;
        }
        assert!(stream.finish(&tampered).is_err());
        let mut open = output.clone();
        open.artifacts[0].bytes.0.fill(0);
        assert!(pkg.decode(&open).is_err());
        let (_, cut) = job_output(&JFK[..8]);
        let error = pkg.decode(&cut).unwrap_err();
        assert!(error.to_string().contains("token limit"), "{error:#}");
        Ok(())
    }
}
