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
use anyhow::{Result, bail};
use catena_models::{
    harness::Tensor,
    lfm3_audio::{ChatRequest, Checkpoint, Voice},
};
use hellas_rpc::protocol::invocation::compute::{Arg, Environment, Model, NamedAsset};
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
}
