//! Qwen text generation and d1 decisions as client-rendered Compute jobs.
//!
//! catena-models plans each request over the GGUF's program; the provider
//! runs it against the one GGUF asset. For text, the provider's step loop
//! feeds each emitted token back until a stop id or the token budget. A
//! decision model instead prefills each prompt once and returns its final
//! logits.
use super::{
    gguf,
    harness::{Gguf, Remote},
    package::ComputeJob,
};
use anyhow::{Context, Result, ensure};
use catena_models::{
    catena::InferenceOptions,
    checkpoint::read_gguf_model_config,
    spec::ModelArchitecture,
    systemone::{Decisions, Metadata},
    text::{self, Text},
};
use hellas_rpc::protocol::invocation::{
    MAX_ARTIFACTS,
    compute::{Environment, Model, NamedAsset},
    output::InvocationOutput,
};
use std::{path::Path, sync::Arc};

const WEIGHTS: &str = "weights";

pub(super) fn model(object: hellas_rpc::ContentRef) -> Result<Model> {
    Ok(Model::new(vec![NamedAsset {
        name: WEIGHTS.into(),
        object,
    }])?)
}

pub(super) struct Qwen3 {
    pub(super) path: Arc<super::source::GgufPath>,
    model: Text,
    remote: Remote<Gguf>,
    /// The request format and readout of a decision model.
    decisions: Option<Decisions>,
}

/// A decision model carries its request format in the GGUF and generates no
/// text.
pub(super) fn is_decision(path: &Path) -> Result<bool> {
    Ok(Metadata::read(path)?.is_some())
}

impl Qwen3 {
    pub async fn open(
        path: Arc<super::source::GgufPath>,
        dialect: super::GpuDialect,
        object: hellas_rpc::ContentRef,
        header: Arc<gguf::Header>,
    ) -> Result<Self> {
        let metadata_path = path.clone();
        let (model, rendered, gguf, decisions) =
            tokio::task::spawn_blocking(move || -> Result<_> {
                let path = metadata_path.metadata();
                let config = read_gguf_model_config(path)?;
                let decisions = is_decision(path)?
                    .then(|| Decisions::read(path, usize::MAX))
                    .transpose()?;
                // Qwen3.5 and LFM3 prefill with matrix cores; Qwen3 uses SIMT kernels.
                let wmma = matches!(
                    config.architecture,
                    ModelArchitecture::Qwen35Dense
                        | ModelArchitecture::Qwen35Moe
                        | ModelArchitecture::Lfm3
                );
                let options = InferenceOptions::default().with_wmma_prefill(wmma);
                let gguf = Gguf {
                    asset: WEIGHTS,
                    header,
                };
                let model = Text::open(config, WEIGHTS, &gguf, options)?;
                let rendered = super::program::render(&model.program().source, dialect)?;
                Ok((model, rendered, gguf, decisions))
            })
            .await??;
        let environment = super::program::environment(&rendered, self::model(object)?).await?;
        let remote = Remote::new(environment, gguf, model.program());
        Ok(Self {
            path,
            model,
            remote,
            decisions,
        })
    }

    pub(super) fn environment(&self) -> &Environment {
        self.remote.environment()
    }
    pub(super) fn is_decision(&self) -> bool {
        self.decisions.is_some()
    }
    pub(super) fn decisions(&self) -> Result<&Decisions> {
        self.decisions
            .as_ref()
            .context("model does not answer decisions")
    }
    /// One full prefill per prompt, each returning its final-position logits.
    pub fn render_decisions(&self, prompts: &[Vec<u64>]) -> Result<ComputeJob> {
        self.decisions()?;
        ensure!(
            (1..=MAX_ARTIFACTS).contains(&prompts.len()),
            "a decision job answers 1 to {MAX_ARTIFACTS} questions"
        );
        self.remote.job(self.model.decide(prompts)?)
    }
    /// The BF16 logits of each prompt, widened to F32, in prompt order.
    pub fn decode_logits(&self, output: &InvocationOutput) -> Result<Vec<Vec<f32>>> {
        (0..output.artifacts.len())
            .map(|i| {
                let name = text::decision_logits(i);
                let artifact = output
                    .artifacts
                    .iter()
                    .find(|a| a.name == name)
                    .with_context(|| format!("missing {name}"))?;
                ensure!(
                    artifact.format == "catena.bytes.v1",
                    "invalid logits artifact"
                );
                Ok(self.model.logits(artifact.bytes.as_bytes())?)
            })
            .collect()
    }
    /// Stops are the caller's ids plus the GGUF end-of-sequence id.
    pub fn render_job(
        &self,
        prompt_ids: &[u64],
        max_new: u64,
        stops: &[u64],
    ) -> Result<ComputeJob> {
        self.remote
            .job(self.model.generate(prompt_ids, max_new, stops)?)
    }
}
