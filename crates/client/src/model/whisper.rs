//! Whisper preprocessing and model bytes stay on the caller's side of Compute.
use super::{harness::Remote, native::Native, package::ComputeJob};
use anyhow::Result;
use catena_models::harness::{Transcribe, Transcript};
use hellas_rpc::protocol::invocation::{compute::Environment, output::InvocationOutput};
use std::sync::Arc;

pub const CHECKPOINT: [&str; 4] = [
    "config.json",
    "generation_config.json",
    "tokenizer.json",
    "model.safetensors",
];

pub(super) struct Whisper {
    model: catena_models::whisper::Whisper,
    remote: Remote<Arc<Native>>,
}
impl Whisper {
    pub async fn open(source: Arc<Native>, dialect: super::GpuDialect) -> Result<Self> {
        let (model, rendered, source) = tokio::task::spawn_blocking(move || -> Result<_> {
            let model = catena_models::whisper::Whisper::open(source.dir(), &*source, false)?;
            let rendered = super::program::render(&model.program().source, dialect)?;
            Ok((model, rendered, source))
        })
        .await??;
        let environment = source.environment(&rendered).await?;
        let remote = Remote::new(environment, source, model.program());
        Ok(Self { model, remote })
    }
    pub(super) fn environment(&self) -> &Environment {
        self.remote.environment()
    }
    pub fn transcription_capacity(&self) -> usize {
        self.model.limits().max_tokens
    }
    pub fn render_job(
        &self,
        samples: &[f32],
        language: Option<&str>,
        max_new_tokens: usize,
    ) -> Result<ComputeJob> {
        self.remote.job(self.model.plan(Transcribe {
            samples,
            language,
            max_tokens: max_new_tokens,
        })?)
    }
    pub fn decode(&self, output: &InvocationOutput) -> Result<Transcript> {
        Ok(self.model.decode(&super::harness::outputs(output))?)
    }
}

#[cfg(test)]
mod tests;
