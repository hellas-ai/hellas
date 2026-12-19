//! Speech synthesis: MMS English, OmniVoice and Phonon render one request
//! shape into their portable synthesis ABIs and decode one audio shape back.
use super::{
    harness::{Remote, outputs},
    native::Native,
    package::ComputeJob,
};
use anyhow::{Result, ensure};
use catena_models::{harness::Speak, omnivoice, phonon as model_phonon, tts};
use hellas_rpc::protocol::invocation::{MAX_ARTIFACTS, output::InvocationOutput};
use std::{path::Path, sync::Arc};

pub mod phonon;
pub use catena_models::tts::Audio;

pub use catena_models::tts::{RESULT, WAVEFORM};
pub(super) const MAX_METADATA_BYTES: usize = 1 << 20;
pub(super) const METADATA: [&str; 4] = [
    "config.json",
    "vocab.json",
    "tokenizer_config.json",
    "special_tokens_map.json",
];
pub const CHECKPOINT: [&str; 5] = [
    METADATA[0],
    METADATA[1],
    METADATA[2],
    METADATA[3],
    "model.safetensors",
];

/// Bound all input files before the pinned model's readers interpret them.
fn check_metadata(dir: &Path) -> Result<()> {
    for name in METADATA {
        hellas_private::read_bounded_regular_file(&dir.join(name), MAX_METADATA_BYTES)?;
    }
    Ok(())
}
pub(super) struct Speech {
    pub(super) remote: Remote<Arc<Native>>,
    model: Model,
}
enum Model {
    Mms(tts::Mms),
    OmniVoice(Box<omnivoice::OmniVoice>),
    Phonon(Box<model_phonon::Phonon>),
}
impl Model {
    fn program(&self) -> &catena_models::harness::Program {
        match self {
            Self::Mms(m) => m.program(),
            Self::Phonon(m) => m.program(),
            Self::OmniVoice(m) => m.program(),
        }
    }
}

impl Speech {
    pub async fn open_native(
        source: std::sync::Arc<super::native::Native>,
        kind: super::native::Kind,
        dialect: super::GpuDialect,
    ) -> Result<Self> {
        let (model, rendered, native) = tokio::task::spawn_blocking(move || -> Result<_> {
            let model = match kind {
                super::native::Kind::Mms => {
                    check_metadata(source.dir())?;
                    let model =
                        tts::Mms::open(source.dir(), &*source, tts::Sampling::default(), false)?;
                    Model::Mms(model)
                }
                super::native::Kind::Phonon => {
                    let layout = model_phonon::Layout::of(source.dir());
                    let model = model_phonon::Phonon::open(&layout, &*source, 0)?;
                    Model::Phonon(Box::new(model))
                }
                super::native::Kind::OmniVoice => {
                    let model = omnivoice::OmniVoice::open(
                        source.dir(),
                        &*source,
                        omnivoice::Tile::for_dialect(dialect),
                        omnivoice::Options::default(),
                        false,
                    )?;
                    Model::OmniVoice(Box::new(model))
                }
                super::native::Kind::Flux | super::native::Kind::Whisper => unreachable!(),
            };
            let rendered = super::program::render(&model.program().source, dialect)?;
            Ok((model, rendered, source))
        })
        .await??;
        let environment = native.environment(&rendered).await?;
        let remote = Remote::new(environment, native, model.program());
        Ok(Self { remote, model })
    }
    pub(super) fn setup_entries(&self) -> &'static [&'static str] {
        match &self.model {
            Model::Mms(_) => &[tts::preparation::SETUP_ENTRY],
            Model::OmniVoice(_) => &["omnivoice.setup"],
            Model::Phonon(_) => &[
                model_phonon::preparation::WEIGHT_ENTRY,
                model_phonon::preparation::VOICE_ENTRY,
            ],
        }
    }
    pub fn render_job(&self, text: &str, voice: &str, speed: f32) -> Result<ComputeJob> {
        ensure!(
            speed.is_finite() && (0.25..=4.).contains(&speed),
            "speed must be between 0.25 and 4"
        );
        let request = Speak { text, voice, speed };
        let plan = match &self.model {
            Model::Mms(mms) => mms.plan(request)?,
            Model::OmniVoice(omni) => omni.plan(request)?,
            Model::Phonon(phonon) => {
                let plan = phonon.plan(request, &**self.remote.assets())?;
                ensure!(
                    plan.outputs.len() <= MAX_ARTIFACTS,
                    "text splits into more than {} utterances",
                    MAX_ARTIFACTS / 2
                );
                plan
            }
        };
        self.remote.job(plan)
    }
    pub fn decode(&self, output: &InvocationOutput) -> Result<Audio> {
        match &self.model {
            Model::Mms(mms) => Self::decode_mms(mms, output),
            Model::Phonon(phonon) => {
                ensure!(
                    output
                        .artifacts
                        .iter()
                        .all(|a| a.format == "catena.bytes.v1"),
                    "invalid speech artifact"
                );
                Ok(phonon.decode(&outputs(output))?)
            }
            Model::OmniVoice(omni) => {
                ensure!(
                    matches!(output.artifacts.as_slice(), [wave] if wave.format == "catena.bytes.v1"),
                    "expected one OmniVoice waveform"
                );
                Ok(omni.decode(&outputs(output))?)
            }
        }
    }
    /// MMS returns exactly its waveform and result descriptor, as bytes.
    fn decode_mms(model: &tts::Mms, output: &InvocationOutput) -> Result<Audio> {
        ensure!(
            output.artifacts.len() == 2
                && output
                    .artifacts
                    .iter()
                    .all(|a| a.format == "catena.bytes.v1"),
            "expected waveform and result descriptor"
        );
        Ok(model.decode(&outputs(output))?)
    }
}
#[cfg(any(test, feature = "test-support"))]
mod fixture;
#[cfg(any(test, feature = "test-support"))]
pub use fixture::write_test_checkpoint;

#[cfg(test)]
mod tests;
