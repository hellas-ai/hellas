//! Flux2 Klein: catena-models owns the program family and plans; each image
//! request becomes one job over the snapshot's assets.
use super::{
    harness::{self, Remote},
    native::Native,
    package::ComputeJob,
};
use anyhow::{Result, ensure};
use catena_models::{
    flux::{self as model, SHAPES, Shape},
    harness::{Paint, Picture, Plan, Program},
};
use hellas_rpc::protocol::invocation::{compute::MAX_SOURCE_BYTES, output::InvocationOutput};
use std::sync::Arc;

pub use catena_models::flux::OUTPUT;
/// The RGB F32 output of the largest shape the model declares.
const MAX_IMAGE_BYTES: usize = {
    let (mut i, mut max) = (0, 0);
    while i < SHAPES.len() {
        let bytes = SHAPES[i].width * SHAPES[i].height * 12;
        if bytes > max {
            max = bytes;
        }
        i += 1;
    }
    max
};
pub(super) const TEXT_INDEX: &str = "text_encoder/model.safetensors.index.json";
pub(super) const TRANSFORMER: &str = "transformer/diffusion_pytorch_model.safetensors";
pub(super) const TRANSFORMER_INDEX: &str =
    "transformer/diffusion_pytorch_model.safetensors.index.json";
pub(super) const VAE: &str = "vae/diffusion_pytorch_model.safetensors";
pub(super) const METADATA: [&str; 6] = [
    "model_index.json",
    "scheduler/scheduler_config.json",
    "text_encoder/config.json",
    "transformer/config.json",
    "vae/config.json",
    "tokenizer/tokenizer.json",
];

#[derive(Clone, Copy, Debug)]
pub struct ImageRequest<'a> {
    pub prompt: &'a str,
    pub seed: u64,
    pub width: usize,
    pub height: usize,
    pub steps: usize,
}
impl ImageRequest<'_> {
    fn shape(&self) -> Shape {
        Shape {
            width: self.width,
            height: self.height,
            steps: self.steps,
        }
    }

    /// The model refuses shapes outside its family when it plans.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.prompt.trim().is_empty() && self.prompt.len() <= 16 << 10,
            "image prompt must contain 1 to 16384 bytes"
        );
        Ok(())
    }
}

/// A request's plan, the program it runs and that program's rendered source.
pub(super) type Rendered = (Plan, Program, String);

pub(super) struct Flux {
    source: Arc<Native>,
    model: model::Flux,
    dialect: super::GpuDialect,
}
impl Flux {
    pub fn open(source: Arc<Native>, dialect: super::GpuDialect) -> Result<Self> {
        let model = model::Flux::open(source.dir(), &*source, false)?;
        Ok(Self {
            source,
            model,
            dialect,
        })
    }
    fn program(&self, shape: Shape) -> Result<(Program, String)> {
        let program = self.model.program(shape)?;
        let source = super::program::render(&program.source, self.dialect)?;
        ensure!(
            source.len() as u64 <= MAX_SOURCE_BYTES,
            "image program exceeds source limit"
        );
        Ok((program, source))
    }
    pub(super) fn native(&self) -> &Native {
        &self.source
    }

    pub(super) fn sources(&self) -> impl Iterator<Item = Result<String>> + '_ {
        self.variants.iter().map(|&variant| self.program(variant))
    }

    pub fn programs(&self, evaluator: &str) -> Result<Vec<hellas_rpc::ProgramManifest>> {
        SHAPES
            .iter()
            .map(|&shape| {
                Ok(
                    super::program::describe(&self.program(shape)?.1, self.source.model.clone())
                        .manifest(evaluator)?,
                )
            })
            .collect()
    }

    pub fn render(&self, request: &ImageRequest<'_>) -> Result<Rendered> {
        request.validate()?;
        let plan = self.model.plan(Paint {
            prompt: request.prompt,
            seed: request.seed,
            width: request.width,
            height: request.height,
            steps: request.steps,
        })?;
        let (program, source) = self.program(request.shape())?;
        Ok((plan, program, source))
    }
    pub async fn job(&self, (plan, program, source): Rendered) -> Result<ComputeJob> {
        let environment = self.source.environment(&source).await?;
        Remote::new(environment, self.source.clone(), &program).job(plan)
    }

    pub(super) fn decode(&self, output: &InvocationOutput) -> Result<Picture> {
        ensure!(
            output.artifacts.iter().any(|a| a.name == OUTPUT
                && a.format == "catena.bytes.v1"
                && a.bytes.as_bytes().len() <= MAX_IMAGE_BYTES),
            "invalid RGB image artifact"
        );
        Ok(self.model.decode(&harness::outputs(output))?)
    }
}

/// A snapshot without weights: every tensor the model reads is a BF16 range
/// of the file catena-models reads it from.
#[cfg(any(test, feature = "test-support"))]
pub fn fixture(directory: &std::path::Path, evaluator: &str) -> Result<super::ModelPackage> {
    use super::native::Tensor;
    use hellas_rpc::{ContentRef, protocol::invocation::compute::Arg};
    use std::{cell::RefCell, collections::BTreeMap};

    /// Each file's tensors and their shapes, in the order the model reads them.
    type Files = BTreeMap<String, Vec<(String, Vec<usize>)>>;
    #[derive(Default)]
    struct Shapes(RefCell<Files>);
    impl catena_models::harness::Tensors for Shapes {
        fn tensor(&self, file: &str, name: &str, shape: &[usize]) -> Result<safetensors::Dtype> {
            let mut files = self.0.borrow_mut();
            files
                .entry(file.to_owned())
                .or_default()
                .push((name.to_owned(), shape.to_vec()));
            Ok(safetensors::Dtype::BF16)
        }
        fn stored(&self, _: &str, _: &str) -> Result<catena_models::harness::Stored> {
            anyhow::bail!("Flux reads no stored layouts")
        }
    }
    let shapes = Shapes::default();
    model::Flux::open(directory, &shapes, false)?;
    let mut files = BTreeMap::new();
    for (file, shapes) in shapes.0.into_inner() {
        let mut tensors = BTreeMap::new();
        let mut offset = 512;
        for (name, shape) in shapes {
            let bytes = shape.iter().product::<usize>() as u64 * 2;
            let arg = Arg::Asset {
                name: file.clone(),
                offset,
                bytes,
            };
            offset += bytes;
            tensors.insert(
                name,
                Tensor {
                    arg,
                    shape,
                    dtype: safetensors::Dtype::BF16,
                },
            );
        }
        let object = ContentRef::new(ContentRef::for_bytes(file.as_bytes()).id(), offset);
        files.insert(file, (object, tensors));
    }
    let native = Arc::new(Native::fixture(directory, files));
    Ok(super::ModelPackage::flux_fixture(
        Flux::open(native, super::renderer(evaluator)?)?,
        evaluator,
    ))
}
#[cfg(test)]
mod tests;
