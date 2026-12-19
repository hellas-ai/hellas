//! catena-models harness plans as client-rendered Compute jobs.
//!
//! Each plan becomes one job: the program's setup calls run first, plan
//! inputs become artifacts and checkpoint tensors become asset ranges. Jobs
//! keep no state between them, so only plans that keep nothing run here.
use super::{gguf, native::Native, package::ComputeJob};
use anyhow::{Context, Result, ensure};
use catena_models::harness;
use hellas_rpc::protocol::invocation::{Artifact, compute::*, output::InvocationOutput};
use hellas_store::content::{LocalStore, Scope};
use safetensors::Dtype;

/// Where a checkpoint tensor's bytes are among a model's assets.
pub(super) trait Assets {
    fn asset(&self, tensor: &harness::Tensor) -> Result<Arg>;
}

impl<A: Assets> Assets for std::sync::Arc<A> {
    fn asset(&self, tensor: &harness::Tensor) -> Result<Arg> {
        (**self).asset(tensor)
    }
}

/// Safetensors tensors are byte ranges of the snapshot's assets. Catalog
/// voice files are read per request, as only requests name them.
impl harness::Tensors for Native {
    fn tensor(&self, file: &str, name: &str, shape: &[usize]) -> Result<Dtype> {
        let tensor = self.tensor(file, name)?;
        ensure!(tensor.shape == shape, "unexpected shape for {name}");
        Ok(tensor.dtype)
    }
    fn stored(&self, file: &str, name: &str) -> Result<harness::Stored> {
        let voice;
        let tensor = if file.starts_with("voices/") {
            voice = self.voice_tensor(file, name)?;
            &voice
        } else {
            self.tensor(file, name)?
        };
        let Arg::Asset { offset, .. } = tensor.arg else {
            anyhow::bail!("{name} is not a checkpoint range");
        };
        Ok(harness::Stored {
            dtype: tensor.dtype,
            shape: tensor.shape.clone(),
            offset,
        })
    }
}
impl Assets for Native {
    fn asset(&self, tensor: &harness::Tensor) -> Result<Arg> {
        if tensor.file.starts_with("voices/") {
            return Ok(self.voice_tensor(&tensor.file, &tensor.name)?.arg);
        }
        Ok(self.tensor(&tensor.file, &tensor.name)?.arg.clone())
    }
}

/// A GGUF is one asset, named as the file its tensors are read from.
pub(super) struct Gguf {
    pub asset: &'static str,
    pub header: std::sync::Arc<gguf::Header>,
}
impl Gguf {
    fn find(&self, file: &str, name: &str) -> Result<&gguf::Tensor> {
        ensure!(
            file == self.asset,
            "GGUF tensors are read from {}",
            self.asset
        );
        self.header
            .tensors
            .iter()
            .find(|t| t.name == name)
            .with_context(|| format!("missing weight {name}"))
    }
}
impl harness::Tensors for Gguf {
    fn tensor(&self, file: &str, name: &str, shape: &[usize]) -> Result<Dtype> {
        let tensor = self.find(file, name)?;
        ensure!(
            tensor
                .shape
                .iter()
                .copied()
                .eq(shape.iter().map(|&n| n as u64)),
            "weight shape mismatch: {name}"
        );
        Ok(dtype(tensor.dtype))
    }
    fn stored(&self, file: &str, name: &str) -> Result<harness::Stored> {
        let tensor = self.find(file, name)?;
        Ok(harness::Stored {
            dtype: dtype(tensor.dtype),
            shape: tensor
                .shape
                .iter()
                .map(|&n| usize::try_from(n))
                .collect::<Result<_, _>>()?,
            offset: tensor.offset,
        })
    }
}
fn dtype(dtype: gguf::Dtype) -> Dtype {
    match dtype {
        gguf::Dtype::F32 => Dtype::F32,
        gguf::Dtype::Bf16 => Dtype::BF16,
    }
}
impl Assets for Gguf {
    fn asset(&self, tensor: &harness::Tensor) -> Result<Arg> {
        let found = self.find(&tensor.file, &tensor.name)?;
        Ok(Arg::Asset {
            name: tensor.file.clone(),
            offset: found.offset,
            bytes: found.bytes,
        })
    }
}

/// One rendered harness program and the content its jobs carry.
pub(super) struct Remote<A> {
    environment: Environment,
    content: (LocalStore, Scope),
    assets: A,
    /// Run first in every job; jobs share no state.
    setup: Vec<harness::Call>,
}

impl<A: Assets> Remote<A> {
    pub fn new(
        (environment, content): (Environment, (LocalStore, Scope)),
        assets: A,
        program: &harness::Program,
    ) -> Self {
        Self {
            environment,
            content,
            assets,
            setup: program.setup.clone(),
        }
    }
    pub fn environment(&self) -> &Environment {
        &self.environment
    }
    pub async fn source(&self) -> Result<String> {
        let [source] = self.environment.sources[..] else {
            anyhow::bail!("expected one source per rendered program");
        };
        let bytes = hellas_channel::content::read(
            &self.content.0,
            &self.content.1,
            source,
            MAX_SOURCE_BYTES,
        )
        .await?;
        Ok(std::str::from_utf8(&bytes)?.to_owned())
    }
    pub fn assets(&self) -> &A {
        &self.assets
    }
    pub fn job(&self, plan: harness::Plan) -> Result<ComputeJob> {
        ensure!(plan.keep.is_empty(), "Compute jobs keep no state");
        let mut inputs: Vec<_> = plan.inputs.into_iter().map(buffer).collect();
        inputs.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let calls = self
            .setup
            .iter()
            .cloned()
            .chain(plan.calls)
            .map(|c| self.call(c))
            .collect::<Result<_>>()?;
        Ok(ComputeJob {
            environment: self.environment.clone(),
            content: self.content.clone(),
            inputs,
            plan: Plan {
                calls,
                step: plan.step.map(|s| self.step(s)).transpose()?,
                outputs: plan
                    .outputs
                    .into_iter()
                    .map(|output| Declared {
                        slot: output.slot,
                        kind: OutputKind::Buffer {
                            max_bytes: output.max_bytes,
                        },
                    })
                    .collect(),
            },
        })
    }
    fn arg(&self, arg: harness::Arg) -> Result<Arg> {
        Ok(match arg {
            harness::Arg::Input(object) => Arg::Input { object },
            harness::Arg::U32(n) => Arg::U32(n),
            harness::Arg::U64(n) => Arg::U64(n),
            harness::Arg::F32Bits(bits) => Arg::F32Bits(bits),
            harness::Arg::Tensor(tensor) => self.assets.asset(&tensor)?,
            harness::Arg::Slot(name) => Arg::Slot { name },
            harness::Arg::Zeroed(bytes) => Arg::Zeroed { bytes },
            harness::Arg::Counter(base) => Arg::Counter { base },
        })
    }
    fn call(&self, call: harness::Call) -> Result<Call> {
        Ok(Call {
            entry: call.entry,
            args: call
                .args
                .into_iter()
                .map(|a| self.arg(a))
                .collect::<Result<_>>()?,
            bind: bind(call.bind),
        })
    }
    fn step(&self, step: harness::Step) -> Result<Step> {
        Ok(Step {
            entry: step.entry,
            args: step
                .args
                .into_iter()
                .map(|a| {
                    Ok(match a {
                        harness::StepArg::Arg(a) => StepArg::Arg(self.arg(a)?),
                        harness::StepArg::FirstThen { first, then } => StepArg::FirstThen {
                            first: self.arg(first)?,
                            then: self.arg(then)?,
                        },
                    })
                })
                .collect::<Result<_>>()?,
            bind: bind(step.bind),
            chunks: step
                .chunks
                .into_iter()
                .map(|chunk| Chunk {
                    slot: chunk.slot,
                    len: chunk.len,
                    name: chunk.name,
                    format: chunk.format,
                    max_bytes: chunk.max_bytes,
                })
                .collect(),
            stop: step.stop.map(|stop| Stop {
                slot: stop.slot,
                any_of: stop.any_of,
            }),
            max_steps: step.max_steps,
        })
    }
}

/// A job's artifacts by name, as harness models decode them.
pub(super) fn outputs(output: &InvocationOutput) -> Vec<(&str, &[u8])> {
    output
        .artifacts
        .iter()
        .map(|a| (a.name.as_str(), a.bytes.as_bytes()))
        .collect()
}

fn buffer(buffer: harness::Buffer) -> Artifact {
    let (kind, bytes) = match buffer.data {
        harness::Data::F32(values) => (
            ValueKind::F32,
            values.iter().flat_map(|x| x.to_le_bytes()).collect(),
        ),
        harness::Data::U64(values) => (
            ValueKind::U64,
            values.iter().flat_map(|x| x.to_le_bytes()).collect(),
        ),
    };
    Artifact::new(&buffer.name, OutputKind::Scalar(kind).format(), bytes)
}
fn bind(names: Vec<Option<String>>) -> Vec<Bind> {
    names
        .into_iter()
        .map(|name| name.map_or(Bind::Discard, Bind::Name))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every tensor is a one-byte range of its file named by its name's length.
    struct Lengths;
    impl Assets for Lengths {
        fn asset(&self, tensor: &harness::Tensor) -> Result<Arg> {
            Ok(Arg::Asset {
                name: tensor.file.clone(),
                offset: tensor.name.len() as u64,
                bytes: 1,
            })
        }
    }

    #[test]
    fn plans_map_one_to_one_after_setup() {
        let slot = |name: &str| harness::Arg::Slot(name.into());
        let tensor = harness::Arg::Tensor(harness::Tensor {
            file: "w".into(),
            name: "abc".into(),
        });
        let setup = harness::Program {
            source: String::new(),
            setup: vec![harness::Call {
                entry: "model.setup".into(),
                args: vec![tensor.clone()],
                bind: vec![Some("prepared".into())],
            }],
        };
        let environment = Environment {
            sources: vec![],
            model: Model::new(vec![]).unwrap(),
        };
        let content = (
            LocalStore::Memory(hellas_store::content::MemoryStore::new(
                hellas_store::content::Reservations::ram(1),
            )),
            Scope::Owner,
        );
        let remote = Remote::new((environment, content), Lengths, &setup);
        let job = remote
            .job(harness::Plan {
                inputs: vec![harness::Buffer {
                    name: "prompt".into(),
                    data: harness::Data::U64(vec![1]),
                }],
                step: Some(harness::Step {
                    entry: "model.step".into(),
                    args: vec![
                        harness::StepArg::FirstThen {
                            first: harness::Arg::Input("prompt".into()),
                            then: slot("next"),
                        },
                        harness::StepArg::Arg(harness::Arg::Counter(3)),
                        harness::StepArg::Arg(tensor),
                    ],
                    bind: vec![None, Some("next".into())],
                    chunks: vec![harness::Chunk::tokens("next")],
                    stop: Some(harness::Stop {
                        slot: "next".into(),
                        any_of: vec![2],
                    }),
                    max_steps: 4,
                }),
                ..harness::Plan::default()
            })
            .unwrap();
        let range = Arg::Asset {
            name: "w".into(),
            offset: 3,
            bytes: 1,
        };
        assert_eq!(
            job.plan.calls,
            [Call {
                entry: "model.setup".into(),
                args: vec![range.clone()],
                bind: vec![Bind::Name("prepared".into())],
            }]
        );
        assert_eq!(
            job.plan.step,
            Some(Step {
                entry: "model.step".into(),
                args: vec![
                    StepArg::FirstThen {
                        first: Arg::Input {
                            object: "prompt".into()
                        },
                        then: Arg::Slot {
                            name: "next".into()
                        },
                    },
                    StepArg::Arg(Arg::Counter { base: 3 }),
                    StepArg::Arg(range),
                ],
                bind: vec![Bind::Discard, Bind::Name("next".into())],
                chunks: vec![Chunk::tokens("next")],
                stop: Some(Stop {
                    slot: "next".into(),
                    any_of: vec![2],
                }),
                max_steps: 4,
            })
        );
        assert_eq!(
            job.inputs,
            [Artifact::new(
                "prompt",
                "catena.u64le.v1",
                1u64.to_le_bytes().to_vec()
            )]
        );
        let kept = harness::Plan {
            keep: vec!["state".into()],
            ..harness::Plan::default()
        };
        assert!(remote.job(kept).is_err());
    }
}
