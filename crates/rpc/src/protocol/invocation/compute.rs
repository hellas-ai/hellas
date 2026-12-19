//! A program, immutable bytes, and a caller-declared sequence of calls.
use serde::{Deserialize, Serialize};

use crate::ContentRef;

/// The locked Catena compiler. A GPU runtime that compiles its programs
/// registers an evaluator id that extends it with the runtime's name and the
/// architecture of the device it opened: results differ across architectures.
pub const EVALUATOR: &str = "hellas/catena-1d4cdab8b476";
/// Exact evaluator registered by a Catena runtime on a device architecture.
pub fn evaluator(runtime: &str, arch: &str) -> String {
    format!("{EVALUATOR}-{runtime}-{arch}")
}
/// The device architecture of an evaluator that `runtime` registers.
pub fn architecture<'a>(evaluator: &'a str, runtime: &str) -> Option<&'a str> {
    evaluator
        .strip_prefix(EVALUATOR)?
        .strip_prefix('-')?
        .strip_prefix(runtime)?
        .strip_prefix('-')
        .filter(|arch| !arch.is_empty())
}

pub const MAX_ENVIRONMENT_BYTES: usize = 1 << 20;
// Every reference contains at least its 32-byte content identifier.
pub const MAX_ENVIRONMENT_REFERENCES: usize = MAX_ENVIRONMENT_BYTES / 32;
pub const MAX_SOURCE_BYTES: u64 = 16 << 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    pub sources: Vec<ContentRef>,
    pub model: Model,
}

/// The model is the canonical, ordered set of all files needed to render a job.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Model {
    pub assets: Vec<NamedAsset>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedAsset {
    pub name: String,
    pub object: ContentRef,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub calls: Vec<Call>,
    pub step: Option<Step>,
    pub outputs: Vec<Declared>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub entry: String,
    pub args: Vec<Arg>,
    pub bind: Vec<Bind>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub entry: String,
    pub args: Vec<StepArg>,
    pub bind: Vec<Bind>,
    pub stop: Option<Stop>,
    pub chunks: Vec<Chunk>,
    pub max_steps: u64,
}

/// Publish the whole slot or the prefix counted by `len`, in declaration order.
/// Empty prefixes produce no event. Offsets are independent for each name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chunk {
    pub slot: String,
    pub len: Option<String>,
    pub name: String,
    pub format: String,
    pub max_bytes: u64,
}

impl Chunk {
    pub fn tokens(slot: impl Into<String>) -> Self {
        Self {
            slot: slot.into(),
            len: None,
            name: "emitted".into(),
            format: OutputKind::Scalar(ValueKind::U64).format().into(),
            max_bytes: 8,
        }
    }

    fn is_control(&self, stop: &Stop) -> bool {
        self.slot == stop.slot
            && self.len.is_none()
            && self.format == OutputKind::Scalar(ValueKind::U64).format()
            && self.max_bytes == 8
    }
}

impl Step {
    /// Every stop decision must be recoverable from one signed u64 per step.
    pub fn control(&self) -> Result<Option<(&Stop, &Chunk)>, crate::value::CanonicalDecodeError> {
        let Some(stop) = &self.stop else {
            return Ok(None);
        };
        let chunk = self
            .chunks
            .iter()
            .find(|c| c.is_control(stop))
            .ok_or_else(|| super::error("compute stop requires a whole u64le chunk"))?;
        Ok(Some((stop, chunk)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum Arg {
    Bool(bool),
    U16(u16),
    U32(u32),
    U64(u64),
    F32Bits(u32),
    Input {
        object: String,
    },
    Zeroed {
        bytes: u64,
    },
    Asset {
        name: String,
        offset: u64,
        bytes: u64,
    },
    Slot {
        name: String,
    },
    Counter {
        base: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum StepArg {
    Arg(Arg),
    FirstThen { first: Arg, then: Arg },
}

impl StepArg {
    pub fn at(&self, step: u64) -> &Arg {
        match self {
            Self::Arg(arg) => arg,
            Self::FirstThen { first, then } => {
                if step == 0 {
                    first
                } else {
                    then
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum Bind {
    Name(String),
    Discard,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stop {
    pub slot: String,
    pub any_of: Vec<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValueKind {
    Bool,
    U16,
    U32,
    U64,
    F32,
    MemOwn,
    MemRef,
}

impl ValueKind {
    pub fn scalar_bytes(self) -> Option<u64> {
        match self {
            Self::Bool => Some(1),
            Self::U16 => Some(2),
            Self::U32 | Self::F32 => Some(4),
            Self::U64 => Some(8),
            Self::MemOwn | Self::MemRef => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declared {
    pub slot: String,
    pub kind: OutputKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum OutputKind {
    Scalar(ValueKind),
    Buffer { max_bytes: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum StopReason {
    Matched(u64),
    MaxSteps,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunMetadata {
    pub steps: u64,
    pub stop: Option<StopReason>,
}

impl OutputKind {
    pub fn format(&self) -> &'static str {
        match self {
            Self::Scalar(ValueKind::Bool) => "catena.bool.v1",
            Self::Scalar(ValueKind::U16) => "catena.u16le.v1",
            Self::Scalar(ValueKind::U32) => "catena.u32le.v1",
            Self::Scalar(ValueKind::U64) => "catena.u64le.v1",
            Self::Scalar(ValueKind::F32) => "catena.f32le.v1",
            _ => "catena.bytes.v1",
        }
    }
}

/// A failed prefix still consumes the owner's output allowance.
pub fn validate_failed_output(
    output: &super::output::InvocationOutput,
    max_output_bytes: u64,
) -> Result<(), crate::value::CanonicalDecodeError> {
    let bytes = output.artifacts.iter().try_fold(0u64, |sum, artifact| {
        sum.checked_add(artifact.bytes.as_bytes().len() as u64)
    });
    if bytes.is_none_or(|bytes| bytes > max_output_bytes) {
        return Err(super::error(
            "failed compute prefix exceeds its output bound",
        ));
    }
    Ok(())
}

/// Authentication establishes provenance; this check establishes conformance to
/// the caller's declared output shapes and stop rule, without re-execution.
pub fn validate_output(
    plan: &Plan,
    output: &super::output::InvocationOutput,
) -> Result<(), crate::value::CanonicalDecodeError> {
    use super::{error, validate_artifacts};
    if !output.is_success() {
        return Err(error("failed invocation has no payable compute result"));
    }
    validate_artifacts(&output.artifacts)?;
    let metadata: RunMetadata =
        crate::value::decode_canonical_dag_cbor(output.metadata.as_bytes())?;
    for d in &plan.outputs {
        let artifact = output
            .artifacts
            .iter()
            .find(|a| a.name == d.slot)
            .ok_or_else(|| error("missing declared output"))?;
        let bytes = artifact.bytes.as_bytes();
        let valid = match d.kind {
            OutputKind::Scalar(kind) => {
                kind.scalar_bytes() == Some(bytes.len() as u64)
                    && (kind != ValueKind::Bool || bytes[0] <= 1)
            }
            OutputKind::Buffer { max_bytes } => bytes.len() as u64 <= max_bytes,
        };
        if !valid || artifact.format != d.kind.format() {
            return Err(error("declared compute output shape mismatch"));
        }
    }
    let mut expected = plan.outputs.len();
    if let Some(step) = &plan.step {
        if metadata.steps == 0 || metadata.steps > step.max_steps {
            return Err(error("invalid compute step count"));
        }
        for chunk in &step.chunks {
            // A slot with zero valid bytes on every step has no artifact.
            if let Some(artifact) = output.artifacts.iter().find(|a| a.name == chunk.name) {
                let bytes = artifact.bytes.as_bytes().len() as u64;
                if artifact.format != chunk.format
                    || bytes == 0
                    || metadata
                        .steps
                        .checked_mul(chunk.max_bytes)
                        .is_none_or(|max| bytes > max)
                {
                    return Err(error("compute chunk shape mismatch"));
                }
                expected += 1;
            }
        }
        let matched = if let Some((stop, chunk)) = step.control()? {
            let artifact = output
                .artifacts
                .iter()
                .find(|a| a.name == chunk.name)
                .ok_or_else(|| error("missing compute stop artifact"))?;
            let (values, tail) = artifact.bytes.as_bytes().as_chunks::<8>();
            if !tail.is_empty() || values.len() as u64 != metadata.steps {
                return Err(error("invalid compute step count"));
            }
            let (last, earlier) = values
                .split_last()
                .ok_or_else(|| error("empty compute stop artifact"))?;
            if earlier
                .iter()
                .any(|v| stop.any_of.contains(&u64::from_le_bytes(*v)))
            {
                return Err(error("compute continued after stop value"));
            }
            let last = u64::from_le_bytes(*last);
            stop.any_of.contains(&last).then_some(last)
        } else {
            None
        };
        let reason = match matched {
            Some(value) => StopReason::Matched(value),
            None if metadata.steps == step.max_steps => StopReason::MaxSteps,
            None => return Err(error("compute stopped before its stop rule")),
        };
        if metadata.stop != Some(reason) {
            return Err(error("compute stop reason mismatch"));
        }
    } else if metadata.steps != 0 || metadata.stop.is_some() {
        return Err(error("unexpected compute step metadata"));
    }
    if output.artifacts.len() != expected {
        return Err(error("compute output artifact count mismatch"));
    }
    Ok(())
}

pub const ADAPTOR: &str = "compute-0.0.1";
/// Canonical tag of a compute environment.
const ENVIRONMENT_DOMAIN: &str = "hellas.compute.environment.v2";
/// Canonical tag of a compute plan.
const PLAN_DOMAIN: &str = "hellas.compute.plan.v2";
const MODEL_DOMAIN: &str = "hellas.compute.model.v1";

impl Model {
    pub fn new(mut assets: Vec<NamedAsset>) -> Result<Self, crate::value::CanonicalDecodeError> {
        assets.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let model = Self { assets };
        model.validate()?;
        Ok(model)
    }

    fn validate(&self) -> Result<(), crate::value::CanonicalDecodeError> {
        if self.assets.len() > MAX_ENVIRONMENT_REFERENCES {
            return Err(super::error("too many compute content references"));
        }
        let mut lengths = std::collections::BTreeMap::new();
        let mut previous = None;
        for asset in &self.assets {
            super::label(&asset.name)?;
            if asset.name.contains('\\')
                || asset
                    .name
                    .split('/')
                    .any(|part| matches!(part, "" | "." | ".."))
                || previous.is_some_and(|name| name >= asset.name.as_str())
            {
                return Err(super::error(
                    "model requires unique, sorted relative asset names",
                ));
            }
            if lengths
                .insert(asset.object.id(), asset.object.bytes())
                .is_some_and(|n| n != asset.object.bytes())
            {
                return Err(super::error("model assets disagree on content length"));
            }
            previous = Some(asset.name.as_str());
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, crate::value::CanonicalDecodeError> {
        self.validate()?;
        let bytes = super::encode(&(MODEL_DOMAIN, self))?;
        super::bound(&bytes, MAX_ENVIRONMENT_BYTES)?;
        Ok(bytes)
    }

    pub fn content_id(&self) -> Result<crate::ContentId, crate::value::CanonicalDecodeError> {
        Ok(crate::ContentId::hash(&self.canonical_bytes()?))
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, crate::value::CanonicalDecodeError> {
        super::bound(bytes, MAX_ENVIRONMENT_BYTES)?;
        let mut decoder = crate::protocol::value::CanonicalDecoder::new(bytes);
        decoder.array_exact(2)?;
        decoder.expect_str(MODEL_DOMAIN)?;
        let model = Self::decode(&mut decoder)?;
        decoder.finish()?;
        Ok(model)
    }

    fn decode(
        decoder: &mut crate::protocol::value::CanonicalDecoder<'_>,
    ) -> Result<Self, crate::value::CanonicalDecodeError> {
        let assets_len = decoder.array_len()?;
        if assets_len > MAX_ENVIRONMENT_REFERENCES {
            return Err(super::error("too many compute content references"));
        }
        let mut assets = Vec::with_capacity(assets_len);
        for _ in 0..assets_len {
            decoder.map_exact(2)?;
            decoder.expect_str("name")?;
            let name = decoder.str()?;
            super::label(name)?;
            let name = name.to_owned();
            decoder.expect_str("object")?;
            assets.push(NamedAsset {
                name,
                object: decode_ref(decoder)?,
            });
        }
        let model = Self { assets };
        model.validate()?;
        Ok(model)
    }
}
impl Environment {
    /// Open exactly the environment and model committed by a signed manifest.
    pub fn open(
        manifest: &crate::ProgramManifest,
        bytes: &[u8],
    ) -> Result<Self, crate::value::CanonicalDecodeError> {
        let environment = Self::from_canonical_bytes(bytes)?;
        if crate::ContentId::hash(bytes) != manifest.root()
            || Some(environment.model.content_id()?) != manifest.model()
        {
            return Err(super::error("compute environment identity mismatch"));
        }
        Ok(environment)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, crate::value::CanonicalDecodeError> {
        super::encode(&(ENVIRONMENT_DOMAIN, self))
    }
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, crate::value::CanonicalDecodeError> {
        use crate::protocol::value::CanonicalDecoder;
        super::bound(bytes, MAX_ENVIRONMENT_BYTES)?;
        let mut decoder = CanonicalDecoder::new(bytes);
        decoder.array_exact(2)?;
        decoder.expect_str(ENVIRONMENT_DOMAIN)?;
        decoder.map_exact(2)?;
        decoder.expect_str("model")?;
        let model = Model::decode(&mut decoder)?;
        decoder.expect_str("sources")?;
        let sources_len = decoder.array_len()?;
        if sources_len > MAX_ENVIRONMENT_REFERENCES - model.assets.len() {
            return Err(super::error("too many compute content references"));
        }
        let mut sources = Vec::with_capacity(sources_len);
        for _ in 0..sources_len {
            sources.push(decode_ref(&mut decoder)?);
        }
        decoder.finish()?;
        Ok(Self { sources, model })
    }
    pub fn manifest(
        &self,
        evaluator: &str,
    ) -> Result<crate::ProgramManifest, crate::value::CanonicalDecodeError> {
        Ok(crate::ProgramManifest::new(
            crate::Application::new(evaluator, ADAPTOR).map_err(|e| super::error(e.to_string()))?,
            crate::ContentId::hash(&self.canonical_bytes()?),
            Some(self.model.content_id()?),
        ))
    }
}
fn decode_ref(
    decoder: &mut crate::protocol::value::CanonicalDecoder<'_>,
) -> Result<ContentRef, crate::value::CanonicalDecodeError> {
    decoder.map_exact(2)?;
    decoder.expect_str("id")?;
    let id = crate::ContentId::from_bytes(decoder.bytes_32()?);
    decoder.expect_str("bytes")?;
    Ok(ContentRef::new(id, decoder.u64()?))
}
impl Plan {
    /// Bounds decidable before program acquisition or native compilation.
    pub fn validate_bounds(
        &self,
        limits: &super::Limits,
    ) -> Result<u64, crate::value::CanonicalDecodeError> {
        use super::{MAX_ARTIFACTS, error, label};
        use std::collections::BTreeSet;
        limits.validate()?;
        let chunks = self.step.as_ref().map_or(0, |s| s.chunks.len());
        if self.outputs.len().saturating_add(chunks) > MAX_ARTIFACTS {
            return Err(error("compute declares too many output artifacts"));
        }
        let mut names = BTreeSet::new();
        let mut output = 0u64;
        if let Some(step) = &self.step {
            if step.max_steps == 0 || step.max_steps > limits.max_steps {
                return Err(error("compute step bound exceeds policy"));
            }
            step.control()?;
            for chunk in &step.chunks {
                label(&chunk.name)?;
                label(&chunk.format)?;
                label(&chunk.slot)?;
                if let Some(len) = &chunk.len {
                    label(len)?;
                }
                if !names.insert(&chunk.name) {
                    return Err(error("compute output labels must be unique"));
                }
                if !(1..=super::output::MAX_CHUNK_BYTES as u64).contains(&chunk.max_bytes) {
                    return Err(error("invalid compute chunk byte bound"));
                }
                output += chunk.max_bytes;
            }
            output = output
                .checked_mul(step.max_steps)
                .ok_or_else(|| error("compute output bound overflow"))?;
        }
        for declared in &self.outputs {
            label(&declared.slot)?;
            if !names.insert(&declared.slot) {
                return Err(error("compute output labels must be unique"));
            }
            let bytes = match declared.kind {
                OutputKind::Scalar(kind) => kind
                    .scalar_bytes()
                    .ok_or_else(|| error("compute scalar output has a memory kind"))?,
                OutputKind::Buffer { max_bytes } => max_bytes,
            };
            output = output
                .checked_add(bytes)
                .ok_or_else(|| error("compute output bound overflow"))?;
        }
        if output > limits.max_output_bytes || output > super::MAX_INVOCATION_BYTES as u64 {
            return Err(error(
                "compute output bound exceeds policy or protocol limit",
            ));
        }
        Ok(output)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, crate::value::CanonicalDecodeError> {
        super::encode(&(PLAN_DOMAIN, self))
    }
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, crate::value::CanonicalDecodeError> {
        super::bound(bytes, 1 << 20)?;
        let (domain, plan): (String, Self) = crate::value::decode_canonical_dag_cbor(bytes)?;
        super::domain_is(&domain, PLAN_DOMAIN)?;
        Ok(plan)
    }
}
