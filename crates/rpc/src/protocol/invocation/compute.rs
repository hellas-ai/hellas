//! A program, immutable bytes, and a caller-declared sequence of calls.
use serde::{Deserialize, Serialize};

use crate::ContentRef;

/// The locked Catena compiler. A GPU runtime that compiles its programs
/// registers an evaluator id that extends it with the runtime's name and the
/// architecture of the device it opened: results differ across architectures.
pub const EVALUATOR: &str = "hellas/catena-b6ce4019110e";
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

// A plan names zeroed memory and calls in a few bytes each, so its encoding
// does not bound the memory or work it asks for. These do. They are part of
// plan validity, not of any signed policy: caller and provider both check them.
/// Calls before the step loop. The largest plan a shipped model renders makes
/// 128: two for each of 64 decision prompts.
pub const MAX_PLAN_CALLS: usize = 1024;
/// One zeroed buffer. The largest state a supported model could ask for, a
/// Qwen3.6-35B-A3B KV cache at its full 262,144-token context, is 20 GiB.
pub const MAX_ZEROED_BUFFER_BYTES: u64 = 32 << 30;
/// Every zeroed buffer a plan could hold at once; see [`Plan::validate_bounds`].
pub const MAX_ZEROED_BYTES: u64 = 64 << 30;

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
    pub emit: String,
    pub stop: Stop,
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
    pub any_of: Vec<u64>,
    pub max_steps: u64,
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
    let expected = plan.outputs.len() + usize::from(plan.step.is_some());
    if output.artifacts.len() != expected {
        return Err(error("compute output artifact count mismatch"));
    }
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
    match &plan.step {
        None if metadata.steps == 0 && metadata.stop.is_none() => Ok(()),
        Some(step) => {
            let artifact = output
                .artifacts
                .iter()
                .find(|a| a.name == "emitted")
                .ok_or_else(|| error("missing emitted output"))?;
            let bytes = artifact.bytes.as_bytes();
            if artifact.format != "catena.u64le.v1"
                || !bytes.len().is_multiple_of(8)
                || metadata.steps != (bytes.len() / 8) as u64
                || metadata.steps == 0
                || metadata.steps > step.stop.max_steps
            {
                return Err(error("invalid compute step count"));
            }
            let values: Vec<_> = bytes
                .as_chunks::<8>()
                .0
                .iter()
                .map(|b| u64::from_le_bytes(*b))
                .collect();
            if values[..values.len() - 1]
                .iter()
                .any(|v| step.stop.any_of.contains(v))
            {
                return Err(error("compute continued after stop value"));
            }
            let last = *values.last().unwrap();
            let expected = if step.stop.any_of.contains(&last) {
                StopReason::Matched(last)
            } else if metadata.steps == step.stop.max_steps {
                StopReason::MaxSteps
            } else {
                return Err(error("compute stopped before its stop rule"));
            };
            if metadata.stop != Some(expected) {
                return Err(error("compute stop reason mismatch"));
            }
            Ok(())
        }
        _ => Err(error("unexpected compute step metadata")),
    }
}

pub const ADAPTOR: &str = "compute-0.0.1";
/// Canonical tag of a compute environment.
const ENVIRONMENT_DOMAIN: &str = "hellas.compute.environment.v2";
/// Canonical tag of a compute plan.
const PLAN_DOMAIN: &str = "hellas.compute.plan.v1";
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

/// Keep up to `limit` items with the largest values from `(value, count)` runs.
fn top_runs(mut runs: Vec<(u64, u64)>, mut limit: u64) -> Vec<(u64, u64)> {
    runs.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
    let mut out = Vec::new();
    for (bytes, count) in runs {
        let take = count.min(limit);
        if take > 0 {
            out.push((bytes, take));
            limit -= take;
        }
    }
    out
}
impl Plan {
    /// Zeroed buffers a run could hold at once: surviving setup slots plus the
    /// live peak before rebinding across every step (including step 2+
    /// later-to-later overlap and buffers carried via rebound `Arg::Slot`s).
    fn validate_zeroed(&self) -> Result<(), crate::value::CanonicalDecodeError> {
        use std::collections::BTreeSet;

        let limit = || super::error("compute zeroed memory exceeds protocol limit");
        let add = |a: u64, b: u64| {
            a.checked_add(b)
                .filter(|total| *total <= MAX_ZEROED_BYTES)
                .ok_or_else(limit)
        };
        let collect = |args: &mut dyn Iterator<Item = &Arg>| {
            let (mut sum, mut bufs) = (0u64, Vec::new());
            for arg in args {
                let Arg::Zeroed { bytes } = arg else { continue };
                if *bytes > MAX_ZEROED_BUFFER_BYTES {
                    return Err(super::error("compute zeroed buffer exceeds protocol limit"));
                }
                sum = add(sum, *bytes)?;
                if *bytes > 0 {
                    bufs.push(*bytes);
                }
            }
            Ok((sum, bufs))
        };

        let (setup, _) = collect(&mut self.calls.iter().flat_map(|c| &c.args))?;
        let Some(step) = &self.step else {
            return Ok(());
        };
        if step.stop.max_steps == 0 {
            return Ok(());
        }
        let (first, first_bufs) = collect(&mut step.args.iter().map(|a| a.at(0)))?;
        add(setup, first)?;
        if step.stop.max_steps == 1 {
            return Ok(());
        }
        let (then, then_bufs) = collect(&mut step.args.iter().map(|a| a.at(1)))?;
        add(add(setup, first)?, then)?;
        if step.stop.max_steps == 2 {
            return Ok(());
        }
        add(add(setup, then)?, then)?;

        let rebound: BTreeSet<&str> = step
            .bind
            .iter()
            .filter_map(|b| match b {
                Bind::Name(name) => Some(name.as_str()),
                Bind::Discard => None,
            })
            .collect();
        let carry = step
            .args
            .iter()
            .filter_map(|a| match a.at(1) {
                Arg::Slot { name } if rebound.contains(name.as_str()) => Some(name.as_str()),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
            .len() as u64;
        if carry > 0 {
            let extra = step.stop.max_steps - 3;
            let mut pool: Vec<(u64, u64)> = first_bufs.into_iter().map(|b| (b, 1)).collect();
            if extra > 0 {
                pool.extend(then_bufs.iter().map(|&b| (b, extra)));
            }
            let mut retained = top_runs(pool, carry);
            retained.extend(then_bufs.iter().map(|&b| (b, 1)));
            let retained_sum = top_runs(retained, rebound.len() as u64)
                .into_iter()
                .try_fold(0u64, |sum, (bytes, count)| {
                    add(sum, bytes.checked_mul(count).ok_or_else(limit)?)
                })?;
            add(add(setup, retained_sum)?, then)?;
        }
        Ok(())
    }
    /// Bounds decidable before program acquisition or native compilation.
    pub fn validate_bounds(
        &self,
        limits: &super::Limits,
    ) -> Result<u64, crate::value::CanonicalDecodeError> {
        use super::{MAX_ARTIFACTS, error, label};
        use std::collections::BTreeSet;
        limits.validate()?;
        if self.calls.len() > MAX_PLAN_CALLS {
            return Err(error("compute plan makes too many calls"));
        }
        self.validate_zeroed()?;
        if self
            .outputs
            .len()
            .checked_add(usize::from(self.step.is_some()))
            .is_none_or(|n| n > MAX_ARTIFACTS)
        {
            return Err(error("compute declares too many output artifacts"));
        }
        let steps = self.step.as_ref().map_or(0, |step| step.stop.max_steps);
        if self.step.is_some() && (steps == 0 || steps > limits.max_steps) {
            return Err(error("compute step bound exceeds policy"));
        }
        let mut output = steps
            .checked_mul(8)
            .ok_or_else(|| error("compute output bound overflow"))?;
        let mut names = BTreeSet::new();
        for declared in &self.outputs {
            label(&declared.slot)?;
            if !names.insert(&declared.slot) || (self.step.is_some() && declared.slot == "emitted")
            {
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
