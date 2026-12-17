use super::{
    assets::{Assets, PreparedBuffers, Resident, SetupKey, upload},
    memory, validate,
};
use catena_lang::runtime::{RuntimeModule, Value, ValueKind};
use hellas_rpc::{
    ContentRef,
    protocol::invocation::{Limits, compute::*},
};
use hellas_store::content::VerifiedReader;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Interruption {
    #[error("Catena execution cancelled")]
    Cancelled,
    #[error("Catena execution timed out")]
    TimedOut,
}
impl Interruption {
    pub(crate) fn reason(self) -> hellas_rpc::protocol::invocation::output::FailureReason {
        use hellas_rpc::protocol::invocation::output::FailureReason;
        match self {
            Self::Cancelled => FailureReason::Cancelled,
            Self::TimedOut => FailureReason::ExecutionTimeout,
        }
    }
}

pub trait Device {
    fn load(&mut self, module: &RuntimeModule) -> Result<super::Cancellation>;
    fn call(&mut self, entry: &str, args: Vec<Value<'_>>) -> Result<Vec<Value<'static>>>;
}

#[derive(Debug)]
pub struct Completed {
    pub steps: u64,
    pub outputs: BTreeMap<String, Vec<u8>>,
    pub stop: Option<StopReason>,
    cancel: super::Cancellation,
}

fn asset_ranges(env: &Environment, plan: &Plan) -> BTreeMap<ContentRef, Vec<(u64, u64)>> {
    let by_name: BTreeMap<_, _> = env
        .model
        .assets
        .iter()
        .map(|asset| (asset.name.as_str(), asset.object))
        .collect();
    let mut ranges = BTreeMap::<_, Vec<_>>::new();
    let mut add = |arg: &Arg| {
        if let Arg::Asset {
            name,
            offset,
            bytes,
        } = arg
        {
            ranges
                .entry(by_name[name.as_str()])
                .or_default()
                .push((*offset, *bytes));
        }
    };
    for arg in plan.calls.iter().flat_map(|call| &call.args) {
        add(arg);
    }
    if let Some(step) = &plan.step {
        for arg in &step.args {
            add(arg.at(0));
            if step.max_steps > 1
                && let StepArg::FirstThen { then, .. } = arg
            {
                add(then);
            }
        }
    }
    ranges
}

enum Slot {
    Private(Value<'static>),
    Prepared(Arc<PreparedBuffers>, usize),
}

impl Slot {
    fn memory(&self) -> Option<&catena_lang::runtime::MemOwn> {
        match self {
            Self::Private(Value::MemOwn(memory)) => Some(memory),
            Self::Prepared(buffers, index) => Some(&buffers.0[*index]),
            _ => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum ChunkError {
    #[error("chunk slot {0} must contain a u64 or a buffer")]
    Slot(String),
    #[error("chunk slot {0} must contain exactly one u64")]
    Word(String),
    #[error("chunk {name} has length {len}, buffer size {size}, maximum {max}")]
    Length {
        name: String,
        len: u64,
        size: u64,
        max: u64,
    },
}

fn read_chunk(slots: &BTreeMap<String, Slot>, chunk: &Chunk) -> Result<Vec<u8>> {
    let length = |size: u64| -> Result<u64> {
        let len = match &chunk.len {
            None => size,
            Some(name) => match slots.get(name) {
                Some(Slot::Private(Value::U64(n))) => *n,
                Some(slot)
                    if let Some(memory) = slot.memory()
                        && memory.byte_len() == 8 =>
                {
                    memory.try_to_u64_vec()?[0]
                }
                _ => return Err(ChunkError::Word(name.clone()).into()),
            },
        };
        if len > size || size > chunk.max_bytes {
            return Err(ChunkError::Length {
                name: chunk.name.clone(),
                len,
                size,
                max: chunk.max_bytes,
            }
            .into());
        }
        Ok(len)
    };
    match slots.get(&chunk.slot) {
        Some(Slot::Private(Value::U64(n))) => Ok(n.to_le_bytes()[..length(8)? as usize].to_vec()),
        Some(slot) if let Some(memory) = slot.memory() => {
            memory::download(memory, length(memory.byte_len())?)
        }
        _ => Err(ChunkError::Slot(chunk.slot.clone()).into()),
    }
}

struct SetupCache<'a> {
    assets: &'a Assets,
    manifest: Option<hellas_rpc::ContentId>,
    entries: &'a BTreeSet<String>,
    cancel: &'a super::Cancellation,
}

/// Publish every nonempty chunk, including those after the stop value on the last step.
#[allow(clippy::too_many_arguments)]
pub fn execute(
    device: &mut impl Device,
    module: &RuntimeModule,
    env: &Environment,
    inputs: &BTreeMap<String, Vec<u8>>,
    plan: &Plan,
    limits: &Limits,
    assets: &Assets,
    approval: Option<(hellas_rpc::ContentId, &BTreeSet<String>)>,
    readers: &mut BTreeMap<hellas_rpc::ContentId, VerifiedReader>,
    mut emit: impl FnMut(&Chunk, &[u8]) -> Result<()>,
) -> Result<Completed> {
    let descriptors = inputs
        .iter()
        .map(|(name, bytes)| (name.clone(), ContentRef::for_bytes(bytes)))
        .collect();
    let empty = BTreeSet::new();
    let entries = approval.map_or(&empty, |(_, entries)| entries);
    validate::validate_setup(module, env, &descriptors, plan, limits, entries)?;
    let cancel = device.load(module)?;
    let check_time = || -> Result<()> {
        match cancel.interruption() {
            Some(interruption) => Err(interruption.into()),
            None => Ok(()),
        }
    };
    let execution = (|| -> Result<Completed> {
        let mut resident = BTreeMap::new();
        let mut objects = BTreeMap::new();
        for (object, ranges) in asset_ranges(env, plan) {
            let reader = readers
                .remove(&object.id())
                .ok_or("missing verified asset reader")?;
            objects.insert(object, assets.pin_for_job(reader, object, ranges, &cancel)?);
        }
        for asset in &env.model.assets {
            if let Some(owner) = objects.get(&asset.object) {
                resident.insert(asset.name.clone(), owner.clone());
            }
        }
        let cache = SetupCache {
            assets,
            manifest: approval.map(|(manifest, _)| manifest),
            entries,
            cancel: &cancel,
        };
        let mut slots = BTreeMap::new();
        let mut uploads = BTreeMap::new();
        for call in &plan.calls {
            check_time()?;
            call_once(
                device,
                module,
                &call.entry,
                &call.args.iter().collect::<Vec<_>>(),
                &call.bind,
                &mut slots,
                &mut uploads,
                inputs,
                &resident,
                &cache,
                0,
            )?;
        }
        let mut steps = 0;
        let mut stop = None;
        if let Some(step) = &plan.step {
            let control = step.control()?;
            for i in 0..step.max_steps {
                check_time()?;
                call_once(
                    device,
                    module,
                    &step.entry,
                    &step.args.iter().map(|a| a.at(i)).collect::<Vec<_>>(),
                    &step.bind,
                    &mut slots,
                    &mut uploads,
                    inputs,
                    &resident,
                    &cache,
                    i,
                )?;
                for chunk in &step.chunks {
                    let bytes = read_chunk(&slots, chunk)?;
                    if let Some((rule, control)) = control
                        && chunk.name == control.name
                    {
                        let word = bytes
                            .as_slice()
                            .try_into()
                            .map_err(|_| ChunkError::Word(chunk.slot.clone()))?;
                        let value = u64::from_le_bytes(word);
                        if rule.any_of.contains(&value) {
                            stop = Some(StopReason::Matched(value));
                        }
                    }
                    if !bytes.is_empty() {
                        emit(chunk, &bytes)?;
                    }
                    check_time()?;
                }
                steps += 1;
                if stop.is_some() {
                    break;
                }
            }
            if stop.is_none() {
                stop = Some(StopReason::MaxSteps);
            }
        }
        let mut outputs = BTreeMap::new();
        for d in &plan.outputs {
            let value = slots.get(&d.slot).ok_or("declared slot absent")?;
            let bytes = match (&d.kind, value) {
                (OutputKind::Buffer { max_bytes }, slot)
                    if let Some(memory) = slot.memory()
                        && memory.byte_len() <= *max_bytes =>
                {
                    memory::download(memory, memory.byte_len())?
                }
                (OutputKind::Scalar(_), Slot::Private(Value::Bool(n))) => vec![*n],
                (OutputKind::Scalar(_), Slot::Private(Value::U16(n))) => n.to_le_bytes().to_vec(),
                (OutputKind::Scalar(_), Slot::Private(Value::U32(n))) => n.to_le_bytes().to_vec(),
                (OutputKind::Scalar(_), Slot::Private(Value::U64(n))) => n.to_le_bytes().to_vec(),
                (OutputKind::Scalar(_), Slot::Private(Value::F32(n))) => {
                    n.to_bits().to_le_bytes().to_vec()
                }
                _ => return Err("declared output exceeds bound or has wrong kind".into()),
            };
            outputs.insert(d.slot.clone(), bytes);
        }
        check_time()?;
        Ok(Completed {
            steps,
            outputs,
            stop,
            cancel: cancel.clone(),
        })
    })();
    match execution {
        Ok(completed) => Ok(completed),
        Err(error) => {
            // Watchdog cleanup may win the race with the next normal control
            // check. The interruption explains that transport consequence.
            check_time()?;
            Err(error)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn call_once(
    device: &mut impl Device,
    module: &RuntimeModule,
    entry: &str,
    args: &[&Arg],
    bind: &[Bind],
    slots: &mut BTreeMap<String, Slot>,
    uploads: &mut BTreeMap<String, catena_lang::runtime::MemOwn>,
    inputs: &BTreeMap<String, Vec<u8>>,
    assets: &BTreeMap<String, Arc<Resident>>,
    cache: &SetupCache,
    step: u64,
) -> Result<()> {
    let signature = module
        .functions
        .iter()
        .find(|f| f.source_name == entry)
        .ok_or("entry absent")?;
    let mut owned = Vec::new();
    for (arg, kind) in args.iter().zip(&signature.inputs) {
        let value = match arg {
            Arg::Slot { name } if *kind == ValueKind::MemOwn => match slots.remove(name) {
                Some(Slot::Private(value)) => Some(value),
                _ => return Err("slot is missing or read-only".into()),
            },
            Arg::Input { object } if *kind == ValueKind::MemOwn => {
                Some(Value::MemOwn(upload(&inputs[object], module.dialect)?))
            }
            Arg::Input { object } => {
                if !uploads.contains_key(object) {
                    uploads.insert(object.clone(), upload(&inputs[object], module.dialect)?);
                }
                None
            }
            Arg::Zeroed { bytes } => Some(Value::MemOwn(memory::zeroed(*bytes, module.dialect)?)),
            _ => None,
        };
        owned.push(value);
    }
    let mut values = Vec::new();
    // All moves precede borrows. Validation rejects borrowing a slot also moved by this call.
    let borrowed_zeroes: Vec<_> = owned
        .iter_mut()
        .zip(&signature.inputs)
        .map(|(value, kind)| {
            if *kind == ValueKind::MemRef {
                value.take()
            } else {
                None
            }
        })
        .collect();
    for (i, (arg, kind)) in args.iter().zip(&signature.inputs).enumerate() {
        let value = if let Some(value) = owned[i].take() {
            value
        } else {
            match arg {
                Arg::Bool(n) => Value::from(*n),
                Arg::U16(n) => Value::from(*n),
                Arg::U32(n) => Value::from(*n),
                Arg::U64(n) => Value::from(*n),
                Arg::F32Bits(n) => Value::F32(f32::from_bits(*n)),
                Arg::Counter { base } => {
                    Value::U64(base.checked_add(step).ok_or("counter overflow")?)
                }
                Arg::Input { object } => Value::MemRef(uploads[object].as_ref()),
                Arg::Zeroed { .. } => match &borrowed_zeroes[i] {
                    Some(Value::MemOwn(m)) => Value::MemRef(m.as_ref()),
                    _ => return Err("zero allocation absent".into()),
                },
                Arg::Asset {
                    name,
                    offset,
                    bytes,
                } => Value::MemRef(assets[name].view(*offset, *bytes)?),
                Arg::Slot { name } => match &slots[name] {
                    Slot::Private(Value::Bool(n)) => Value::Bool(*n),
                    Slot::Private(Value::U16(n)) => Value::U16(*n),
                    Slot::Private(Value::U32(n)) => Value::U32(*n),
                    Slot::Private(Value::U64(n)) => Value::U64(*n),
                    Slot::Private(Value::F32(n)) => Value::F32(*n),
                    slot if *kind == ValueKind::MemRef
                        && let Some(memory) = slot.memory() =>
                    {
                        Value::MemRef(memory.as_ref())
                    }
                    _ => return Err("slot kind mismatch".into()),
                },
            }
        };
        values.push(value);
    }
    if let Some(manifest) = cache.manifest
        && validate::shared_setup(cache.entries, entry, args)
    {
        let ranges = args
            .iter()
            .map(|arg| match arg {
                Arg::Asset {
                    name,
                    offset,
                    bytes,
                } => (assets[name].object(), *offset, *bytes),
                _ => unreachable!("setup arguments were validated"),
            })
            .collect();
        let key = SetupKey {
            manifest,
            entry: entry.to_owned(),
            ranges,
        };
        let buffers = cache.assets.prepare(key, cache.cancel, || {
            let output = device.call(entry, values)?;
            if output.len() != signature.outputs.len() {
                return Err("setup returned the wrong buffer count".into());
            }
            output
                .into_iter()
                .map(|value| match value {
                    Value::MemOwn(memory) => Ok(memory),
                    _ => Err("setup returned a non-buffer".into()),
                })
                .collect()
        })?;
        for (index, binding) in bind.iter().enumerate() {
            if let Bind::Name(name) = binding {
                slots.insert(name.clone(), Slot::Prepared(buffers.clone(), index));
            }
        }
        return Ok(());
    }
    let output = device.call(entry, values)?;
    if output.len() != signature.outputs.len()
        || output
            .iter()
            .zip(&signature.outputs)
            .any(|(v, k)| value_kind(v) != *k)
    {
        return Err("worker returned values that disagree with signature".into());
    }
    for (binding, value) in bind.iter().zip(output) {
        if let Bind::Name(name) = binding {
            slots.insert(name.clone(), Slot::Private(value));
        }
    }
    Ok(())
}

fn value_kind(value: &Value<'_>) -> ValueKind {
    match value {
        Value::Bool(_) => ValueKind::Bool,
        Value::U16(_) => ValueKind::U16,
        Value::U32(_) => ValueKind::U32,
        Value::U64(_) => ValueKind::U64,
        Value::F32(_) => ValueKind::F32,
        Value::MemOwn(_) => ValueKind::MemOwn,
        Value::MemRef(_) => ValueKind::MemRef,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn execute_signed(
    device: &mut impl Device,
    program: &super::program::BoundProgram,
    prepared: &hellas_rpc::protocol::invocation::PreparedInvocation,
    limits: &Limits,
    assets: &Assets,
    setup_entries: &BTreeSet<String>,
    readers: &mut BTreeMap<hellas_rpc::ContentId, VerifiedReader>,
    key: &hellas_auth::ProducerSigningKey,
    publish: impl FnMut(hellas_rpc::OutputEventEnvelope) -> Result<()>,
) -> Result<(
    hellas_rpc::protocol::invocation::output::InvocationOutput,
    Vec<hellas_rpc::OutputEventEnvelope>,
)> {
    let stream = hellas_rpc::protocol::invocation::output::OutputStream::new(
        &prepared.request,
        key,
        hellas_rpc::protocol::invocation::MAX_INVOCATION_BYTES,
    )?;
    execute_signed_in(
        device,
        program,
        prepared,
        limits,
        assets,
        setup_entries,
        readers,
        key,
        stream,
        publish,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_signed_in(
    device: &mut impl Device,
    program: &super::program::BoundProgram,
    prepared: &hellas_rpc::protocol::invocation::PreparedInvocation,
    limits: &Limits,
    assets: &Assets,
    setup_entries: &BTreeSet<String>,
    readers: &mut BTreeMap<hellas_rpc::ContentId, VerifiedReader>,
    key: &hellas_auth::ProducerSigningKey,
    mut stream: hellas_rpc::protocol::invocation::output::OutputStream<'_>,
    mut publish: impl FnMut(hellas_rpc::OutputEventEnvelope) -> Result<()>,
) -> Result<(
    hellas_rpc::protocol::invocation::output::InvocationOutput,
    Vec<hellas_rpc::OutputEventEnvelope>,
)> {
    let (plan, inputs) = program.input(prepared)?;
    let plan = &plan;
    let request = &prepared.request;
    use hellas_rpc::protocol::invocation::{
        Artifact,
        output::{FailureReason, InvocationOutput, Outcome, OutputError, OutputStream},
    };
    if request.runner_public_key != key.public_key() {
        return Err("runner key mismatch".into());
    }
    let mut published = 0;
    let mut publish_error = None;
    let execution = execute(
        device,
        program.module(),
        program.environment(),
        &inputs,
        plan,
        limits,
        assets,
        Some((request.execution_environment, setup_entries)),
        readers,
        |chunk, bytes| {
            let offset = stream
                .artifact(&chunk.name)
                .map_or(0, |a| a.bytes.0.len() as u64);
            let event = stream.push(&chunk.name, &chunk.format, offset, bytes)?;
            if let Err(error) = publish(event) {
                publish_error = Some(error);
                return Err("compute publication failed".into());
            }
            published += 1;
            Ok(())
        },
    );
    let completed = match execution {
        Ok(completed) => completed,
        Err(error) => {
            if let Some(error) = publish_error {
                return Err(error);
            }
            let reason = match error.downcast_ref::<Interruption>() {
                Some(interruption) => interruption.reason(),
                None if error
                    .downcast_ref::<OutputError>()
                    .is_some_and(|e| matches!(e, OutputError::Limit)) =>
                {
                    FailureReason::OutputLimit
                }
                None => FailureReason::Execution,
            };
            tracing::warn!(error = %error, "compute execution failed");
            let (output, events) = stream.fail(reason)?;
            publish(events.last().unwrap().clone())?;
            return Ok((output, events));
        }
    };
    let cancel = completed.cancel;
    let metadata = RunMetadata {
        steps: completed.steps,
        stop: completed.stop,
    };
    let mut artifacts: Vec<_> = plan
        .outputs
        .iter()
        .map(|d| Artifact::new(&d.slot, d.kind.format(), completed.outputs[&d.slot].clone()))
        .collect();
    if let Some(step) = &plan.step {
        artifacts.extend(
            step.chunks
                .iter()
                .filter_map(|chunk| stream.artifact(&chunk.name).cloned()),
        );
    }
    artifacts.sort_by(|a, b| a.name.cmp(&b.name));
    let output = InvocationOutput {
        outcome: Outcome::Succeeded,
        artifacts,
        metadata: hellas_rpc::JsonBytes(hellas_rpc::canonical_dag_cbor(&metadata)?),
    };
    if validate_output(plan, &output).is_err() {
        let (output, events) = stream.fail(FailureReason::Execution)?;
        publish(events.last().unwrap().clone())?;
        return Ok((output, events));
    }
    let maximum_payload_bytes = stream.maximum_payload_bytes();
    let (output, mut events) = stream.finish_or_fail(output, 64 << 10)?;
    while published < events.len() {
        if let Some(reason) = cancel.interruption().map(Interruption::reason) {
            events.truncate(published);
            let (output, events) =
                OutputStream::resume(request, key, events, maximum_payload_bytes)?.fail(reason)?;
            publish(events.last().unwrap().clone())?;
            return Ok((output, events));
        }
        publish(events[published].clone())?;
        published += 1;
    }
    Ok((output, events))
}
