use std::collections::{BTreeMap, BTreeSet};

use catena_lang::runtime::{GeneratedFunction, RuntimeModule, ValueKind as NativeKind};
use hellas_rpc::{
    ContentRef,
    protocol::invocation::{Limits, compute::*},
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid plan at call {call}, argument {index:?}: expected {expected}, got {actual}")]
pub struct InvalidPlan {
    pub call: usize,
    pub index: Option<usize>,
    pub expected: String,
    pub actual: String,
    #[source]
    source: Option<Box<hellas_rpc::value::CanonicalDecodeError>>,
}

fn invalid(
    call: usize,
    index: Option<usize>,
    expected: impl ToString,
    actual: impl ToString,
) -> InvalidPlan {
    InvalidPlan {
        call,
        index,
        expected: expected.to_string(),
        actual: actual.to_string(),
        source: None,
    }
}

pub fn kind(kind: NativeKind) -> ValueKind {
    match kind {
        NativeKind::Bool => ValueKind::Bool,
        NativeKind::U16 => ValueKind::U16,
        NativeKind::U32 => ValueKind::U32,
        NativeKind::U64 => ValueKind::U64,
        NativeKind::F32 => ValueKind::F32,
        NativeKind::MemOwn => ValueKind::MemOwn,
        NativeKind::MemRef => ValueKind::MemRef,
    }
}

/// Check plan bounds before opening local content or compiling sources.
pub fn preflight(
    env: &Environment,
    inputs: &BTreeMap<String, ContentRef>,
    plan: &Plan,
    limits: &Limits,
) -> Result<(), InvalidPlan> {
    plan.validate_bounds(limits).map_err(|error| InvalidPlan {
        call: plan.calls.len(),
        index: None,
        expected: "plan within owner resource bounds".into(),
        actual: error.to_string(),
        source: Some(Box::new(error)),
    })?;
    let source_bytes = env
        .sources
        .iter()
        .try_fold(0u64, |sum, s| sum.checked_add(s.bytes()));
    if source_bytes.is_none_or(|n| n > MAX_SOURCE_BYTES) {
        return Err(invalid(
            0,
            None,
            "source bytes <= 16 MiB",
            "source limit exceeded",
        ));
    }
    let mut objects = BTreeMap::new();
    let mut names = BTreeSet::new();
    for asset in &env.model.assets {
        if asset.name.is_empty() || !names.insert(&asset.name) {
            return Err(invalid(0, None, "unique nonempty asset name", &asset.name));
        }
    }
    for object in env
        .sources
        .iter()
        .chain(env.model.assets.iter().map(|a| &a.object))
        .chain(inputs.values())
    {
        if objects
            .insert(object.id(), object.bytes())
            .is_some_and(|bytes| bytes != object.bytes())
        {
            return Err(invalid(
                0,
                None,
                "one size per content identity",
                object.bytes(),
            ));
        }
    }

    Ok(())
}

pub(super) fn shared_setup(entries: &BTreeSet<String>, entry: &str, args: &[&Arg]) -> bool {
    entries.contains(entry)
        && !args.is_empty()
        && args.iter().all(|arg| matches!(arg, Arg::Asset { .. }))
}

pub fn validate(
    module: &RuntimeModule,
    env: &Environment,
    inputs: &BTreeMap<String, ContentRef>,
    plan: &Plan,
    limits: &Limits,
) -> Result<(), InvalidPlan> {
    validate_setup(module, env, inputs, plan, limits, &BTreeSet::new())
}

pub(super) fn validate_setup(
    module: &RuntimeModule,
    env: &Environment,
    inputs: &BTreeMap<String, ContentRef>,
    plan: &Plan,
    limits: &Limits,
    entries: &BTreeSet<String>,
) -> Result<(), InvalidPlan> {
    preflight(env, inputs, plan, limits)?;
    let mut slots = BTreeMap::new();
    for (i, call) in plan.calls.iter().enumerate() {
        check_call(
            module,
            env,
            inputs,
            i,
            &call.entry,
            &call.args.iter().collect::<Vec<_>>(),
            &call.bind,
            &mut slots,
            entries,
            None,
        )?;
    }
    if let Some(step) = &plan.step {
        let i = plan.calls.len();
        check_call(
            module,
            env,
            inputs,
            i,
            &step.entry,
            &step.args.iter().map(|a| a.at(0)).collect::<Vec<_>>(),
            &step.bind,
            &mut slots,
            entries,
            Some(0),
        )?;
        let first = slots.clone();
        // Validate the recurrent edge even for max_steps=1: a step template is a fixpoint.
        let rebound: BTreeSet<_> = step
            .bind
            .iter()
            .filter_map(|b| match b {
                Bind::Name(n) => Some(n),
                _ => None,
            })
            .collect();
        // A step moves only the slots it takes as owned memory; it copies
        // scalars and borrows references, so those stay for the next step.
        let parameters = &module
            .functions
            .iter()
            .find(|f| f.source_name == step.entry)
            .expect("the first step was checked against its entry")
            .inputs;
        for (index, (arg, parameter)) in step.args.iter().zip(parameters).enumerate() {
            if let Arg::Slot { name } = arg.at(1)
                && kind(*parameter) == ValueKind::MemOwn
                && !rebound.contains(name)
            {
                return Err(invalid(i, Some(index), "slot rebound by step", name));
            }
        }
        check_call(
            module,
            env,
            inputs,
            i,
            &step.entry,
            &step.args.iter().map(|a| a.at(1)).collect::<Vec<_>>(),
            &step.bind,
            &mut slots,
            entries,
            Some(step.max_steps.saturating_sub(1)),
        )?;
        if first != slots {
            return Err(invalid(
                i,
                None,
                "stable step slot kinds",
                "slot flow is not a fixpoint",
            ));
        }
        for chunk in &step.chunks {
            for name in std::iter::once(&chunk.slot).chain(&chunk.len) {
                if !matches!(
                    slots.get(name).map(|slot| slot.0),
                    Some(ValueKind::U64 | ValueKind::MemOwn)
                ) {
                    return Err(invalid(
                        i,
                        None,
                        "chunk or length slot of kind U64 or MemOwn",
                        name,
                    ));
                }
            }
        }
    }
    for d in &plan.outputs {
        let expected = match d.kind {
            OutputKind::Scalar(k) => k,
            OutputKind::Buffer { .. } => ValueKind::MemOwn,
        };
        if slots.get(&d.slot).map(|slot| slot.0) != Some(expected) {
            return Err(invalid(
                plan.calls.len(),
                None,
                format!("{expected:?}"),
                format!("slot {}: {:?}", d.slot, slots.get(&d.slot)),
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check_call(
    module: &RuntimeModule,
    env: &Environment,
    inputs: &BTreeMap<String, ContentRef>,
    call: usize,
    entry: &str,
    args: &[&Arg],
    bind: &[Bind],
    slots: &mut BTreeMap<String, (ValueKind, bool)>,
    entries: &BTreeSet<String>,
    step: Option<u64>,
) -> Result<(), InvalidPlan> {
    let signature: &GeneratedFunction = module
        .functions
        .iter()
        .find(|f| f.source_name == entry)
        .ok_or_else(|| invalid(call, None, "exported entry", entry))?;
    if signature.inputs.len() != args.len() {
        return Err(invalid(call, None, signature.inputs.len(), args.len()));
    }
    if signature.outputs.len() != bind.len() {
        return Err(invalid(
            call,
            None,
            format!("{} bindings", signature.outputs.len()),
            bind.len(),
        ));
    }
    let shared = shared_setup(entries, entry, args);
    if shared
        && (signature.outputs.is_empty()
            || signature.outputs.iter().any(|k| *k != NativeKind::MemOwn))
    {
        return Err(invalid(
            call,
            None,
            "setup returns owned weight buffers",
            entry,
        ));
    }
    let mut borrowed = BTreeSet::new();
    for (index, (arg, expected)) in args.iter().zip(&signature.inputs).enumerate() {
        let expected = kind(*expected);
        let memory = matches!(expected, ValueKind::MemRef | ValueKind::MemOwn);
        let valid = match arg {
            Arg::Bool(_) => expected == ValueKind::Bool,
            Arg::U16(_) => expected == ValueKind::U16,
            Arg::U32(_) => expected == ValueKind::U32,
            Arg::U64(_) => expected == ValueKind::U64,
            Arg::F32Bits(_) => expected == ValueKind::F32,
            Arg::Input { object } => memory && inputs.contains_key(object),
            Arg::Zeroed { .. } => memory,
            Arg::Asset {
                name,
                offset,
                bytes,
            } => {
                expected == ValueKind::MemRef
                    && env.model.assets.iter().any(|a| {
                        a.name == *name
                            && offset
                                .checked_add(*bytes)
                                .is_some_and(|end| end <= a.object.bytes())
                    })
            }
            Arg::Counter { base } => {
                expected == ValueKind::U64 && step.is_some_and(|i| base.checked_add(i).is_some())
            }
            Arg::Slot { name } => {
                let found = slots.get(name).map(|slot| slot.0);
                if expected == ValueKind::MemOwn && slots.get(name).is_some_and(|slot| slot.1) {
                    return Err(invalid(
                        call,
                        Some(index),
                        "read-only borrow of a prepared weight",
                        name,
                    ));
                }
                if expected == ValueKind::MemRef && found == Some(ValueKind::MemOwn) {
                    borrowed.insert(name.clone());
                    true
                } else if expected == ValueKind::MemOwn && found == Some(expected) {
                    if borrowed.contains(name) {
                        false
                    } else {
                        slots.remove(name);
                        true
                    }
                } else {
                    found == Some(expected)
                }
            }
        };
        if !valid {
            return Err(invalid(
                call,
                Some(index),
                format!("{expected:?}"),
                format!("{arg:?}"),
            ));
        }
    }
    let mut bound = BTreeSet::new();
    for (binding, output) in bind.iter().zip(&signature.outputs) {
        if let Bind::Name(name) = binding {
            if name.is_empty() || !bound.insert(name) {
                return Err(invalid(call, None, "unique nonempty binding", name));
            }
            slots.insert(name.clone(), (kind(*output), shared));
        }
    }
    Ok(())
}
