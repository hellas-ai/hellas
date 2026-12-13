//! Ship the complete program catena-models compiles for a model source.
use anyhow::Result;
use catena_models::catena::{program_sources, runtime_sources};
use hellas_channel::content::{DEFAULT_MAX_STAGING_BYTES, upload_object};
use hellas_rpc::protocol::invocation::compute::{Environment, Model};
use hellas_store::content::{LocalStore, MemoryStore, Reservations, Scope};

pub(super) fn render(model: &str, dialect: super::GpuDialect) -> Result<String> {
    Ok(program_sources(runtime_sources(model), dialect)?.to_hexpr_text())
}

/// The environment of one rendered program over `assets`, and the content
/// every job of it carries: the program and the environment.
pub(super) async fn environment(
    source: &str,
    model: Model,
) -> Result<(Environment, (LocalStore, Scope))> {
    let content = (
        LocalStore::Memory(MemoryStore::new(Reservations::ram(
            DEFAULT_MAX_STAGING_BYTES,
        ))),
        Scope::Owner,
    );
    let environment = describe(source, model);
    upload_object(&content.0, &environment.model.canonical_bytes()?).await?;
    upload_object(&content.0, source.as_bytes()).await?;
    upload_object(&content.0, &environment.canonical_bytes()?).await?;
    Ok((environment, content))
}

/// The environment of one rendered program over `assets`.
pub(super) fn describe(source: &str, model: Model) -> Environment {
    Environment {
        sources: vec![hellas_rpc::ContentRef::for_bytes(source.as_bytes())],
        model,
    }
}

/// Check every call of `plan` against the signature its entry declares in
/// `source`: argument count and kinds, and one binding per output. The
/// provider rejects a call that disagrees, and Rust cannot see the mismatch
/// when catena-models changes an entry's arguments.
#[cfg(test)]
pub(super) fn check_plan(
    source: &str,
    plan: &hellas_rpc::protocol::invocation::compute::Plan,
) -> Result<()> {
    use anyhow::{Context, ensure};
    use hellas_rpc::protocol::invocation::compute::{Arg, Bind, ValueKind};
    use std::collections::BTreeMap;

    let raw = metacat::theory::RawTheorySet::from_text(source)?;
    let programs = raw
        .theories
        .get(&"program".parse()?)
        .context("source has no program theory")?;
    let kinds = |types: &hexpr::Hexpr| -> Result<Vec<ValueKind>> {
        let types = match types {
            hexpr::Hexpr::Tensor(types) => types.as_slice(),
            single => std::slice::from_ref(single),
        };
        types
            .iter()
            .map(|t| {
                Ok(match t.to_string().as_str() {
                    "(bool val)" => ValueKind::Bool,
                    "(u16 val)" => ValueKind::U16,
                    "(u32 val)" => ValueKind::U32,
                    "(u64 val)" => ValueKind::U64,
                    "(f32 val)" => ValueKind::F32,
                    "((cap.own mem) val)" => ValueKind::MemOwn,
                    "((cap.ref mem) val)" => ValueKind::MemRef,
                    other => anyhow::bail!("unsupported entry type {other}"),
                })
            })
            .collect()
    };
    let mut slots = BTreeMap::new();
    let mut check = |entry: &str, args: &[&Arg], bind: &[Bind]| -> Result<()> {
        let arrow = programs
            .arrows
            .get(&entry.parse()?)
            .with_context(|| format!("source has no entry {entry}"))?;
        let (inputs, outputs) = (kinds(&arrow.type_maps.0)?, kinds(&arrow.type_maps.1)?);
        ensure!(
            args.len() == inputs.len(),
            "{entry} takes {} arguments, the plan passes {}",
            inputs.len(),
            args.len()
        );
        ensure!(
            bind.len() == outputs.len(),
            "{entry} returns {} values, the plan binds {}",
            outputs.len(),
            bind.len()
        );
        for (index, (arg, expected)) in args.iter().zip(&inputs).enumerate() {
            let memory = matches!(expected, ValueKind::MemOwn | ValueKind::MemRef);
            let valid = match arg {
                Arg::Bool(_) => *expected == ValueKind::Bool,
                Arg::U16(_) => *expected == ValueKind::U16,
                Arg::U32(_) => *expected == ValueKind::U32,
                Arg::U64(_) | Arg::Counter { .. } => *expected == ValueKind::U64,
                Arg::F32Bits(_) => *expected == ValueKind::F32,
                Arg::Input { .. } | Arg::Zeroed { .. } => memory,
                Arg::Asset { .. } => *expected == ValueKind::MemRef,
                Arg::Slot { name } => match slots.get(name) {
                    Some(ValueKind::MemOwn) => memory,
                    found => found == Some(expected),
                },
            };
            ensure!(
                valid,
                "{entry} argument {index}: expected {expected:?}, got {arg:?}"
            );
        }
        for (bind, output) in bind.iter().zip(outputs) {
            if let Bind::Name(name) = bind {
                slots.insert(name.clone(), output);
            }
        }
        Ok(())
    };
    for call in &plan.calls {
        check(
            &call.entry,
            &call.args.iter().collect::<Vec<_>>(),
            &call.bind,
        )?;
    }
    if let Some(step) = &plan.step {
        // A step reads its own previous bindings, so check the first and
        // every later iteration.
        for first in [true, false] {
            let args = step
                .args
                .iter()
                .map(|arg| arg.at(if first { 0 } else { 1 }))
                .collect::<Vec<_>>();
            check(&step.entry, &args, &step.bind)?;
        }
    }
    Ok(())
}

/// [`check_plan`] for a rendered job, against the program it ships.
#[cfg(test)]
pub(super) async fn check_job(job: &super::package::ComputeJob) -> Result<()> {
    let [source] = job.environment.sources[..] else {
        anyhow::bail!("expected one program source")
    };
    let (store, scope) = &job.content;
    let source = hellas_channel::content::read(store, scope, source, source.bytes()).await?;
    check_plan(std::str::from_utf8(&source)?, &job.plan)
}
