use bincode::Options;
use catena_lang::{
    codegen::{CodegenKind, GpuDialect},
    report::CompileReport,
    runtime::RuntimeModule,
};
use hellas_rpc::protocol::invocation::compute::MAX_SOURCE_BYTES;
use std::{io::Read, path::Path};

use super::process::{Cancellation, isolate_child};
#[cfg(target_os = "linux")]
use {
    super::process::Watchdog,
    catena_lang::runtime::ModuleCache,
    std::{
        io::Write,
        process::{Command, Stdio},
    },
    tokio::sync::{Mutex, oneshot},
};

// Compilation runs in a child process so it can be killed. It has no
// deadline of its own, only explicit cancellation.
const COMPILE_ENV: &str = "HELLAS_CATENA_COMPILE";
pub(super) const MAX_MODULE_BYTES: u64 = 256 << 20;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn child_main() -> Result<bool> {
    let compile = std::env::var(COMPILE_ENV).ok();
    let runtime = std::env::var_os("CATENA_SAFE_RUNTIME_CHILD").is_some();
    if compile.is_none() && !runtime {
        return Ok(false);
    }
    isolate_child()?;
    if let Some(dialect) = compile {
        let dialect = match dialect.as_str() {
            "hip" => GpuDialect::Hip,
            "cuda" => GpuDialect::Cuda,
            _ => return Err("unknown compile GPU dialect".into()),
        };
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(MAX_SOURCE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_SOURCE_BYTES {
            return Err("sources exceed compile limit".into());
        }
        let sources: Vec<String> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(MAX_SOURCE_BYTES)
            .reject_trailing_bytes()
            .deserialize(&bytes)?;
        let module =
            compile_sources(&sources, dialect).map_err(|e| e as Box<dyn std::error::Error>)?;
        bincode::serialize_into(std::io::stdout().lock(), &module)?;
        return Ok(true);
    }
    Ok(catena_lang::safe_runtime::run_safe_runtime_child_if_requested()?)
}

/// The runtime's name, in its evaluator id and the compile child's environment.
pub(crate) fn name(dialect: GpuDialect) -> &'static str {
    match dialect {
        GpuDialect::Hip => "hip",
        GpuDialect::Cuda => "cuda",
    }
}

pub fn compile_sources(
    sources: &[String],
    dialect: GpuDialect,
) -> std::result::Result<RuntimeModule, Box<dyn std::error::Error + Send + Sync>> {
    let raw = metacat::theory::RawTheorySet::from_texts(sources.iter().map(String::as_str))?;
    Ok(catena_lang::compile::compile(
        &mut CompileReport::new(raw),
        CodegenKind::Default,
        dialect,
    )?)
}

pub fn compile(
    sources: &[String],
    executable: &Path,
    dialect: GpuDialect,
) -> Result<RuntimeModule> {
    compile_cancellable(sources, executable, &Cancellation::default(), dialect)
}

#[cfg(target_os = "linux")]
pub fn compile_cancellable(
    sources: &[String],
    executable: &Path,
    cancel: &Cancellation,
    dialect: GpuDialect,
) -> Result<RuntimeModule> {
    static CACHE: Mutex<()> = Mutex::const_new(());
    let check_cancelled = || -> Result<()> {
        if cancel.is_cancelled() {
            return Err("Catena frontend compile cancelled".into());
        }
        Ok(())
    };
    if sources
        .iter()
        .try_fold(0u64, |sum, s| sum.checked_add(s.len() as u64))
        .is_none_or(|n| n > MAX_SOURCE_BYTES)
    {
        return Err("sources exceed compile limit".into());
    }
    let texts: Vec<_> = sources.iter().map(String::as_str).collect();
    let cache = ModuleCache::from_sources(&texts, CodegenKind::Default, dialect);
    let Some(cache) = cache else {
        check_cancelled()?;
        let result = compile_child(sources, executable, cancel.clone(), dialect);
        check_cancelled()?;
        return result;
    };
    // ModuleCache takes a blocking OS file lock. One bounded background operation
    // keeps a lock held by another process from blocking the executor or creating
    // an unbounded number of abandoned threads.
    let guard = cancel
        .block_on(CACHE.lock())
        .map_err(|_| "Catena frontend compile cancelled")?;
    let sources = sources.to_vec();
    let executable = executable.to_owned();
    check_cancelled()?;
    let (send, receive) = oneshot::channel();
    let child_cancel = cancel.clone();
    std::thread::spawn(move || {
        let _guard = guard;
        let result = cache
            .get_or_compile(|| {
                if child_cancel.is_cancelled() {
                    return Err("Catena frontend compile cancelled".into());
                }
                compile_child(&sources, &executable, child_cancel.clone(), dialect)
            })
            .map_err(|error| error.to_string());
        let _ = send.send(result);
    });
    let result = cancel.block_on(receive);
    check_cancelled()?;
    match result {
        Ok(Ok(result)) => result.map_err(Into::into),
        _ => Err("Catena cache operation failed".into()),
    }
}

#[cfg(target_os = "linux")]
fn compile_child(
    sources: &[String],
    executable: &Path,
    cancel: Cancellation,
    dialect: GpuDialect,
) -> Result<RuntimeModule> {
    use std::os::unix::process::CommandExt;
    let input = bincode::serialize(sources)?;
    if input.len() as u64 > MAX_SOURCE_BYTES {
        return Err("sources exceed compile limit".into());
    }
    let mut child = Command::new(executable)
        .env(COMPILE_ENV, name(dialect))
        .env_remove("CATENA_SAFE_RUNTIME_CHILD")
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let watchdog = Watchdog::with_cancel(child.id() as i32, cancel.clone());
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let output = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(MAX_MODULE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let errors = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.take(64 << 10).read_to_end(&mut bytes).map(|_| bytes)
    });
    let status = child.wait()?;
    let interrupted = watchdog.finish();
    let write = writer.join().map_err(|_| "compile writer panicked")?;
    let bytes = output.join().map_err(|_| "compile reader panicked")??;
    let stderr = errors
        .join()
        .map_err(|_| "compile stderr reader panicked")??;
    if cancel.is_cancelled() || interrupted {
        return Err("Catena frontend compile cancelled".into());
    }
    if !status.success() {
        return Err(format!(
            "Catena frontend exited {status}: {}",
            String::from_utf8_lossy(&stderr)
        )
        .into());
    }
    write?;
    if bytes.len() as u64 > MAX_MODULE_BYTES {
        return Err("compiled module exceeds size limit".into());
    }
    Ok(bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_MODULE_BYTES)
        .reject_trailing_bytes()
        .deserialize(&bytes)?)
}

#[cfg(not(target_os = "linux"))]
pub fn compile_cancellable(
    _sources: &[String],
    _executable: &Path,
    _cancel: &Cancellation,
    _dialect: GpuDialect,
) -> Result<RuntimeModule> {
    Err("Catena process isolation requires Linux".into())
}

#[cfg(all(test, not(target_os = "linux")))]
#[test]
fn unsupported_compile_does_not_launch_a_child() {
    let error = compile(&[], Path::new("must-not-be-launched"), GpuDialect::Hip).unwrap_err();
    assert_eq!(error.to_string(), "Catena process isolation requires Linux");
}
