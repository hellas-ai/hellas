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
    sha2::{Digest, Sha256},
    std::{
        collections::HashMap,
        io::Write,
        path::PathBuf,
        process::{Command, Stdio},
        sync::{Arc, OnceLock, Weak},
    },
    tokio::sync::{Mutex, Semaphore, oneshot},
};

// Compilation runs in a child process so it can be killed. It reads no clock:
// the executor cancels it when the job's preparation timeout or grant ends.
const COMPILE_ENV: &str = "HELLAS_CATENA_COMPILE";
#[cfg(target_os = "linux")]
const MAX_MODULE_BYTES: u64 = 256 << 20;
#[cfg(target_os = "linux")]
pub(crate) const MAX_CACHE_OPERATIONS: usize = 16;

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    root: Option<PathBuf>,
    dialect: &'static str,
    sources_hash: [u8; 32],
}

#[cfg(target_os = "linux")]
impl CacheKey {
    fn new(sources: &[String], dialect: GpuDialect) -> Self {
        let root = std::env::var_os("CATENA_GPU_CACHE_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("XDG_CACHE_HOME")
                    .map(PathBuf::from)
                    .or_else(|| {
                        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache"))
                    })
                    .map(|path| path.join("catena/gpu"))
            });
        let mut hash = Sha256::new();
        hash.update((sources.len() as u64).to_le_bytes());
        for source in sources {
            hash.update((source.len() as u64).to_le_bytes());
            hash.update(source.as_bytes());
        }
        Self {
            root,
            dialect: name(dialect),
            sources_hash: hash.finalize().into(),
        }
    }
}

#[cfg(target_os = "linux")]
struct CacheCoordinator {
    keys: std::sync::Mutex<HashMap<CacheKey, Weak<Mutex<()>>>>,
    slots: Arc<Semaphore>,
}

#[cfg(target_os = "linux")]
impl CacheCoordinator {
    fn global() -> &'static Self {
        static COORDINATOR: OnceLock<CacheCoordinator> = OnceLock::new();
        COORDINATOR.get_or_init(|| Self {
            keys: std::sync::Mutex::new(HashMap::new()),
            slots: Arc::new(Semaphore::new(MAX_CACHE_OPERATIONS)),
        })
    }

    fn key_lock(&self, key: CacheKey) -> Arc<Mutex<()>> {
        let mut keys = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(lock) = keys.get(&key).and_then(Weak::upgrade) {
            return lock;
        }
        keys.retain(|_, lock| lock.strong_count() > 0);
        let lock = Arc::new(Mutex::new(()));
        keys.insert(key, Arc::downgrade(&lock));
        lock
    }
}

#[cfg(all(test, target_os = "linux"))]
static WORKER_ENTER_HOOK: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>> =
    std::sync::Mutex::new(None);

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn available_cache_slots() -> usize {
    CacheCoordinator::global().slots.available_permits()
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn watch_worker_enter() -> std::sync::mpsc::Receiver<()> {
    let (tx, rx) = std::sync::mpsc::channel();
    *WORKER_ENTER_HOOK.lock().unwrap() = Some(tx);
    rx
}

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
        let module = compile_sources(&sources, dialect)?;
        bincode::serialize_into(std::io::stdout().lock(), &module)?;
        return Ok(true);
    }
    #[cfg(target_os = "linux")]
    super::process::scrub_worker_environment()?;
    Ok(catena_lang::safe_runtime::run_safe_runtime_child_if_requested()?)
}

/// The runtime's name, in its evaluator id and the compile child's environment.
pub(crate) fn name(dialect: GpuDialect) -> &'static str {
    match dialect {
        GpuDialect::Hip => "hip",
        GpuDialect::Cuda => "cuda",
    }
}

pub fn compile_sources(sources: &[String], dialect: GpuDialect) -> Result<RuntimeModule> {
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
    // ModuleCache takes a blocking per-key OS file lock. Coordinate per key so
    // an abandoned wait on key A never serializes unrelated key B, while a
    // bounded semaphore caps total background cache threads across all keys.
    let coordinator = CacheCoordinator::global();
    let key_lock = coordinator.key_lock(CacheKey::new(sources, dialect));
    let key_guard = cancel
        .block_on(key_lock.lock_owned())
        .map_err(|_| "Catena frontend compile cancelled")?;
    let slot = cancel
        .block_on(coordinator.slots.clone().acquire_owned())
        .map_err(|_| "Catena frontend compile cancelled")?
        .map_err(|_| "Catena cache coordinator closed")?;
    let sources = sources.to_vec();
    let executable = executable.to_owned();
    check_cancelled()?;
    let (send, receive) = oneshot::channel();
    let child_cancel = cancel.clone();
    std::thread::spawn(move || {
        #[cfg(test)]
        if let Ok(mut hook) = WORKER_ENTER_HOOK.lock()
            && let Some(tx) = hook.take()
        {
            let _ = tx.send(());
        }
        let result = cache
            .get_or_compile(|| {
                if child_cancel.is_cancelled() {
                    return Err("Catena frontend compile cancelled".into());
                }
                compile_child(&sources, &executable, child_cancel.clone(), dialect)
            })
            .map_err(|error| error.to_string());
        // The operation is over before its caller hears of it.
        drop((key_guard, slot));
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
    if cancel.is_cancelled() {
        return Err("Catena frontend compile cancelled".into());
    }
    let input = bincode::serialize(sources)?;
    if input.len() as u64 > MAX_SOURCE_BYTES {
        return Err("sources exceed compile limit".into());
    }
    // The frontend parses a buyer's sources, starts no other program and leaves
    // caching to this process, so it needs nothing from the environment but
    // where the loader finds the GPU libraries this executable links.
    let libraries = std::env::var_os("LD_LIBRARY_PATH");
    let mut child = Command::new(executable)
        .env_clear()
        .envs(libraries.map(|path| ("LD_LIBRARY_PATH", path)))
        .env(COMPILE_ENV, name(dialect))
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
