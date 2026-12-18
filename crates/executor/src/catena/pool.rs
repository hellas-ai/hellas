use super::{
    driver::Device,
    process::{Cancellation, Watchdog, kill_group},
};
use catena_lang::{
    codegen::GpuDialect,
    runtime::{RuntimeModule, Value},
    safe_runtime::{Artifact, SafeRuntime},
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock, mpsc},
    thread,
};
use tokio::sync::oneshot;

#[cfg(target_os = "linux")]
use std::{collections::BTreeSet, fs, io, time::Duration};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[cfg(target_os = "linux")]
fn children() -> io::Result<BTreeSet<i32>> {
    let mut found = BTreeSet::new();
    for ent in fs::read_dir("/proc")? {
        let ent = ent?;
        let Some(pid) = ent.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(status) = fs::read_to_string(ent.path().join("status")) else {
            continue;
        };
        if !status.lines().any(|l| {
            l.strip_prefix("PPid:")
                .is_some_and(|p| p.trim().parse() == Ok(std::process::id()))
        }) {
            continue;
        }
        let Ok(env) = fs::read(ent.path().join("environ")) else {
            continue;
        };
        if env
            .split(|b| *b == 0)
            .any(|s| s == b"CATENA_SAFE_RUNTIME_CHILD=1")
        {
            found.insert(pid);
        }
    }
    Ok(found)
}

struct Spawned {
    runtime: Option<SafeRuntime>,
    pid: i32,
}
impl Spawned {
    fn into_parts(mut self) -> (SafeRuntime, i32) {
        (self.runtime.take().unwrap(), self.pid)
    }
}
impl Drop for Spawned {
    fn drop(&mut self) {
        if self.runtime.is_some() {
            kill_group(self.pid);
        }
    }
}
type SpawnReply = std::result::Result<Spawned, String>;
enum SpawnRequest {
    New {
        cancel: Cancellation,
        dialect: GpuDialect,
        reply: oneshot::Sender<SpawnReply>,
    },
}

fn start_spawner() -> mpsc::Sender<SpawnRequest> {
    // Requests queue behind the running spawn; a request cancelled while
    // queued is refused by `spawn_child` before it starts a child.
    let (send, receive) = mpsc::channel();
    // Linux PDEATHSIG follows the creating thread. This process-lifetime thread
    // owns every spawn, even when the job requesting it runs on a short-lived thread.
    thread::spawn(move || {
        for request in receive {
            match request {
                SpawnRequest::New {
                    cancel,
                    dialect,
                    reply,
                } => {
                    let result = spawn_child(cancel, dialect)
                        .map(|(runtime, pid)| Spawned {
                            runtime: Some(runtime),
                            pid,
                        })
                        .map_err(|e| e.to_string());
                    let _ = reply.send(result);
                }
            }
        }
    });
    send
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SpawnError {
    #[error("SafeRuntime initialization cancelled")]
    Cancelled,
    #[error("SafeRuntime spawner unavailable")]
    Unavailable,
    #[error("SafeRuntime initialization failed: {0}")]
    Initialization(String),
}
impl SpawnError {
    fn counts_for_health(&self) -> bool {
        !matches!(self, Self::Cancelled)
    }
}

fn spawner() -> &'static mpsc::Sender<SpawnRequest> {
    static SPAWNER: OnceLock<mpsc::Sender<SpawnRequest>> = OnceLock::new();
    SPAWNER.get_or_init(start_spawner)
}
fn spawn(
    cancel: Cancellation,
    dialect: GpuDialect,
) -> std::result::Result<(SafeRuntime, i32), SpawnError> {
    spawn_on(spawner(), cancel, dialect)
}
fn spawn_on(
    spawner: &mpsc::Sender<SpawnRequest>,
    cancel: Cancellation,
    dialect: GpuDialect,
) -> std::result::Result<(SafeRuntime, i32), SpawnError> {
    if cancel.is_cancelled() {
        return Err(SpawnError::Cancelled);
    }
    let (reply, receive) = oneshot::channel();
    let request = SpawnRequest::New {
        cancel: cancel.clone(),
        dialect,
        reply,
    };
    spawner.send(request).map_err(|_| SpawnError::Unavailable)?;
    let result = cancel.block_on(receive);
    // Cleanup may produce an EOF error at the same time as cancellation.
    // Classify the caller's cancellation before that transport consequence.
    if cancel.is_cancelled() {
        return Err(SpawnError::Cancelled);
    }
    match result {
        Ok(Ok(result)) => result
            .map(Spawned::into_parts)
            .map_err(SpawnError::Initialization),
        _ => Err(SpawnError::Unavailable),
    }
}

#[cfg(target_os = "linux")]
fn monitor_init(
    before: BTreeSet<i32>,
    cancel: Cancellation,
    resolved: mpsc::Receiver<bool>,
) -> io::Result<i32> {
    let mut pid = None;
    let mut failure = None;
    loop {
        match children() {
            Ok(children) => {
                let new: Vec<_> = children.difference(&before).copied().collect();
                if new.len() > 1 {
                    failure = Some("ambiguous SafeRuntime child discovery");
                }
                if let Some(p) = new.first() {
                    pid = Some(*p);
                }
                if failure.is_some() || cancel.is_cancelled() {
                    failure.get_or_insert("SafeRuntime initialization cancelled");
                    for p in new {
                        kill_group(p);
                        unsafe {
                            libc::kill(p, libc::SIGKILL);
                        }
                    }
                }
            }
            Err(_) => {
                failure = Some("SafeRuntime process discovery failed");
                if let Some(p) = pid {
                    kill_group(p);
                }
            }
        }
        // Stay armed after cancellation: SafeRuntime may create its child late,
        // after loading its parent transport. That late child must still be killed.
        match resolved.recv_timeout(Duration::from_millis(2)) {
            Ok(success) => {
                if let Some(reason) = failure {
                    if let Some(p) = pid {
                        kill_group(p);
                    }
                    return Err(io::Error::other(reason));
                }
                if !success {
                    if let Some(p) = pid {
                        kill_group(p);
                    }
                    return Err(io::Error::other("SafeRuntime initialization failed"));
                }
                let p = pid
                    .or_else(|| children().ok()?.difference(&before).copied().next())
                    .ok_or_else(|| io::Error::other("SafeRuntime child not found"))?;
                if cancel.is_cancelled() || unsafe { libc::getpgid(p) } != p {
                    kill_group(p);
                    unsafe {
                        libc::kill(p, libc::SIGKILL);
                    }
                    return Err(io::Error::other(
                        "SafeRuntime initialization cancelled or not isolated",
                    ));
                }
                return Ok(p);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Some(p) = pid {
                    kill_group(p);
                }
                return Err(io::Error::other("SafeRuntime initializer disconnected"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

#[cfg(target_os = "linux")]
fn spawn_child(cancel: Cancellation, dialect: GpuDialect) -> Result<(SafeRuntime, i32)> {
    if cancel.is_cancelled() {
        return Err("SafeRuntime initialization cancelled".into());
    }
    let before = children()?;
    let (done, receive) = mpsc::channel();
    let monitor = thread::spawn(move || monitor_init(before, cancel, receive));
    let runtime = SafeRuntime::new(dialect);
    let _ = done.send(runtime.is_ok());
    let pid = monitor.join().map_err(|_| "spawn monitor panicked")?;
    match (runtime, pid) {
        (Ok(runtime), Ok(pid)) => Ok((runtime, pid)),
        (Err(error), _) => Err(error.into()),
        (Ok(runtime), Err(error)) => {
            drop(runtime);
            Err(error.into())
        }
    }
}

fn key(module: &RuntimeModule) -> Result<[u8; 32]> {
    Ok(Sha256::digest(bincode::serialize(module)?).into())
}

struct Worker {
    dialect: GpuDialect,
    runtime: SafeRuntime,
    pid: i32,
    artifacts: HashMap<[u8; 32], Artifact>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        kill_group(self.pid);
        self.artifacts.clear();
    }
}

struct Slot {
    worker: Option<Worker>,
    busy: bool,
}
struct PoolState {
    workers: Vec<Slot>,
    consecutive_failures: u8,
}
#[derive(Clone)]
pub struct Pool {
    state: Arc<Mutex<PoolState>>,
    max_programs: usize,
    native: Option<crate::Native>,
    device: i32,
}
impl Pool {
    pub(crate) fn with_native(mut self, native: Option<crate::Native>) -> Self {
        self.native = native;
        self
    }

    pub(crate) fn module(
        &self,
        manifest: &hellas_rpc::ProgramManifest,
        sources: &[String],
        cancel: &Cancellation,
        dialect: GpuDialect,
    ) -> Result<RuntimeModule> {
        if let Some(native) = &self.native
            && let Some(module) = native
                .module(manifest.application().evaluator(), manifest.content_id())
                .map_err(|e| e as Box<dyn std::error::Error>)?
        {
            return Ok(module);
        }
        super::compile::compile_cancellable(sources, &std::env::current_exe()?, cancel, dialect)
    }

    pub fn new(workers: usize, max_programs: usize, device: i32) -> Result<Self> {
        if workers == 0 || max_programs == 0 {
            return Err("worker and program counts must be positive".into());
        }
        Ok(Self {
            state: Arc::new(Mutex::new(PoolState {
                workers: (0..workers)
                    .map(|_| Slot {
                        worker: None,
                        busy: false,
                    })
                    .collect(),
                consecutive_failures: 0,
            })),
            max_programs,
            native: None,
            device,
        })
    }
    fn record_initialization_error(&self, error: &SpawnError) {
        if error.counts_for_health()
            && let Ok(mut state) = self.state.lock()
        {
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        }
    }
    pub fn available(&self) -> bool {
        self.state.lock().is_ok_and(|s| s.consecutive_failures < 3)
    }
    pub fn lease(&self, module: &RuntimeModule) -> Result<Lease> {
        self.lease_cancellable(module, Cancellation::default())
    }
    pub fn lease_cancellable(&self, module: &RuntimeModule, cancel: Cancellation) -> Result<Lease> {
        let key = key(module)?;
        let mut state = self.state.lock().map_err(|_| "worker pool poisoned")?;
        if state.consecutive_failures >= 3 {
            return Err("Catena executor unavailable after three initialization failures".into());
        }
        let index = state
            .workers
            .iter()
            .position(|s| {
                !s.busy
                    && s.worker
                        .as_ref()
                        .is_some_and(|w| w.artifacts.contains_key(&key))
            })
            .or_else(|| {
                state
                    .workers
                    .iter()
                    .position(|s| !s.busy && s.worker.is_none())
            })
            .or_else(|| state.workers.iter().position(|s| !s.busy))
            .ok_or("all Catena workers are busy")?;
        let slot = &mut state.workers[index];
        slot.busy = true;
        let worker = slot
            .worker
            .take()
            .filter(|w| w.artifacts.contains_key(&key) || w.artifacts.len() < self.max_programs);
        Ok(Lease {
            pool: self.clone(),
            worker,
            index,
            key,
            watchdog: None,
            loaded: false,
            failed: false,
            cancel,
        })
    }
}

pub struct Lease {
    pool: Pool,
    worker: Option<Worker>,
    index: usize,
    key: [u8; 32],
    watchdog: Option<Watchdog>,
    loaded: bool,
    cancel: Cancellation,
    failed: bool,
}
impl Lease {
    pub fn cancellation(&self) -> Cancellation {
        self.cancel.clone()
    }
    pub fn pid(&self) -> Option<i32> {
        self.worker.as_ref().map(|w| w.pid)
    }
}

impl Device for Lease {
    fn load(&mut self, module: &RuntimeModule) -> Result<Cancellation> {
        if let Some(interruption) = self.cancel.interruption() {
            return Err(interruption.into());
        }
        if self.loaded || key(module)? != self.key {
            return Err("lease module mismatch or repeated load".into());
        }
        if module.dialect == GpuDialect::Cuda {
            super::memory::bind_cuda_device(self.pool.device)?;
        }
        if self
            .worker
            .as_ref()
            .is_some_and(|w| w.dialect != module.dialect)
        {
            self.worker = None;
        }
        if self.worker.is_none() {
            match spawn(self.cancel.clone(), module.dialect) {
                Ok((runtime, pid)) => {
                    self.pool
                        .state
                        .lock()
                        .map_err(|_| "worker pool poisoned")?
                        .consecutive_failures = 0;
                    self.worker = Some(Worker {
                        dialect: module.dialect,
                        runtime,
                        pid,
                        artifacts: HashMap::new(),
                    });
                }
                Err(e) => {
                    self.pool.record_initialization_error(&e);
                    self.failed = true;
                    return Err(match self.cancel.interruption() {
                        Some(interruption) => interruption.into(),
                        None => e.into(),
                    });
                }
            }
        }
        let worker = self.worker.as_mut().unwrap();
        if !worker.artifacts.contains_key(&self.key) {
            let watchdog = Watchdog::with_cancel(worker.pid, self.cancel.clone());
            let artifact = match &self.pool.native {
                Some(native) => worker
                    .runtime
                    .load_with_native(module.clone(), native.config()),
                None => worker.runtime.load(module.clone()),
            };
            let interrupted = watchdog.finish();
            match artifact {
                Ok(artifact) if !interrupted && !self.cancel.is_cancelled() => {
                    worker.artifacts.insert(self.key, artifact);
                }
                result => {
                    self.failed = true;
                    kill_group(worker.pid);
                    let error: Box<dyn std::error::Error> = match self.cancel.interruption() {
                        Some(interruption) => interruption.into(),
                        None => format!("Catena load failed (cancelled={interrupted}): {result:?}")
                            .into(),
                    };
                    // A racing successful Artifact also owns the runtime session.
                    // Release it before reaping the worker and removing build files.
                    drop(result);
                    self.worker = None;
                    return Err(error);
                }
            }
        }
        self.watchdog = Some(Watchdog::with_cancel(worker.pid, self.cancel.clone()));
        self.loaded = true;
        Ok(self.cancel.clone())
    }

    fn call(&mut self, entry: &str, args: Vec<Value<'_>>) -> Result<Vec<Value<'static>>> {
        if !self.loaded || self.failed || self.cancel.is_cancelled() {
            self.failed = true;
            return Err("worker lease is not executable".into());
        }
        let worker = self.worker.as_ref().unwrap();
        match worker.artifacts[&self.key].exec_values(entry, args) {
            // The watchdog cancels before it kills, so cancellation covers its firing.
            Ok(values) if !self.cancel.is_cancelled() => Ok(values),
            Ok(_) => {
                self.failed = true;
                kill_group(worker.pid);
                Err("Catena execution timed out or cancelled".into())
            }
            Err(error) => {
                self.failed = true;
                kill_group(worker.pid);
                Err(error.into())
            }
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.failed |= std::thread::panicking() || self.cancel.is_cancelled();
        if let Some(watchdog) = self.watchdog.take() {
            self.failed |= watchdog.finish();
        }
        if self.failed {
            self.worker = None;
        }
        // Scratch (BW #264): retire the worker child after every job when asked.
        if std::env::var_os("HELLAS_RECYCLE_WORKER").is_some_and(|v| v == "1") {
            tracing::info!("retiring the Catena worker after its job (HELLAS_RECYCLE_WORKER=1)");
            self.worker = None;
        }
        let mut state = self
            .pool
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.workers[self.index].worker = self.worker.take();
        state.workers[self.index].busy = false;
    }
}

#[cfg(not(target_os = "linux"))]
fn spawn_child(_cancel: Cancellation, _dialect: GpuDialect) -> Result<(SafeRuntime, i32)> {
    Err("Catena process isolation requires Linux".into())
}

#[cfg(all(test, not(target_os = "linux")))]
#[test]
fn unsupported_runtime_does_not_launch_a_child() {
    let result = spawn_child(Cancellation::default(), GpuDialect::Hip);
    assert_eq!(
        result.err().unwrap().to_string(),
        "Catena process isolation requires Linux"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_ends_a_spawn_wait_and_a_lost_spawner_is_unavailable() {
        let (spawner, requests) = mpsc::channel();
        let cancel = Cancellation::default();
        let canceller = thread::spawn({
            let cancel = cancel.clone();
            move || {
                // Hold the request unanswered: only cancellation can end the wait.
                let SpawnRequest::New { reply, .. } = requests.recv().unwrap();
                cancel.cancel();
                (requests, reply)
            }
        });
        let result = spawn_on(&spawner, cancel, GpuDialect::Hip);
        assert!(matches!(result, Err(SpawnError::Cancelled)));
        drop(canceller.join().unwrap());
        let result = spawn_on(&spawner, Cancellation::default(), GpuDialect::Hip);
        assert!(matches!(result, Err(SpawnError::Unavailable)));
    }
}
