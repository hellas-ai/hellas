use super::driver::Interruption;
use std::{
    io,
    pin::pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll, Wake, Waker},
    thread,
};
use tokio::sync::oneshot;
use tokio_util::sync::{CancellationToken, DropGuard};

/// Stops one execution. Synchronous Catena threads never read a clock: the
/// executor's timer cancels with [`Interruption::TimedOut`], and they read the
/// reason here.
#[derive(Clone, Default, Debug)]
pub struct Cancellation {
    token: CancellationToken,
    reason: Arc<OnceLock<Interruption>>,
}
impl Cancellation {
    pub fn cancel(&self) {
        self.interrupt(Interruption::Cancelled);
    }
    /// The execution deadline passed.
    pub(crate) fn time_out(&self) {
        self.interrupt(Interruption::TimedOut);
    }
    fn interrupt(&self, reason: Interruption) {
        let _ = self.reason.set(reason);
        self.token.cancel();
    }
    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }
    /// Why the execution stopped; a dropped guard counts as cancellation.
    pub(crate) fn interruption(&self) -> Option<Interruption> {
        self.is_cancelled().then(|| {
            self.reason
                .get()
                .copied()
                .unwrap_or(Interruption::Cancelled)
        })
    }
    pub(crate) async fn cancelled(&self) {
        self.token.cancelled().await;
    }
    pub(crate) fn drop_guard(&self) -> DropGuard {
        self.token.clone().drop_guard()
    }
    /// Blocks this std thread until `work` completes or the execution is
    /// interrupted; each wakes it directly.
    pub(crate) fn block_on<T>(&self, work: impl Future<Output = T>) -> Result<T, Interruption> {
        struct Unpark(thread::Thread);
        impl Wake for Unpark {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Waker::from(Arc::new(Unpark(thread::current())));
        let mut context = Context::from_waker(&waker);
        let mut cancelled = pin!(self.token.cancelled());
        let mut work = pin!(work);
        loop {
            if cancelled.as_mut().poll(&mut context).is_ready() {
                return Err(self.interruption().unwrap_or(Interruption::Cancelled));
            }
            if let Poll::Ready(value) = work.as_mut().poll(&mut context) {
                return Ok(value);
            }
            thread::park();
        }
    }
}

/// Called by the re-executed worker before its protocol loop.
pub fn isolate_child() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let parent = unsafe { libc::getppid() };
        if unsafe { libc::setpgid(0, 0) } != 0
            || unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::getppid() } != parent {
            unsafe { libc::_exit(128 + libc::SIGKILL) };
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::other("Catena process isolation requires Linux"))
    }
}

/// All a runtime worker, and the GPU compilers it starts, may read from the
/// provider's environment. The provider's own variables name its credentials
/// and API keys, so this lists exact names: a prefix such as `HIP_` or `NV`
/// could admit a secret nobody reviewed.
#[cfg(target_os = "linux")]
pub(super) const WORKER_ENVIRONMENT: &[&str] = &[
    // Selects worker mode; also how `pool` recognizes the process.
    "CATENA_SAFE_RUNTIME_CHILD",
    // Finds hipcc, nvcc and the tools they run, and the GPU libraries.
    "PATH",
    "LD_LIBRARY_PATH",
    // Compiler scratch space, and the compiled-kernel caches.
    "TMPDIR",
    "HOME",
    "XDG_CACHE_HOME",
    "CATENA_GPU_CACHE",
    "CATENA_GPU_CACHE_DIR",
    "CATENA_NATIVE_CACHE",
    "CUDA_CACHE_DISABLE",
    "CUDA_CACHE_MAXSIZE",
    "CUDA_CACHE_PATH",
    "AMD_COMGR_CACHE",
    "AMD_COMGR_CACHE_DIR",
    "AMD_COMGR_CACHE_POLICY",
    // HIP toolkit location and flags, some set by this repository's Nix files.
    "DEVICE_LIB_PATH",
    "HCC_AMDGPU_TARGET",
    "HIPCC_COMPILE_FLAGS_APPEND",
    "HIPCC_LINK_FLAGS_APPEND",
    "HIP_CLANG_PATH",
    "HIP_COMPILER",
    "HIP_DEVICE_LIB_PATH",
    "HIP_FLAGS",
    "HIP_LIB_PATH",
    "HIP_PATH",
    "HIP_PLATFORM",
    "HIP_RUNTIME",
    "HSA_PATH",
    "ROCM_PATH",
    // CUDA toolkit location and flags; the flags are how operators target
    // newer cards (docs/machine-provider-config.md).
    "CUDA_HOME",
    "CUDA_PATH",
    "NVCC_APPEND_FLAGS",
    "NVCC_CCBIN",
    "NVCC_PREPEND_FLAGS",
    // Which GPU, and how the runtime drives it. The worker shares memory with
    // the provider, so both must number and address devices alike.
    "CUDA_DEVICE_ORDER",
    "CUDA_VISIBLE_DEVICES",
    "GPU_DEVICE_ORDINAL",
    "HIP_VISIBLE_DEVICES",
    "HSA_ENABLE_SDMA",
    "HSA_OVERRIDE_GFX_VERSION",
    "HSA_XNACK",
    "ROCR_VISIBLE_DEVICES",
];

/// Replaces this worker's image with itself, keeping only
/// [`WORKER_ENVIRONMENT`]. Catena starts the worker with the provider's whole
/// environment and takes no list; removing variables in place would leave them
/// readable in `/proc/self/environ`. Returns once nothing else is left. The
/// process keeps its id, group, parent-death signal and pipes.
#[cfg(target_os = "linux")]
pub(super) fn scrub_worker_environment() -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    let (kept, dropped): (Vec<_>, Vec<_>) = std::env::vars_os()
        .partition(|(name, _)| WORKER_ENVIRONMENT.iter().any(|allowed| name == allowed));
    if dropped.is_empty() {
        return Ok(());
    }
    let mut args = std::env::args_os();
    Err(std::process::Command::new("/proc/self/exe")
        .arg0(args.next().unwrap_or_default())
        .args(args)
        .env_clear()
        .envs(kept)
        .exec())
}

pub(crate) fn kill_group(pid: i32) {
    #[cfg(not(unix))]
    unreachable!("Catena process isolation cannot create child {pid} on this platform");
    #[cfg(unix)]
    if pid > 1 {
        unsafe {
            libc::killpg(pid, libc::SIGKILL);
        }
    }
}

pub(crate) struct Watchdog {
    done: Option<oneshot::Sender<()>>,
    task: Option<thread::JoinHandle<bool>>,
}
impl Watchdog {
    /// Kills `pid`'s group on cancellation (the execution deadline included),
    /// or when dropped without `finish`. The thread wakes once for whichever
    /// comes first.
    pub(crate) fn with_cancel(pid: i32, cancel: Cancellation) -> Self {
        let (done, finished) = oneshot::channel();
        let task = thread::spawn(move || {
            if let Ok(Ok(())) = cancel.block_on(finished) {
                return false;
            }
            kill_group(pid);
            true
        });
        Self {
            done: Some(done),
            task: Some(task),
        }
    }
    /// Whether the watchdog killed the group (or panicked).
    pub(crate) fn finish(mut self) -> bool {
        let _ = self.done.take().unwrap().send(());
        self.task.take().unwrap().join().unwrap_or(true)
    }
}
impl Drop for Watchdog {
    fn drop(&mut self) {
        self.done.take();
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_from_another_thread_wakes_a_blocked_wait() {
        let cancel = Cancellation::default();
        let canceller = thread::spawn({
            let cancel = cancel.clone();
            move || cancel.time_out()
        });
        // The work never completes: only the token can end this wait.
        assert_eq!(
            cancel.block_on(std::future::pending::<()>()),
            Err(Interruption::TimedOut)
        );
        canceller.join().unwrap();
    }

    #[test]
    fn completion_from_another_thread_wakes_a_blocked_wait() {
        let (send, receive) = oneshot::channel();
        let sender = thread::spawn(move || send.send(7).unwrap());
        let cancel = Cancellation::default();
        assert_eq!(cancel.block_on(receive), Ok(Ok(7)));
        sender.join().unwrap();
        cancel.cancel();
        let (_send, receive) = oneshot::channel::<()>();
        assert_eq!(cancel.block_on(receive), Err(Interruption::Cancelled));
    }

    #[test]
    fn the_first_interruption_is_the_reason() {
        let cancel = Cancellation::default();
        assert_eq!(cancel.interruption(), None);
        cancel.time_out();
        cancel.cancel();
        assert_eq!(cancel.interruption(), Some(Interruption::TimedOut));
        let cancel = Cancellation::default();
        drop(cancel.drop_guard());
        assert_eq!(cancel.interruption(), Some(Interruption::Cancelled));
    }

    #[cfg(unix)]
    fn blocked_child() -> (std::process::Child, std::process::ChildStdin) {
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("cat")
            .process_group(0)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // `cat` exits only when killed while this stdin stays open.
        let stdin = child.stdin.take().unwrap();
        (child, stdin)
    }

    #[cfg(unix)]
    #[test]
    fn watchdog_kills_on_cancellation_and_spares_finished_work() {
        use std::os::unix::process::ExitStatusExt;
        let (mut child, _stdin) = blocked_child();
        let cancel = Cancellation::default();
        let watchdog = Watchdog::with_cancel(child.id() as i32, cancel.clone());
        cancel.time_out();
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert!(watchdog.finish());
        let (mut child, _stdin) = blocked_child();
        let cancel = Cancellation::default();
        let watchdog = Watchdog::with_cancel(child.id() as i32, cancel.clone());
        assert!(!watchdog.finish());
        assert!(!cancel.is_cancelled());
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
