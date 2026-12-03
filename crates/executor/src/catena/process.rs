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
