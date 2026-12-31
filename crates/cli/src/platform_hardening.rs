use std::io;
use std::sync::{
    Once,
    atomic::{AtomicBool, Ordering},
};

static INSTALL_PANIC_HOOK: Once = Once::new();
static REDACT_PANICS: AtomicBool = AtomicBool::new(false);

/// Tokio and Commonware can catch a task panic while sibling services keep
/// running. A CLI process cannot safely continue after losing an owned task.
pub(crate) fn install_fatal_panic_hook() {
    INSTALL_PANIC_HOOK.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            if REDACT_PANICS.load(Ordering::Relaxed) {
                crate::stdio::fatal(
                    "provider process panicked; sensitive details suppressed".into(),
                    None,
                );
            } else {
                let trace = std::env::var_os("RUST_BACKTRACE")
                    .is_some_and(|v| v != "0")
                    .then(std::backtrace::Backtrace::force_capture);
                crate::stdio::fatal(info.to_string(), trace);
            }
            std::process::exit(1);
        }));
    });
}

pub(crate) fn harden_provider_process() -> io::Result<()> {
    disable_core_dumps()?;
    deny_inspection()?;
    REDACT_PANICS.store(true, Ordering::Relaxed);
    install_fatal_panic_hook();
    Ok(())
}

#[cfg(unix)]
fn disable_core_dumps() -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid `rlimit` value and remains alive for the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
fn disable_core_dumps() -> io::Result<()> {
    Ok(())
}

/// Hides this process's environment and memory, which hold API keys, from its
/// children, which run programs that buyers supply. A child does not inherit
/// this: starting a program resets it.
#[cfg(target_os = "linux")]
fn deny_inspection() -> io::Result<()> {
    // SAFETY: this prctl reads one integer and touches no memory of ours.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn deny_inspection() -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::mem::MaybeUninit;

    #[test]
    fn task_panics_exit_the_process() {
        const CHILD: &str = "HELLAS_FATAL_PANIC_TEST";
        if let Ok(mode) = std::env::var(CHILD) {
            install_fatal_panic_hook();
            if mode == "provider" {
                harden_provider_process().unwrap();
            }
            if mode == "thread" {
                let _ = std::thread::spawn(|| panic!("task failure fixture")).join();
            } else {
                tokio::runtime::Runtime::new().unwrap().block_on(async {
                    let _ = tokio::spawn(async { panic!("task failure fixture") }).await;
                });
            }
            // Catching the panic and returning normally is the regression.
            std::process::exit(0);
        }
        for mode in ["thread", "tokio", "provider"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "platform_hardening::tests::task_panics_exit_the_process",
                    "--nocapture",
                ])
                .env(CHILD, mode)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1), "{mode}: {output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            if mode == "provider" {
                assert!(stderr.contains("sensitive details suppressed"));
                assert!(!stderr.contains("task failure fixture"));
            } else {
                assert!(stderr.contains("task failure fixture"));
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_hardened_provider_hides_its_environment_from_its_children() {
        const SECRET: &str = "HELLAS_HARDENED_SECRET_TEST";
        if std::env::var_os(SECRET).is_some() {
            let read = || {
                std::process::Command::new("sh")
                    .args(["-c", "cat /proc/$PPID/environ"])
                    .env_clear()
                    .envs(std::env::var_os("PATH").map(|path| ("PATH", path)))
                    .output()
                    .unwrap()
            };
            assert!(String::from_utf8_lossy(&read().stdout).contains(SECRET));
            harden_provider_process().unwrap();
            let hidden = read();
            assert!(!hidden.status.success() && hidden.stdout.is_empty());
            return;
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "platform_hardening::tests::a_hardened_provider_hides_its_environment_from_its_children",
            ])
            .env(SECRET, "key")
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
    }

    /// The blocking end of a pipe nobody reads.
    async fn full_pipe() -> (std::os::fd::OwnedFd, tokio::net::unix::pipe::Receiver) {
        let (writer, reader) = tokio::net::unix::pipe::pipe().unwrap();
        writer.writable().await.unwrap();
        while writer.try_write(&[0; 4096]).is_ok() {}
        (writer.into_blocking_fd().unwrap(), reader)
    }

    async fn child(
        test: &str,
        key: &str,
        value: impl AsRef<std::ffi::OsStr>,
        stderr: impl Into<std::process::Stdio>,
    ) -> std::process::Output {
        use commonware_runtime::Clock as _;
        let child = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "--nocapture",
                &format!("platform_hardening::tests::{test}"),
            ])
            .env(key, value)
            .env("RUST_LOG", "warn")
            .env("OTEL_SDK_DISABLED", "true")
            .stdout(std::process::Stdio::piped())
            .stderr(stderr)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let clock = hellas_channel::test_support::context();
        tokio::select! {
            output = child.wait_with_output() => output.unwrap(),
            () = clock.sleep(std::time::Duration::from_secs(10)) => panic!("{test} blocked"),
        }
    }

    #[tokio::test]
    async fn full_stderr_cannot_stall_tracing_or_stdout() {
        const LOG: &str = "HELLAS_BLOCKED_STDERR_TEST_LOG";
        if let Some(path) = std::env::var_os(LOG) {
            let guard = crate::tracing_config::init_tracing(
                Some(std::path::Path::new(&path)),
                #[cfg(feature = "otel")]
                None,
            );
            tracing::warn!("upstream failed");
            for _ in 0..1024 {
                tracing::info!(target: "hellas_request", status = 403, "gateway refused request");
            }
            crate::stdio::note("diagnostic".into());
            crate::stdio::show(crate::stdio::line("result delivered".into()))
                .await
                .unwrap();
            crate::drain(&hellas_channel::test_support::context(), Some(guard), None).await;
            return;
        }
        let log = tempfile::NamedTempFile::new().unwrap();
        let (stderr, _reader) = full_pipe().await;
        let child = child(
            "full_stderr_cannot_stall_tracing_or_stdout",
            LOG,
            log.path(),
            stderr,
        )
        .await;
        assert!(child.status.success());
        assert!(String::from_utf8_lossy(&child.stdout).contains("result delivered"));
        let events = std::fs::read_to_string(log.path()).unwrap();
        assert!(events.contains("upstream failed"));
        assert!(events.contains("gateway refused request"));
    }

    #[tokio::test]
    async fn full_stderr_cannot_stall_a_fatal_provider_panic() {
        let (stderr, _reader) = full_pipe().await;
        let child = child(
            "task_panics_exit_the_process",
            "HELLAS_FATAL_PANIC_TEST",
            "provider",
            stderr,
        )
        .await;
        assert_eq!(child.status.code(), Some(1));
    }

    #[tokio::test]
    async fn full_stdout_cannot_outlast_a_deadline_or_hide_the_error() {
        use commonware_runtime::Clock as _;
        use std::os::fd::AsRawFd as _;
        const CHILD: &str = "HELLAS_BLOCKED_STDOUT_TEST";
        if std::env::var_os(CHILD).is_some() {
            // The test harness prints before this test runs, so fill stdout here.
            let (stdout, _reader) = full_pipe().await;
            // SAFETY: both descriptors are open and owned by this process.
            assert_eq!(unsafe { libc::dup2(stdout.as_raw_fd(), 1) }, 1);
            let clock = hellas_channel::test_support::context();
            tokio::select! {
                _ = crate::stdio::show(crate::stdio::line("lost".into())) => panic!("wrote"),
                () = clock.sleep(std::time::Duration::from_millis(100)) => {}
            }
            crate::stdio::note("diagnostic".into());
            crate::drain(&clock, None, Some("deadline".into())).await;
            std::process::exit(3);
        }
        let child = child(
            "full_stdout_cannot_outlast_a_deadline_or_hide_the_error",
            CHILD,
            "1",
            std::process::Stdio::piped(),
        )
        .await;
        assert_eq!(child.status.code(), Some(3));
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(stderr.contains("diagnostic\nerror: deadline"), "{stderr}");
    }

    #[test]
    fn hardening_disables_core_dumps() {
        disable_core_dumps().expect("disabling core dumps should succeed");

        let mut limit = MaybeUninit::<libc::rlimit>::uninit();
        // SAFETY: `limit` points to writable storage for one `rlimit` value.
        let result = unsafe { libc::getrlimit(libc::RLIMIT_CORE, limit.as_mut_ptr()) };
        assert_eq!(
            result,
            0,
            "getrlimit failed: {}",
            io::Error::last_os_error()
        );
        // SAFETY: a successful `getrlimit` initialized `limit`.
        let limit = unsafe { limit.assume_init() };
        assert_eq!(limit.rlim_cur, 0);
        assert_eq!(limit.rlim_max, 0);
    }
}
