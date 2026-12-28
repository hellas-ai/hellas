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

    async fn with_full_stderr(
        test: &str,
        key: &str,
        value: impl AsRef<std::ffi::OsStr>,
    ) -> std::process::Output {
        use commonware_runtime::Clock as _;
        // Fill before spawning, then give the child a normal blocking descriptor.
        let (writer, _reader) = tokio::net::unix::pipe::pipe().unwrap();
        writer.writable().await.unwrap();
        while writer.try_write(&[0; 4096]).is_ok() {}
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
            .stderr(writer.into_blocking_fd().unwrap())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let clock = hellas_channel::test_support::context();
        tokio::select! {
            output = child.wait_with_output() => output.unwrap(),
            () = clock.sleep(std::time::Duration::from_secs(10)) => panic!("{test} blocked on stderr"),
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
        let child = with_full_stderr(
            "full_stderr_cannot_stall_tracing_or_stdout",
            LOG,
            log.path(),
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
        let child = with_full_stderr(
            "task_panics_exit_the_process",
            "HELLAS_FATAL_PANIC_TEST",
            "provider",
        )
        .await;
        assert_eq!(child.status.code(), Some(1));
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
