//! Kill an isolated test writer with the transaction and file locks still live.
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::OnceLock,
    thread,
    time::Duration,
};

const ROOT: &str = "HELLAS_CRASH_ROOT";
const STEP: &str = "HELLAS_CRASH_STEP";
const CUT: &str = "HELLAS_CRASH_CUT";
static ARMED: OnceLock<String> = OnceLock::new();

pub fn child() -> Option<(PathBuf, String, String)> {
    Some((
        env::var_os(ROOT)?.into(),
        env::var(STEP).unwrap(),
        env::var(CUT).unwrap(),
    ))
}

pub fn arm(cut: String) {
    ARMED.set(cut).unwrap();
}

pub fn armed(at: &str) -> bool {
    ARMED.get().is_some_and(|cut| cut == at)
}

pub fn pause(at: &str) {
    if armed(at) {
        fs::write(PathBuf::from(env::var_os(ROOT).unwrap()).join("ready"), at).unwrap();
        loop {
            thread::park();
        }
    }
}

pub fn kill_at(test: &str, step: &str, cut: &str) -> tempfile::TempDir {
    let (root, child) = launch(test, step, cut);
    finish(child);
    root
}

/// A failed lock assertion must not strand a suspended writer.
pub struct Paused(Child);
impl Drop for Paused {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub fn finish(mut child: Paused) {
    child.0.kill().unwrap();
    let status = child.0.wait().unwrap();
    #[cfg(unix)]
    assert_eq!(
        std::os::unix::process::ExitStatusExt::signal(&status),
        Some(9)
    );
    #[cfg(not(unix))]
    assert!(!status.success());
}

pub fn launch(test: &str, step: &str, cut: &str) -> (tempfile::TempDir, Paused) {
    let root = tempfile::tempdir().unwrap();
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .stdout(std::process::Stdio::null())
        .env(ROOT, root.path())
        .env(STEP, step)
        .env(CUT, cut)
        .env("TMPDIR", root.path())
        .spawn()
        .unwrap();
    for _ in 0..3000 {
        if root.path().join("ready").exists() {
            return (root, Paused(child));
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "{test} exited before {step}/{cut}"
        );
        thread::park_timeout(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("{test} did not reach {step}/{cut}");
}

/// Replay the same killed database and WAL independently, even if recovery writes.
pub fn copy_tree(source: &Path, target: &Path) {
    fs::create_dir_all(target).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let destination = target.join(entry.file_name());
        if path.is_dir() {
            copy_tree(&path, &destination);
        } else {
            fs::copy(path, destination).unwrap();
        }
    }
}
