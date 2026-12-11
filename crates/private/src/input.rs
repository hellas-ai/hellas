//! Secrets the operator injects by name: a private file, standard input
//! (`-`) or an inherited descriptor (`/dev/fd/N`).
use std::{
    io::{self, Read},
    path::{Component, Path, PathBuf},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::SystemTime,
};
use zeroize::Zeroizing;

/// The largest one-line key file.
pub const MAX_KEY_BYTES: usize = 16 * 1024;

/// Standard input supplies at most one input per process, whichever reader
/// and spelling claims it.
static STDIN_TAKEN: AtomicBool = AtomicBool::new(false);

/// Whether `path` names a stream that can be read only once: standard input
/// (see [`is_stdin`]) or `/dev/fd/N`.
pub fn is_stream_input(path: &Path) -> bool {
    is_stdin(path) || descriptor(path).is_some()
}

/// Whether `path` names this process's standard input: `-`, `/dev/stdin`,
/// `/dev/fd/0` or `/proc/self/fd/0`, however its separators are written.
pub fn is_stdin(path: &Path) -> bool {
    path.as_os_str() == "-"
        || descriptor(path) == Some(0)
        || matches!(
            normal(path).as_deref(),
            Some(["dev", "stdin"] | ["proc", "self", "fd", "0"])
        )
}

/// The components of an absolute path without `.` or repeated separators.
fn normal(path: &Path) -> Option<Vec<&str>> {
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return None;
    }
    components
        .map(|component| match component {
            Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect()
}

/// `N` of `/dev/fd/N`, for decimal `N`.
fn descriptor(path: &Path) -> Option<u32> {
    match normal(path)?.as_slice() {
        ["dev", "fd", number] if number.bytes().all(|b| b.is_ascii_digit()) => number.parse().ok(),
        _ => None,
    }
}

/// Claims standard input for the one reader this process allows. Every
/// reader of standard input, secret flag or command input, claims it here
/// first, so a second claim is refused before anything is read.
pub fn claim_stdin() -> io::Result<io::Stdin> {
    claim(&STDIN_TAKEN)?;
    Ok(io::stdin())
}

fn claim(taken: &AtomicBool) -> io::Result<()> {
    if taken.swap(true, Ordering::SeqCst) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "standard input already supplies another input; name it (`-`, /dev/stdin or /dev/fd/0) at most once",
        ));
    }
    Ok(())
}

/// Reads a secret named on the command line, bounded and zeroized. Standard
/// input, in any spelling, is read at most once per process; `/dev/fd/N`
/// reads a descriptor the caller passed. Any other path must be a private
/// regular file: a FIFO or device there is refused without blocking.
pub fn read_secret_input(path: &Path, maximum: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    read_input(path, maximum, &STDIN_TAKEN, io::stdin)
}

fn read_input<R: Read>(
    path: &Path,
    maximum: usize,
    stdin_taken: &AtomicBool,
    stdin: impl FnOnce() -> R,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if is_stdin(path) {
        claim(stdin_taken)?;
        return read_stream(stdin(), maximum);
    }
    if descriptor(path).is_some() {
        return read_stream(std::fs::File::open(path)?, maximum);
    }
    crate::read_secret_file(path, maximum)
}

fn read_stream(reader: impl Read, maximum: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let capacity = maximum
        .checked_add(1)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    crate::regular::read_bounded_into(reader, maximum, &mut bytes)?;
    Ok(bytes)
}

/// One nonempty line of UTF-8, trimmed.
pub fn one_line_secret(bytes: &[u8]) -> io::Result<Zeroizing<String>> {
    let line = std::str::from_utf8(bytes)
        .ok()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.contains(['\r', '\n']))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "key file must contain one nonempty line",
            )
        })?;
    Ok(Zeroizing::new(line.to_owned()))
}

/// A one-line private key file the operator wrote. Every read opens the file
/// and compares its identity (device, inode, size and modification time) with
/// the cached key's, so an atomically replaced file is picked up on the next
/// read and its old key is never served. Without inodes (Windows) every read
/// reads the file.
pub struct KeyFile {
    path: PathBuf,
    cached: Mutex<Option<(Identity, Zeroizing<String>)>>,
}

#[derive(PartialEq)]
struct Identity {
    file: (u64, u64),
    len: u64,
    modified: Option<SystemTime>,
}

impl Identity {
    #[cfg(unix)]
    fn of(metadata: &std::fs::Metadata) -> Option<Self> {
        use std::os::unix::fs::MetadataExt as _;
        Some(Self {
            file: (metadata.dev(), metadata.ino()),
            len: metadata.len(),
            modified: metadata.modified().ok(),
        })
    }

    #[cfg(not(unix))]
    fn of(_: &std::fs::Metadata) -> Option<Self> {
        None
    }
}

impl KeyFile {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            cached: Mutex::new(None),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The key the file holds now. Blocks: async callers use a blocking worker.
    pub fn read(&self) -> io::Result<Zeroizing<String>> {
        let file = crate::open_regular_file(&self.path)?;
        crate::require_secret_file(&file, &self.path)?;
        let identity = Identity::of(&file.metadata()?);
        let mut cached = self.cached.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((known, key)) = &*cached
            && identity.as_ref() == Some(known)
        {
            return Ok(key.clone());
        }
        let key = one_line_secret(&crate::regular::read_zeroizing_bounded(
            file,
            MAX_KEY_BYTES,
        )?)?;
        *cached = identity.map(|identity| (identity, key.clone()));
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private(path: &Path, bytes: &[u8]) {
        crate::write_secret_file(path, ".tmp", bytes).unwrap();
    }

    #[test]
    fn stdin_supplies_one_secret_and_a_second_dash_is_refused() {
        let taken = AtomicBool::new(false);
        let stdin = || io::Cursor::new(b"stdin-secret\n".to_vec());
        let first = read_input(Path::new("-"), 64, &taken, stdin).unwrap();
        assert_eq!(first.as_slice(), b"stdin-secret\n");
        let second = read_input(Path::new("-"), 64, &taken, stdin).unwrap_err();
        assert_eq!(second.kind(), io::ErrorKind::AlreadyExists);
        let oversized = AtomicBool::new(false);
        assert!(read_input(Path::new("-"), 4, &oversized, stdin).is_err());
    }

    /// Every spelling of standard input claims the same guard, so `-` and
    /// `/dev/fd/0` cannot read one redirected file twice.
    #[test]
    fn every_spelling_of_stdin_claims_the_one_guard() {
        for spelling in [
            "/dev/stdin",
            "/dev/fd/0",
            "/proc/self/fd/0",
            "//dev/./stdin",
            "/dev/fd/00",
        ] {
            assert!(is_stdin(Path::new(spelling)), "{spelling}");
            let taken = AtomicBool::new(false);
            let stdin = || io::Cursor::new(b"stdin-secret".to_vec());
            read_input(Path::new("-"), 64, &taken, stdin).unwrap();
            let error = read_input(Path::new(spelling), 64, &taken, stdin).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{spelling}");
            let taken = AtomicBool::new(false);
            read_input(Path::new(spelling), 64, &taken, stdin).unwrap();
            assert!(claim(&taken).is_err(), "{spelling}");
        }
        for other in [
            "/dev/fd/3",
            "dev/stdin",
            "/proc/1/fd/0",
            "/dev/stdin2",
            "-x",
        ] {
            assert!(!is_stdin(Path::new(other)), "{other}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_inherited_descriptor_is_read_once_but_a_fifo_at_a_path_is_refused() {
        use std::io::Write as _;
        use std::os::fd::AsRawFd as _;
        let (reader, mut writer) = io::pipe().unwrap();
        writer.write_all(b"fd-secret").unwrap();
        drop(writer);
        let path = PathBuf::from(format!("/dev/fd/{}", reader.as_raw_fd()));
        assert!(is_stream_input(&path) && is_stream_input(Path::new("-")));
        assert!(!is_stream_input(Path::new("/dev/fd/")));
        assert!(!is_stream_input(Path::new("/dev/fd/1/x")));
        assert_eq!(descriptor(Path::new("/dev/fd/0")), Some(0));
        assert_eq!(
            read_secret_input(&path, 64).unwrap().as_slice(),
            b"fd-secret"
        );

        let directory = tempfile::tempdir().unwrap();
        let fifo = directory.path().join("fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(status.success(), "the fixture needs a fifo");
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(read_secret_input(&fifo, 64).map(|_| ()));
        });
        let refused = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("reading a FIFO path blocked before its type check");
        assert!(refused.is_err());
    }

    #[test]
    fn a_swapped_key_file_is_picked_up_on_the_next_read() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("api.key");
        private(&path, b"first\n");
        let key = KeyFile::new(path.clone());
        assert_eq!(key.read().unwrap().as_str(), "first");
        assert_eq!(key.read().unwrap().as_str(), "first");
        // Same length, written within the same timestamp tick: only the
        // inode tells the files apart.
        private(&path, b"secnd\n");
        assert_eq!(key.read().unwrap().as_str(), "secnd");
        private(&path, b"rotated-key");
        assert_eq!(key.read().unwrap().as_str(), "rotated-key");
        for invalid in [b"".as_slice(), b"two\nlines", b"\xff"] {
            private(&path, invalid);
            assert!(key.read().is_err());
        }
        std::fs::remove_file(&path).unwrap();
        assert!(key.read().is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            private(&path, b"public");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(key.read().is_err());
        }
    }
}
