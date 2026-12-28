//! Files, directories and local IPC endpoints that only the current user can
//! reach, and durable private writes.
//!
//! Unix expresses privacy as modes (0600 files, 0700 directories), ownership
//! by the effective uid, and opening without following a symlink. Windows has
//! neither modes nor `O_NOFOLLOW`; the equivalents are the owner SID, the DACL,
//! and `FILE_FLAG_OPEN_REPARSE_POINT`. SYSTEM and Administrators are tolerated
//! in a Windows DACL for the same reason root is on Unix: they can reach the
//! object regardless of what it says.

mod secrets;
pub use secrets::{MAX_SECRET_BYTES, SecretError, SecretStore};

pub use zeroize::Zeroizing;

mod input;
pub use input::{
    KeyFile, MAX_KEY_BYTES, claim_stdin, is_stdin, is_stream_input, one_line_secret,
    read_secret_input,
};

mod regular;
pub use regular::{
    ReadDirectory, ReadLimit, open_regular_file, open_regular_file_nofollow,
    open_regular_file_nofollow_rw, open_regular_file_rw, read_bounded, read_bounded_regular_file,
    read_private_bounded,
};

use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

#[cfg(unix)]
pub mod unix;
#[cfg(unix)]
use unix as imp;

#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
use windows as imp;

/// Durability of hot node journals and content publication. Identity, key and
/// configuration helpers always retain their existing durable writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Durability {
    /// Survives process crashes. OS crashes or power loss may roll back commits
    /// with no time bound, including payment and authority journals.
    #[default]
    Crash,
    /// Flush transactions and published content before returning.
    Power,
}
impl std::fmt::Display for Durability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Crash => "crash",
            Self::Power => "power",
        })
    }
}
impl std::str::FromStr for Durability {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "crash" => Ok(Self::Crash),
            "power" => Ok(Self::Power),
            _ => Err("durability must be crash or power"),
        }
    }
}
impl Durability {
    pub fn sync_file(self, file: &File) -> io::Result<()> {
        match self {
            Self::Crash => Ok(()),
            Self::Power => file.sync_all(),
        }
    }
    pub fn sync_directory(self, path: &Path) -> io::Result<()> {
        match self {
            Self::Crash => Ok(()),
            Self::Power => sync_directory(path),
        }
    }
    pub fn create_dir_all(self, path: &Path) -> io::Result<()> {
        match self {
            Self::Crash => imp::create_dir_all(path),
            Self::Power => create_dir_all_durable(path).map(drop),
        }
    }
}

/// A held advisory lock on an open file.
#[must_use]
pub struct FileLock(File);

impl FileLock {
    pub fn try_exclusive(file: File) -> Result<Self, std::fs::TryLockError> {
        file.try_lock()?;
        Ok(Self(file))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // A forked child can retain the open file description after close.
        let _ = self.0.unlock();
    }
}

/// A resolved store path with its node's storage policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreLocation {
    path: PathBuf,
    durability: Durability,
}
impl StoreLocation {
    /// Root construction belongs to home and chain resolution.
    pub fn from_home(path: &Path, durability: Durability) -> Self {
        Self {
            path: path.to_path_buf(),
            durability,
        }
    }
    pub fn child(&self, path: impl AsRef<Path>) -> Self {
        Self {
            path: self.path.join(path),
            durability: self.durability,
        }
    }
    pub fn durability(&self) -> Durability {
        self.durability
    }
    pub fn as_path(&self) -> &Path {
        &self.path
    }
    pub fn into_path_buf(self) -> PathBuf {
        self.path
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(path: &Path) -> Self {
        Self::from_home(path, Durability::default())
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_durability(mut self, durability: Durability) -> Self {
        self.durability = durability;
        self
    }
}
impl std::ops::Deref for StoreLocation {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.path
    }
}
impl AsRef<Path> for StoreLocation {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

/// Opens `path` for reading without following a final symlink (Unix) or
/// reparse point (Windows). `NotFound` passes through unchanged.
pub fn open_nofollow(path: &Path) -> io::Result<File> {
    imp::open_nofollow(path, false)
}

/// Opens an existing private staging file for bounded upload append without following links.
/// Providers do not serve on Windows, so provider upload staging is Unix-only.
pub fn open_nofollow_rw(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        imp::open_nofollow_rw(path)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Whether `file` is a regular file that only this user can reach.
pub fn is_private(file: &File) -> io::Result<bool> {
    if !file.metadata()?.is_file() {
        return Ok(false);
    }
    imp::is_private(file)
}

/// Check the opened descriptor before handling key or credential bytes. It
/// must be private to this user or, read from `destination`, be a credential
/// systemd passed to this unit (Unix: LoadCredential= under DynamicUser).
pub fn require_secret_file(file: &File, destination: &Path) -> io::Result<()> {
    if is_private(file)? || imp::is_unit_credential(file, destination) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} must be a private file owned by this user (0600 on Unix); use a separate secrets path on storage that enforces permissions (serve --secrets-dir DIR)",
            destination.display()
        ),
    ))
}

pub fn read_secret_file(path: &Path, maximum: usize) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let file = open_regular_file(path)?;
    require_secret_file(&file, path)?;
    regular::read_zeroizing_bounded(file, maximum)
}

/// Makes an existing directory private to this user: mode 0700 on Unix; on
/// Windows an owner-only, protected DACL that files and directories created
/// inside it inherit.
pub fn restrict_directory(path: &Path) -> io::Result<()> {
    imp::restrict_directory(path)
}

/// Opens a directory itself, refusing anything that is not one; a FIFO or
/// device swapped in under the name cannot turn the open into a wait.
/// Symlinks to directories are followed, for operator-managed state paths.
pub fn open_directory(path: &Path) -> io::Result<File> {
    let directory = imp::open_directory(path)?;
    if !directory.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a directory", path.display()),
        ));
    }
    Ok(directory)
}

/// Makes prior changes to `path`'s entries durable. Windows has no directory
/// fsync; there the renamed file's own flush is what survives.
pub fn sync_directory(path: &Path) -> io::Result<()> {
    if cfg!(windows) {
        return Ok(());
    }
    open_directory(path)?.sync_all()
}

/// Creates `path` and any missing ancestors durably: new directories are made
/// 0700 on Unix (so a permissive umask cannot widen them) and synced from leaf
/// to root, followed by the first pre-existing ancestor, so a successful
/// return survives power loss. A non-directory in the way is an error.
/// Returns whether anything was created.
pub fn create_dir_all_durable(path: &Path) -> io::Result<bool> {
    let path = std::path::absolute(path)?;
    let mut missing = Vec::new();
    let mut candidate = path.as_path();
    loop {
        match std::fs::metadata(candidate) {
            Ok(metadata) if metadata.is_dir() => break,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a directory", candidate.display()),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => missing.push(candidate),
            Err(error) => return Err(error),
        }
        candidate = candidate.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} has no existing directory ancestor", path.display()),
            )
        })?;
    }
    imp::create_dir_all(&path)?;
    for directory in &missing {
        sync_directory(directory)?;
    }
    if let Some(existing) = missing.last().and_then(|directory| directory.parent()) {
        sync_directory(existing)?;
    }
    Ok(!missing.is_empty())
}

/// A new temporary file in `directory`, named `{prefix}<random>{suffix}`, that
/// is private from the moment it exists: mode 0600 and never through a link on
/// Unix; an owner-only protected DACL on Windows. Dropping it removes it.
pub fn private_tempfile(directory: &Path, prefix: &str, suffix: &str) -> io::Result<NamedTempFile> {
    tempfile::Builder::new()
        .prefix(prefix)
        .suffix(suffix)
        .make_in(directory, imp::create_private_new)
}

/// Opens the stable advisory-lock file formed by appending `.lock` to `path`.
/// The caller chooses blocking, nonblocking or deadline-based lock acquisition.
/// New lock files are private; existing files must be regular and not symlinks.
pub fn open_lock_beside(path: &Path) -> io::Result<File> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let path = Path::new(&name);
    match imp::create_private_new(path) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            open_regular_file_nofollow_rw(path)
        }
        result => result,
    }
}

/// Atomically replaces `path` with `bytes`, privately and durably: through a
/// private temporary beside it (named `.{file name}.<random>{suffix}`, so a
/// caller can recognise its own debris), flushed before the rename, with the
/// directory entry flushed after it. The temporary is removed on any failure.
pub fn write_atomically(path: &Path, suffix: &str, bytes: &[u8]) -> io::Result<()> {
    Durability::Power.write_atomically(path, suffix, bytes)
}

/// Verify permissions on the empty temporary file before writing a secret.
pub fn write_secret_file(path: &Path, suffix: &str, bytes: &[u8]) -> io::Result<()> {
    Durability::Power.replace(path, suffix, bytes, true)
}

impl Durability {
    pub fn write_atomically(self, path: &Path, suffix: &str, bytes: &[u8]) -> io::Result<()> {
        self.replace(path, suffix, bytes, false)
    }

    /// Atomically publishes `bytes` to `path` only when `path` does not yet exist,
    /// without overwriting a concurrent writer. Returns `true` if this call created `path`.
    pub fn write_if_absent(self, path: &Path, suffix: &str, bytes: &[u8]) -> io::Result<bool> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} has no file name", path.display()),
            )
        })?;
        let mut temporary =
            private_tempfile(parent, &format!(".{}.", name.to_string_lossy()), suffix)?;
        temporary.write_all(bytes)?;
        self.sync_file(temporary.as_file())?;
        let temporary = temporary.into_temp_path();
        match std::fs::hard_link(&temporary, path) {
            Ok(()) => {
                let _ = temporary.close();
                self.sync_directory(parent)?;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let _ = temporary.close();
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    fn replace(self, path: &Path, suffix: &str, bytes: &[u8], secret: bool) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} has no file name", path.display()),
            )
        })?;
        let mut temporary =
            private_tempfile(parent, &format!(".{}.", name.to_string_lossy()), suffix)?;
        if secret {
            require_secret_file(temporary.as_file(), path)?;
        }
        temporary.write_all(bytes)?;
        self.sync_file(temporary.as_file())?;
        // Close first, keeping the TempPath as the guard that removes the file if
        // the rename fails. std's rename, not TempPath::persist: on Windows it
        // uses POSIX semantics and replaces a destination another handle has
        // open, where MoveFileEx reports access denied.
        let temporary = temporary.into_temp_path();
        std::fs::rename(&temporary, path)?;
        let _published = temporary.keep();
        self.sync_directory(parent)
    }
}

#[cfg(test)]
mod tests;
