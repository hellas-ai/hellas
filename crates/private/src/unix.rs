use std::ffi::OsStr;
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

pub(super) fn open_nofollow(path: &Path, writable: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(writable)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

pub(super) fn open_nofollow_rw(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

/// Whether `file`, opened from `path`, is a credential systemd passed to this
/// unit with LoadCredential= or LoadCredentialEncrypted=. systemd writes each
/// one as root:root 0400 into a root:root 0500 directory and grants the unit's
/// user read access with an ACL entry, which `stat` shows as 0440 and 0550. A
/// DynamicUser service can never own such a file, so the owner check in
/// `is_private` refuses it. Accept it only when `path` names an entry directly
/// inside `$CREDENTIALS_DIRECTORY`, that entry is the file that was opened,
/// and both still have that layout: root-owned, and nothing granted to other
/// users or to a group beyond what the ACL mask allows. Any doubt refuses.
pub(super) fn is_unit_credential(file: &File, path: &Path) -> bool {
    unit_credential(
        file,
        path,
        std::env::var_os("CREDENTIALS_DIRECTORY").as_deref(),
    )
}

fn unit_credential(file: &File, path: &Path, directory: Option<&OsStr>) -> bool {
    let Some(directory) = directory.map(Path::new) else {
        return false;
    };
    if !directly_inside(path, directory) {
        return false;
    }
    let (Ok(listed), Ok(entry), Ok(opened)) = (
        std::fs::symlink_metadata(directory),
        std::fs::symlink_metadata(path),
        file.metadata(),
    ) else {
        return false;
    };
    same_file(&entry, &opened) && is_credential_layout(Stat::of(&listed), Stat::of(&opened))
}

/// `path` names an entry of the absolute `directory` itself, not of a
/// subdirectory, of a parent through `..`, or of a relative location.
fn directly_inside(path: &Path, directory: &Path) -> bool {
    directory.is_absolute() && path.parent() == Some(directory) && path.file_name().is_some()
}

/// The directory entry, not followed if it is a symlink, is the opened file.
fn same_file(entry: &Metadata, opened: &Metadata) -> bool {
    (entry.dev(), entry.ino()) == (opened.dev(), opened.ino())
}

/// What a `stat` result says about who may reach a file.
#[derive(Clone, Copy, Debug)]
struct Stat {
    kind: Kind,
    uid: u32,
    gid: u32,
    mode: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Directory,
    File,
    Other,
}

impl Stat {
    fn of(metadata: &Metadata) -> Self {
        let kind = if metadata.is_dir() {
            Kind::Directory
        } else if metadata.is_file() {
            Kind::File
        } else {
            Kind::Other
        };
        Self {
            kind,
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode(),
        }
    }
}

/// systemd's credential layout: a root:root directory nobody else may write
/// or enter, holding a root:root regular file nobody else may write or read.
/// The group bits are the ACL mask over the entry systemd adds for the unit
/// user. The ACL itself is not read: only root can add other entries, and
/// root can read the file anyway.
fn is_credential_layout(directory: Stat, file: Stat) -> bool {
    directory.kind == Kind::Directory
        && directory.uid == 0
        && directory.gid == 0
        && directory.mode & 0o027 == 0
        && file.kind == Kind::File
        && file.uid == 0
        && file.gid == 0
        && file.mode & 0o037 == 0
}

pub(super) fn is_private(file: &File) -> io::Result<bool> {
    let metadata = file.metadata()?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    Ok(metadata.permissions().mode() & 0o077 == 0 && metadata.uid() == euid)
}

pub(super) fn create_private_new(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

pub(super) fn restrict_directory(path: &Path) -> io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

/// Non-blocking, so a FIFO swapped in under the name cannot hang the open.
pub(super) fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(path)
}

pub(super) fn create_dir_all(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

/// Opens the directory itself without following its final symlink and requires
/// ownership by this user. Callers choose whether to restrict or reject its mode.
pub fn open_owned_directory(path: &Path) -> io::Result<File> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    if directory.metadata()?.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "directory belongs to another user",
        ));
    }
    Ok(directory)
}

#[cfg(test)]
mod tests {
    #[test]
    fn owned_directory_refuses_symlinks_and_non_directories() {
        let root = tempfile::tempdir().unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(root.path(), &link).unwrap();
        let file = root.path().join("file");
        std::fs::write(&file, b"data").unwrap();
        assert!(super::open_owned_directory(root.path()).is_ok());
        assert!(super::open_owned_directory(&link).is_err());
        assert!(super::open_owned_directory(&file).is_err());
    }
}
