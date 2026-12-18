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
    use super::{Kind, Stat, directly_inside, is_credential_layout, same_file, unit_credential};
    use std::ffi::OsStr;
    use std::path::Path;

    const DYNAMIC_USER: u32 = 61_234;

    fn directory(uid: u32, gid: u32, permissions: u32) -> Stat {
        Stat {
            kind: Kind::Directory,
            uid,
            gid,
            mode: permissions,
        }
    }

    fn file(uid: u32, gid: u32, permissions: u32) -> Stat {
        Stat {
            kind: Kind::File,
            uid,
            gid,
            mode: permissions,
        }
    }

    #[test]
    fn systemd_credential_layout_is_accepted() {
        // What stat shows for /run/credentials/UNIT and a credential in it:
        // 0500 and 0400 plus an ACL entry for the unit user, masked r-x / r--.
        assert!(is_credential_layout(
            directory(0, 0, 0o550),
            file(0, 0, 0o440)
        ));
        // The same layout without ACLs.
        assert!(is_credential_layout(
            directory(0, 0, 0o500),
            file(0, 0, 0o400)
        ));
    }

    #[test]
    fn a_credential_reachable_by_others_is_refused() {
        let systemd = directory(0, 0, 0o550);
        for permissions in [0o460, 0o450, 0o444, 0o442, 0o441, 0o404] {
            assert!(
                !is_credential_layout(systemd, file(0, 0, permissions)),
                "{permissions:o}"
            );
        }
        let credential = file(0, 0, 0o440);
        for permissions in [0o570, 0o551, 0o554, 0o555, 0o777] {
            assert!(
                !is_credential_layout(directory(0, 0, permissions), credential),
                "{permissions:o}"
            );
        }
    }

    #[test]
    fn a_credential_not_owned_by_root_is_refused() {
        let systemd = directory(0, 0, 0o550);
        let credential = file(0, 0, 0o440);
        assert!(!is_credential_layout(systemd, file(DYNAMIC_USER, 0, 0o440)));
        assert!(!is_credential_layout(
            directory(DYNAMIC_USER, 0, 0o550),
            credential
        ));
        // A root-owned file shared with a group, as /etc/ssl/private keys are.
        assert!(!is_credential_layout(systemd, file(0, 101, 0o440)));
        assert!(!is_credential_layout(directory(0, 101, 0o550), credential));
    }

    #[test]
    fn only_a_regular_file_in_a_directory_is_a_credential() {
        let credential = file(0, 0, 0o440);
        let systemd = directory(0, 0, 0o550);
        assert!(!is_credential_layout(credential, credential));
        assert!(!is_credential_layout(systemd, systemd));
    }

    #[test]
    fn a_credential_is_an_entry_of_the_directory_itself() {
        let systemd = Path::new("/run/credentials/hellas.service");
        assert!(directly_inside(
            Path::new("/run/credentials/hellas.service/owner-passkey"),
            systemd
        ));
        // `%d` and `credential:NAME` both join the name to the exact variable.
        assert!(directly_inside(
            &Path::new("/run/credentials/hellas.service/").join("identity"),
            systemd
        ));
        for outside in [
            "/run/credentials/other.service/owner-passkey",
            "/run/credentials/hellas.service/nested/owner-passkey",
            "/run/credentials/hellas.service/../other.service/owner-passkey",
            "/run/credentials/hellas.service/..",
            "/run/credentials/hellas.service",
            "/run/credentials/owner-passkey",
            "owner-passkey",
        ] {
            assert!(!directly_inside(Path::new(outside), systemd), "{outside}");
        }
        assert!(!directly_inside(
            Path::new("credentials/owner-passkey"),
            Path::new("credentials")
        ));
    }

    #[test]
    fn a_link_in_the_directory_is_not_the_file_it_names() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target");
        std::fs::write(&target, b"secret").unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let opened = std::fs::File::open(&link).unwrap().metadata().unwrap();
        assert!(same_file(
            &std::fs::symlink_metadata(&target).unwrap(),
            &opened
        ));
        assert!(!same_file(
            &std::fs::symlink_metadata(&link).unwrap(),
            &opened
        ));
    }

    #[test]
    fn without_credentials_directory_nothing_is_a_credential() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("owner-passkey");
        std::fs::write(&path, b"secret").unwrap();
        let opened = std::fs::File::open(&path).unwrap();
        assert!(!unit_credential(&opened, &path, None));
        // A directory this user owns is not systemd's, whatever its mode.
        assert!(!unit_credential(
            &opened,
            &path,
            Some(root.path().as_os_str())
        ));
        assert!(!unit_credential(&opened, &path, Some(OsStr::new(""))));
    }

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
