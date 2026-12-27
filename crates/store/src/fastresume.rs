//! Remembering that a file has already been hashed.
//!
//! Identifying a large file costs a full read of it. Repeating that work
//! on every scan makes routine indexing expensive and turns large cache
//! trees into a denial-of-service surface, so the result has to be
//! remembered.
//!
//! Named after libtorrent's fastresume data, which is the same idea and
//! the same hazard: after a hash-check a client records what it learned
//! about each file so a restart need not re-verify, and validates that
//! record against the file's size and mtime before trusting it. Every
//! such client also offers "force recheck", because the record can be
//! wrong.
//!
//! # Why this one has to be stricter than a torrent client's
//!
//! A stale entry in a torrent client means a corrupt download. A stale
//! entry here makes the index claim that content still occupies a path
//! whose bytes have changed. So the key carries more than libtorrent's
//! `(size, mtime)`:
//!
//! - `dev` + `ino` — in the HuggingFace layout a content change *is* an
//!   inode change, because the client writes a new blob and re-points
//!   the snapshot symlink. Weak to inode reuse on its own.
//! - `size` — catches truncation and extension.
//! - `mtime_ns` — catches ordinary edits. Defeated by `utimensat`
//!   backdating, and by coarse filesystem resolution within one second.
//! - `ctime_ns` — cannot be set backwards from userspace, which is what
//!   closes the two holes above.
//!
//! Any disagreement discards the entry. There is no partial trust.
//!
//! # Windows
//!
//! Stable `std` exposes no inode (volume serial + file index are behind the
//! unstable `windows_by_handle`), and NTFS's ChangeTime -- the obvious
//! stand-in for `ctime` -- *can* be set from userspace through
//! `SetFileInformationByHandle(FileBasicInfo)`, so it would not close the
//! backdating hole `ctime` closes here. Rather than trust a weaker key,
//! Windows remembers nothing: [`Records`] stays empty and every scan
//! re-hashes, and the store proves an indexed file still holds its content
//! by hashing it rather than by comparing identities. [`FileIdentity`]
//! still exists there, built from size, last-write and creation time, for
//! the before/after check around a read, which Windows backs with a share
//! mode that denies writers for the duration (see `open_regular_file`).
//!
//! # Persistence
//!
//! Records survive restarts via [`Records::load`] and [`Records::save`].
//! Re-hashing a large cache every boot would make routine starts expensive.
//! The file format carries a magic and a version, and anything
//! it does not recognise is discarded rather than guessed at — a
//! misparsed record is a wrong content id, which is the one failure
//! this module exists to prevent. A SHA-256 trailer catches a damaged file.
//! It detects accidents, not tampering, and nothing deletes a file because
//! a record disagrees with it: only re-hashing the bytes can decide that.
//!
//! Version 1 had no trailer, so its hashes are never reused. Files it had
//! indexed are hashed again, even where an index is required. Until each
//! legacy file is hashed, its identity is carried forward in version 2 as an
//! explicitly unverified pending record (no digest or chunk list) under the
//! new checksum, so partial indexing does not drop migration eligibility for
//! the remaining files.
//!
//! Persisted records are trusted user-private state: loading requires an
//! owner-only regular file, no final symlink, and a user-owned parent
//! directory that other users cannot write. As with other state paths,
//! the parent and its ancestors must remain stable and trusted. Loaded
//! records are still checked against the live content file's identity.
//! An index outside this boundary is ignored and its files are re-hashed.

use std::collections::{HashMap, HashSet};
use std::fs::Metadata;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::Indexed;
use hellas_xet::{Chunk, XetHash};
use sha2::Digest as _;

/// What a file must still look like for its recorded hash to be reused.
///
/// Every field is a way the file could have changed underneath us. They
/// are checked together; there is no most-significant one.
///
/// Public because it is the one definition of "the same file" this
/// workspace has. Anything else that remembers work done on a file must
/// ask the same question this asks; a second implementation would be a
/// second answer.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FileIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
}

impl FileIdentity {
    /// Whether this platform's identity is strong enough to key remembered
    /// work (see the module docs); where it is not, [`Records`] stays empty.
    pub const REMEMBERS: bool = cfg!(unix);

    /// This file's identity, as `stat` describes it.
    #[cfg(unix)]
    #[must_use]
    pub fn of(metadata: &Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            size: metadata.size(),
            mtime_ns: i128::from(metadata.mtime()) * 1_000_000_000
                + i128::from(metadata.mtime_nsec()),
            ctime_ns: i128::from(metadata.ctime()) * 1_000_000_000
                + i128::from(metadata.ctime_nsec()),
        }
    }

    /// This file's identity as far as stable `std` can describe it on
    /// Windows: no file id, and creation time where `ctime` would be. Good
    /// for comparing one file against itself across a read; never used as
    /// a [`Records`] key (`REMEMBERS` is false).
    #[cfg(windows)]
    #[must_use]
    pub fn of(metadata: &Metadata) -> Self {
        use std::os::windows::fs::MetadataExt as _;

        // FILETIMEs count 100 ns intervals.
        Self {
            dev: 0,
            ino: 0,
            size: metadata.file_size(),
            mtime_ns: i128::from(metadata.last_write_time()) * 100,
            ctime_ns: i128::from(metadata.creation_time()) * 100,
        }
    }
}

#[derive(Debug, Default)]
struct State {
    entries: HashMap<FileIdentity, Indexed>,
    /// Files a version 1 index had recorded that have not yet been re-hashed;
    /// they may be hashed once even under [`crate::content::IndexMode::Require`].
    /// Only identities are kept here — never legacy digests or chunks.
    outdated: HashSet<FileIdentity>,
    /// Legacy identities that were re-hashed and verified in this process;
    /// prioritized ahead of unrelated entries during bounded saves so a tight
    /// cap cannot evict a migrated lower file.
    migrated: HashSet<FileIdentity>,
}

/// Verified identities belong to one store. Explicit rechecks forget only
/// the descriptor identity being indexed, preserving unrelated records.
#[derive(Debug, Default)]
pub struct Records {
    state: Mutex<State>,
}

/// Walk regular lower files without following nested symlinks; an explicitly
/// supplied symlinked root is followed, as it is for daemon lower scans.
pub fn walk_lower(
    paths: &[PathBuf],
    mut visit: impl FnMut(&Path) -> crate::content::Result<()>,
) -> crate::content::Result<()> {
    let mut pending = paths.to_vec();
    while let Some(path) = pending.pop() {
        if is_cache_debris(&path) {
            continue;
        }
        let metadata = std::fs::metadata(&path)?;
        if metadata.is_file() {
            visit(&path)?;
        } else if metadata.is_dir() {
            for entry in std::fs::read_dir(path)? {
                let entry = entry?;
                let kind = entry.file_type()?;
                let path = entry.path();
                if is_cache_debris(&path) {
                    continue;
                }
                if kind.is_dir() {
                    pending.push(path);
                } else if kind.is_file() {
                    visit(&path)?;
                }
            }
        } else {
            return Err(crate::content::Error::Invalid(
                "lower root is not an ordinary file or directory",
            ));
        }
    }
    Ok(())
}

impl Records {
    /// Explicit owner indexing for lower files. Uses the same verified identity
    /// and bounded hashing path as the DiskStore scanner.
    pub fn index_file(
        &self,
        path: &Path,
        ram: &crate::content::Reservations,
        recheck: bool,
    ) -> crate::content::Result<Indexed> {
        self.index_entry(path, crate::content::IndexMode::Resume, ram, recheck)
            .map(|(indexed, _)| indexed)
    }
    pub(crate) fn index_entry(
        &self,
        path: &Path,
        mode: crate::content::IndexMode,
        ram: &crate::content::Reservations,
        recheck: bool,
    ) -> crate::content::Result<(Indexed, crate::Entry)> {
        use crate::{
            Entry,
            content::{Error, IndexMode},
        };
        if is_cache_debris(path) {
            return Err(Error::Invalid("cache debris is not lower content"));
        }
        let mut file = crate::open_regular_file(path)?;
        let metadata = file.metadata()?;
        let identity = FileIdentity::of(&metadata);
        if recheck {
            self.forget_verified(identity);
        }
        let indexed = match self.get(&metadata) {
            Some(indexed) => indexed,
            None if matches!(mode, IndexMode::Require) && !self.outdated(identity) => {
                return Err(Error::Invalid("lower file requires an index record"));
            }
            None => {
                let _scratch = ram.reserve(crate::STREAM_BUFFER as u64)?;
                crate::hash_exact_length(&mut file, metadata.len())?
                    .ok_or(Error::Invalid("file changed during indexing"))?
            }
        };
        crate::still_the_file_that_was_read(path, identity, &file)
            .map_err(|_| Error::Invalid("file replaced during indexing"))?;
        self.put(&metadata, &indexed);
        Ok((
            indexed.clone(),
            Entry {
                path: path.to_owned(),
                identity,
                chunks: indexed.chunks,
            },
        ))
    }

    /// What indexing this file produced last time, if it still looks
    /// exactly the same.
    ///
    /// Keyed on identity rather than path, so one blob reached through
    /// two revisions' snapshot symlinks is hashed once.
    ///
    /// A record that contradicts the file's length is not reused.
    #[must_use]
    pub fn get(&self, metadata: &Metadata) -> Option<Indexed> {
        if !FileIdentity::REMEMBERS {
            return None;
        }
        let identity = FileIdentity::of(metadata);
        self.state
            .lock()
            .ok()
            .and_then(|state| state.entries.get(&identity).cloned())
            .filter(|indexed| {
                indexed.len == metadata.len()
                    && indexed
                        .chunks
                        .iter()
                        .try_fold(0_u64, |sum, chunk| sum.checked_add(chunk.data_len))
                        == Some(indexed.len)
            })
    }

    fn outdated(&self, identity: FileIdentity) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| state.outdated.contains(&identity))
    }

    /// Records what indexing this file produced.
    ///
    /// The chunk list is stored, not just the id: re-deriving the id
    /// costs a full read, and the chunk list is what a later partial
    /// fetch needs to be verifiable.
    pub(crate) fn put(&self, metadata: &Metadata, indexed: &Indexed) {
        if !FileIdentity::REMEMBERS {
            return;
        }
        let identity = FileIdentity::of(metadata);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.outdated.remove(&identity) {
            state.migrated.insert(identity);
        }
        state.entries.insert(identity, indexed.clone());
    }

    fn forget_verified(&self, identity: FileIdentity) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.entries.remove(&identity);
    }

    pub(crate) fn forget(&self, identity: FileIdentity) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.entries.remove(&identity);
        state.outdated.remove(&identity);
        state.migrated.remove(&identity);
    }
}

/// Magic at the head of a fastresume file. Present so a truncated or
/// unrelated file is refused rather than read as records.
const MAGIC: &[u8; 8] = b"HELLASFR";
/// Bumped whenever the record layout changes. Old files are discarded,
/// never reinterpreted.
const FORMAT_VERSION: u32 = 2;
/// The same layout without the trailing checksum.
const UNCHECKED_VERSION: u32 = 1;
/// Maximum persisted cache file accepted or produced. A 1 GiB ceiling keeps
/// very large multi-terabyte content indexes practical while preventing an
/// untrusted or corrupt index from driving an unbounded allocation.
const MAX_FASTRESUME_INDEX_BYTES: usize = 1024 * 1024 * 1024;
/// A persisted index is a cache, so excess entries may be re-hashed instead of
/// allowing an attacker-controlled record count to size an unbounded table.
const MAX_FASTRESUME_RECORDS: usize = 1_000_000;
const FASTRESUME_HEADER_BYTES: usize = 8 + 4 + 8;
const FASTRESUME_IDENTITY_BYTES: usize = 8 + 8 + 8 + 16 + 16;
const FASTRESUME_RECORD_FIXED_BYTES: usize = FASTRESUME_IDENTITY_BYTES + 32 + 8 + 8;
const FASTRESUME_CHUNK_BYTES: usize = 32 + 8;
const FASTRESUME_PENDING_COUNT_BYTES: usize = 8;
/// SHA-256 of every byte before it.
const FASTRESUME_CHECKSUM_BYTES: usize = 32;

/// Writes a bounded subset of remembered records to `path`, atomically.
///
/// Written and synced through a uniquely-created sibling before an atomic
/// rename and parent-directory sync. A crash midway therefore leaves the
/// previous file intact rather than a half-written one that would parse into
/// wrong ids. Missing parent components are created owner-only and every new
/// directory edge is synced before publication. Path-based publication still
/// assumes the parent and its ancestors remain stable and trusted while this
/// operation runs.
///
/// # Errors
///
/// Returns the underlying I/O error if the file cannot be written or
/// renamed.
impl Records {
    #[allow(clippy::missing_errors_doc, reason = "documented on the item above")]
    pub fn save(&self, path: &Path) -> std::io::Result<usize> {
        self.save_with_limits(path, MAX_FASTRESUME_RECORDS, MAX_FASTRESUME_INDEX_BYTES)
    }

    fn save_with_limits(
        &self,
        path: &Path,
        max_records: usize,
        max_bytes: usize,
    ) -> std::io::Result<usize> {
        let state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => return Ok(0),
        };
        let mut pending: Vec<FileIdentity> = state
            .outdated
            .iter()
            .copied()
            .filter(|id| !state.entries.contains_key(id))
            .collect();
        let (migrated, other): (Vec<_>, Vec<_>) = state
            .entries
            .iter()
            .partition(|(id, _)| state.migrated.contains(id));
        let total_migration = pending
            .len()
            .checked_add(migrated.len())
            .filter(|&n| n <= max_records)
            .ok_or_else(|| invalid_data("pending fastresume identities exceed record limit"))?;
        let min_tail = tail_bytes(total_migration)
            .filter(|&t| {
                max_bytes
                    .checked_sub(t)
                    .is_some_and(|h| h >= FASTRESUME_HEADER_BYTES)
            })
            .ok_or_else(|| invalid_data("pending fastresume identities exceed byte limit"))?;

        let capacity = state
            .entries
            .len()
            .min(max_records)
            .saturating_mul(128)
            .saturating_add(FASTRESUME_HEADER_BYTES + min_tail)
            .min(max_bytes);
        let mut out = Vec::with_capacity(capacity);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&0_u64.to_le_bytes());
        let mut saved = 0_usize;

        // Write migrated legacy entries first; under a tight byte cap that
        // cannot fit a migrated record alongside remaining pending identities,
        // keep its identity in pending so Require mode still succeeds.
        let mut remaining_migrated = migrated.len();
        for (&identity, indexed) in migrated {
            remaining_migrated -= 1;
            let limit = max_bytes
                - tail_bytes(pending.len() + remaining_migrated)
                    .expect("reserved count <= total_migration");
            if verified_record_bytes(indexed)
                .and_then(|n| out.len().checked_add(n))
                .is_some_and(|end| end <= limit)
            {
                write_verified(&mut out, identity, indexed);
                saved += 1;
            } else {
                pending.push(identity);
            }
        }
        let verified_limit = max_records - pending.len();
        let verified_end = max_bytes - tail_bytes(pending.len()).expect("pending <= total");
        for (&identity, indexed) in other {
            if saved == verified_limit {
                break;
            }
            if verified_record_bytes(indexed)
                .and_then(|n| out.len().checked_add(n))
                .is_some_and(|end| end <= verified_end)
            {
                write_verified(&mut out, identity, indexed);
                saved += 1;
            }
        }
        out[12..FASTRESUME_HEADER_BYTES]
            .copy_from_slice(&u64::try_from(saved).unwrap_or(u64::MAX).to_le_bytes());
        out.extend_from_slice(
            &u64::try_from(pending.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        for identity in pending {
            write_identity(&mut out, identity);
        }
        drop(state);
        out.extend_from_slice(&sha2::Sha256::digest(&out));

        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        create_durable_parent(parent)?;
        hellas_private::write_atomically(path, ".fastresume.tmp", &out)?;
        Ok(saved)
    }
}

fn invalid_data(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

fn tail_bytes(pending: usize) -> Option<usize> {
    pending
        .checked_mul(FASTRESUME_IDENTITY_BYTES)?
        .checked_add(FASTRESUME_PENDING_COUNT_BYTES)?
        .checked_add(FASTRESUME_CHECKSUM_BYTES)
}

fn verified_record_bytes(indexed: &Indexed) -> Option<usize> {
    indexed
        .chunks
        .len()
        .checked_mul(FASTRESUME_CHUNK_BYTES)?
        .checked_add(FASTRESUME_RECORD_FIXED_BYTES)
}

fn write_verified(out: &mut Vec<u8>, identity: FileIdentity, indexed: &Indexed) {
    write_identity(out, identity);
    out.extend_from_slice(indexed.id.as_bytes());
    out.extend_from_slice(&indexed.len.to_le_bytes());
    out.extend_from_slice(&(indexed.chunks.len() as u64).to_le_bytes());
    for chunk in &indexed.chunks {
        out.extend_from_slice(chunk.hash.as_bytes());
        out.extend_from_slice(&chunk.data_len.to_le_bytes());
    }
}

fn write_identity(out: &mut Vec<u8>, identity: FileIdentity) {
    out.extend_from_slice(&identity.dev.to_le_bytes());
    out.extend_from_slice(&identity.ino.to_le_bytes());
    out.extend_from_slice(&identity.size.to_le_bytes());
    out.extend_from_slice(&identity.mtime_ns.to_le_bytes());
    out.extend_from_slice(&identity.ctime_ns.to_le_bytes());
}

/// Create any missing index-parent components and durably link every new
/// directory into its parent before the index itself is published.
fn create_durable_parent(path: &Path) -> std::io::Result<()> {
    // Checked on every platform before anything is created.
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} contains a parent-directory component", path.display()),
        ));
    }
    hellas_private::create_dir_all_durable(path)?;
    Ok(())
}

/// Reads records from `path` into memory, returning how many were
/// adopted.
///
/// A file that is missing, truncated, damaged, of another version, or
/// otherwise unreadable yields zero — never an error and never a partial parse.
/// The cost of ignoring a cache is a re-hash; the cost of misreading one
/// is a wrong content id.
impl Records {
    /// Reads user-private records from `path`, returning how many were parsed.
    /// Non-private files, final symlinks, and untrusted parents yield zero.
    #[must_use]
    pub fn load(&self, path: &Path) -> usize {
        if !FileIdentity::REMEMBERS {
            return 0;
        }
        #[cfg(unix)]
        {
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let Ok(directory) = hellas_private::unix::open_owned_directory(parent) else {
                return 0;
            };
            let Ok(metadata) = directory.metadata() else {
                return 0;
            };
            // A private file can be replaced through a writable parent.
            if metadata.mode() & 0o022 != 0 {
                return 0;
            }
        }
        let Ok(file) = hellas_private::open_regular_file_nofollow(path) else {
            return 0;
        };
        let Ok(metadata) = file.metadata() else {
            return 0;
        };
        let Ok(length) = usize::try_from(metadata.len()) else {
            return 0;
        };
        if length > MAX_FASTRESUME_INDEX_BYTES {
            return 0;
        }
        // Bound allocation to this descriptor's size, not the 1 GiB ceiling;
        // growth during the read is rejected by the shared private reader.
        let Ok(bytes) = hellas_private::read_private_bounded(file, length) else {
            return 0;
        };
        let Some(parsed) = parse(&bytes) else {
            return 0;
        };
        let count = parsed.verified.len();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // While pending legacy identities remain, keep loaded verified
        // identities protected across subsequent bounded saves so an already
        // migrated file cannot be dropped before migration finishes.
        let migrating = !parsed.pending.is_empty();
        for (identity, indexed) in parsed.verified {
            if state.outdated.remove(&identity) || migrating {
                state.migrated.insert(identity);
            }
            state.entries.entry(identity).or_insert(indexed);
        }
        for identity in parsed.pending {
            if !state.entries.contains_key(&identity) {
                state.outdated.insert(identity);
            }
        }
        count
    }
}

struct Parsed {
    verified: Vec<(FileIdentity, Indexed)>,
    pending: Vec<FileIdentity>,
}

fn parse(bytes: &[u8]) -> Option<Parsed> {
    let version = u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?);
    let bytes = match version {
        UNCHECKED_VERSION => bytes,
        FORMAT_VERSION => {
            let (body, checksum) = bytes.split_last_chunk::<FASTRESUME_CHECKSUM_BYTES>()?;
            (sha2::Sha256::digest(body).as_slice() == checksum).then_some(body)?
        }
        _ => return None,
    };
    let mut at = 0;
    let take = |at: &mut usize, n: usize| -> Option<&[u8]> {
        let slice = bytes.get(*at..at.checked_add(n)?)?;
        *at += n;
        Some(slice)
    };
    let take_u64 = |at: &mut usize| Some(u64::from_le_bytes(take(at, 8)?.try_into().ok()?));
    let take_i128 = |at: &mut usize| Some(i128::from_le_bytes(take(at, 16)?.try_into().ok()?));
    let take_usize = |at: &mut usize| usize::try_from(take_u64(at)?).ok();
    let take_id = |at: &mut usize| {
        Some(FileIdentity {
            dev: take_u64(at)?,
            ino: take_u64(at)?,
            size: take_u64(at)?,
            mtime_ns: take_i128(at)?,
            ctime_ns: take_i128(at)?,
        })
    };
    if take(&mut at, 8)? != MAGIC {
        return None;
    }
    take(&mut at, 4)?;
    let count = take_usize(&mut at)?;
    if count > MAX_FASTRESUME_RECORDS {
        return None;
    }
    if version == UNCHECKED_VERSION {
        let mut pending = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let identity = take_id(&mut at)?;
            take(&mut at, 40)?; // validate framing while discarding untrusted v1 digest/len
            let chunks = take_usize(&mut at)?.checked_mul(FASTRESUME_CHUNK_BYTES)?;
            take(&mut at, chunks)?;
            pending.push(identity);
        }
        return (at == bytes.len()).then_some(Parsed {
            verified: Vec::new(),
            pending,
        });
    }
    let mut verified = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let identity = take_id(&mut at)?;
        let id = XetHash::from_bytes(take(&mut at, 32)?.try_into().ok()?);
        let len = take_u64(&mut at)?;
        let chunk_count = take_usize(&mut at)?;
        let mut chunks = Vec::with_capacity(chunk_count.min(1 << 20));
        for _ in 0..chunk_count {
            let hash = XetHash::from_bytes(take(&mut at, 32)?.try_into().ok()?);
            chunks.push(Chunk::new(hash, take_u64(&mut at)?));
        }
        verified.push((identity, Indexed { id, chunks, len }));
    }
    let pending = if at == bytes.len() {
        // Pre-pending checksummed v2 files end immediately after verified records.
        Vec::new()
    } else {
        let pending_count = take_usize(&mut at)?;
        if count
            .checked_add(pending_count)
            .is_none_or(|total| total > MAX_FASTRESUME_RECORDS)
            || pending_count.checked_mul(FASTRESUME_IDENTITY_BYTES) != bytes.len().checked_sub(at)
        {
            return None;
        }
        (0..pending_count)
            .map(|_| take_id(&mut at))
            .collect::<Option<Vec<_>>>()?
    };
    (at == bytes.len()).then_some(Parsed { verified, pending })
}

/// True when `path` cannot be content: HuggingFace caches carry lock
/// files, partial downloads and negative-cache markers alongside real
/// blobs, and none of them are complete content.
///
/// An explicitly named file is still checked. This helper also keeps the
/// filtering rule in one place for callers that index a cache directory
/// wholesale.
#[must_use]
pub fn is_cache_debris(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return true;
    };
    // `hf-hub` writes `<etag>.lock` INSIDE blobs/; Python writes
    // `.incomplete` files whose embedded etag is a goal, not a fact.
    name.ends_with(".lock")
        || name.ends_with(".incomplete")
        || path
            .components()
            .any(|component| component.as_os_str() == ".no_exist")
}

#[cfg(test)]
mod tests;
