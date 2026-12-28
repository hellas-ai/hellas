//! SQLite WAL validation for passive operation lookup.
use sqlx::sqlite::{SqliteConnection, SqliteOwnedBuf};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read as _, Seek as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const WAL_HEADER: usize = 32;
const FRAME_HEADER: usize = 24;
const INDEX_HEADER: usize = 48;

// Closing any descriptor on a SQLite -shm inode drops *all* this process's
// POSIX locks on it. Keep one reader until the last local writer has closed.
#[derive(Default)]
struct Readers {
    users: usize,
    file: Option<File>,
}

static INDEXES: Mutex<BTreeMap<PathBuf, Readers>> = Mutex::new(BTreeMap::new());

pub(crate) struct Index(PathBuf);

impl Index {
    pub(crate) fn hold(database: &Path) -> io::Result<Self> {
        let directory = database.parent().unwrap().canonicalize()?;
        let path = directory
            .join(database.file_name().unwrap())
            .with_extension("sqlite-shm");
        let mut indexes = INDEXES.lock().unwrap();
        indexes.entry(path.clone()).or_default().users += 1;
        Ok(Self(path))
    }

    /// Mapped updates need not change mtime. Compare the two actual headers,
    /// leaving the volatile reader marks immediately following them alone.
    /// A crash while SQLite first sizes the index leaves them short.
    pub(crate) fn headers(&self) -> io::Result<Option<Vec<u8>>> {
        let mut indexes = INDEXES.lock().unwrap();
        let reader = if cfg!(unix) {
            &mut indexes.get_mut(&self.0).unwrap().file
        } else {
            &mut None
        };
        #[cfg(unix)]
        if let Some(file) = reader {
            use std::os::unix::fs::MetadataExt as _;
            let held = file.metadata()?;
            if held.nlink() == 0 {
                // The last writer can unlink a generation during a lookup.
                *reader = None;
            } else {
                let named = self.0.symlink_metadata()?;
                if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
            }
        }
        let file = match reader {
            Some(file) => file,
            None => match hellas_private::open_regular_file_nofollow(&self.0) {
                Ok(file) => reader.insert(file),
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            },
        };
        file.rewind()?;
        let mut headers = Vec::with_capacity(2 * INDEX_HEADER);
        file.take(2 * INDEX_HEADER as u64)
            .read_to_end(&mut headers)?;
        Ok(Some(headers))
    }
}

impl Drop for Index {
    fn drop(&mut self) {
        let mut indexes = INDEXES.lock().unwrap();
        let entry = indexes.get_mut(&self.0).unwrap();
        entry.users -= 1;
        if entry.users == 0 {
            indexes.remove(&self.0);
        }
    }
}

pub(crate) struct Wal<'a> {
    frames: &'a [u8],
    page: usize,
    /// Last committed frame, database page count and cumulative checksum.
    committed: Option<(usize, u32, (u32, u32))>,
}

/// The two sizes SQLite leaves before it first maps an index. The caller must
/// prove that the database never held a schema. Any other short index may have
/// recorded a commit.
pub(crate) fn unsized_index(index: Option<&[u8]>) -> bool {
    index.is_some_and(|index| matches!(index.len(), 0 | 3))
}

/// The last complete commit must be exactly the one SQLite published.
pub(crate) fn checked<'a>(
    wal: &'a [u8],
    index: Option<&[u8]>,
) -> Result<Option<Wal<'a>>, &'static str> {
    let log = (!wal.is_empty()).then(|| parse(wal)).transpose()?;
    let Some(index) = index else {
        return Ok(log);
    };
    if wal.is_empty() && unsized_index(Some(index)) {
        return Ok(None);
    }
    let native = |at: usize| u32::from_ne_bytes(index[at..at + 4].try_into().unwrap());
    if index.len() < 2 * INDEX_HEADER
        || index[..INDEX_HEADER] != index[INDEX_HEADER..2 * INDEX_HEADER]
        || checksum(&index[..40], cfg!(target_endian = "big"), (0, 0)) != (native(40), native(44))
    {
        return Err("the log index is damaged");
    }
    let indexed =
        (native(16) != 0).then(|| (native(16) as usize, native(20), (native(24), native(28))));
    if log.as_ref().and_then(|log| log.committed) != indexed {
        return Err("the log and index disagree on the last commit");
    }
    // A writer salts a new log before its first commit reaches the index.
    if indexed.is_some() && wal[16..24] != index[32..40] {
        return Err("the log is not the one its index describes");
    }
    Ok(log)
}

fn parse(wal: &[u8]) -> Result<Wal<'_>, &'static str> {
    if wal.len() < WAL_HEADER {
        return Err("the log is truncated");
    }
    let big = |at: usize| u32::from_be_bytes(wal[at..at + 4].try_into().unwrap());
    let order = big(0) & 1 == 1;
    let mut sum = checksum(&wal[..24], order, (0, 0));
    if big(0) & !1 != 0x377f_0682 || sum != (big(24), big(28)) {
        return Err("the log header is damaged");
    }
    let page = big(8) as usize;
    if !page.is_power_of_two() || !(512..=65536).contains(&page) {
        return Err("invalid log page size");
    }
    // SQLite stops at the first invalid frame and ignores uncommitted tails.
    // A nonzero database page count marks the end of a transaction.
    let frames = wal[WAL_HEADER..].chunks_exact(FRAME_HEADER + page);
    let mut committed = None;
    for (position, frame) in frames.enumerate() {
        let at = WAL_HEADER + position * frame.len();
        sum = checksum(&frame[..8], order, sum);
        sum = checksum(&frame[FRAME_HEADER..], order, sum);
        if big(at) == 0 || frame[8..16] != wal[16..24] || sum != (big(at + 16), big(at + 20)) {
            break;
        }
        if big(at + 4) != 0 {
            committed = Some((position + 1, big(at + 4), sum));
        }
    }
    Ok(Wal {
        frames: &wal[WAL_HEADER..],
        page,
        committed,
    })
}

/// Materialize only the committed pages, without SQLite ever opening the
/// source WAL for writing or creating a shared index. SQLite uses a signed
/// 32-bit allocation limit for its owned database buffer.
pub(crate) async fn apply(
    connection: &mut SqliteConnection,
    log: Option<&Path>,
    index: Option<&[u8]>,
) -> sqlx::Result<()> {
    const MAX: usize = i32::MAX as usize;
    let bytes = match log {
        Some(path) => {
            hellas_private::read_bounded(hellas_private::open_regular_file_nofollow(path)?, MAX)?
        }
        None => Vec::new(),
    };
    let invalid = |detail| io::Error::new(io::ErrorKind::InvalidData, detail);
    let Some(wal) = checked(&bytes, index).map_err(invalid)? else {
        return Ok(());
    };
    let Some((count, pages, _)) = wal.committed else {
        return Ok(());
    };
    // Read the base through SQLite. Closing a separate file descriptor would
    // release other connections' process-wide POSIX locks on the same inode.
    let mut image = connection.serialize(None).await?;
    let size = (pages as usize)
        .checked_mul(wal.page)
        .filter(|&n| n <= MAX && n <= image.len().saturating_add(wal.frames.len()))
        .ok_or_else(|| invalid("invalid database size in log"))?;
    if image.len() != size {
        let mut resized = SqliteOwnedBuf::try_from(vec![0; size].as_slice())?;
        let keep = size.min(image.len());
        resized[..keep].copy_from_slice(&image[..keep]);
        image = resized;
    }
    for frame in wal.frames.chunks_exact(FRAME_HEADER + wal.page).take(count) {
        let number = u32::from_be_bytes(frame[..4].try_into().unwrap());
        if number <= pages {
            let end = number as usize * wal.page;
            image[end - wal.page..end].copy_from_slice(&frame[FRAME_HEADER..]);
        }
    }
    // sqlite3_deserialize requires a standalone database (no WAL sidecar).
    image[18..20].fill(1);
    connection.deserialize(None, image, true).await
}

/// SQLite's WAL checksum over 32-bit words in the log's own byte order.
fn checksum(bytes: &[u8], big_endian: bool, (mut a, mut b): (u32, u32)) -> (u32, u32) {
    let word = |bytes: &[u8]| {
        let bytes = bytes.try_into().unwrap();
        if big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    };
    for pair in bytes.as_chunks::<8>().0 {
        a = a.wrapping_add(word(&pair[..4])).wrapping_add(b);
        b = b.wrapping_add(word(&pair[4..])).wrapping_add(a);
    }
    (a, b)
}
