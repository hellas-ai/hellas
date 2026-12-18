use catena_lang::{
    codegen::GpuDialect,
    runtime::{MemOwn, MemRef},
};
use hellas_rpc::ContentRef;
use hellas_store::content::VerifiedReader;
use std::{collections::BTreeMap, io::Read, sync::Arc};
use tokio::sync::Mutex;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// One continuous region of a verified file in a packed GPU allocation.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Span {
    start: u64,
    end: u64,
    device: u64,
}
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Layout {
    spans: Vec<Span>,
    bytes: u64,
}
impl Layout {
    fn new(object: ContentRef, mut ranges: Vec<(u64, u64)>) -> Result<Self> {
        ranges.sort_unstable();
        let mut spans: Vec<Span> = Vec::new();
        for (start, len) in ranges {
            let end = start
                .checked_add(len)
                .filter(|&end| end <= object.bytes())
                .ok_or("asset view exceeds object")?;
            if len == 0 {
                continue;
            }
            if let Some(last) = spans.last_mut()
                && start <= last.end
            {
                last.end = last.end.max(end);
            } else {
                spans.push(Span {
                    start,
                    end,
                    device: 0,
                });
            }
        }
        let mut bytes = 0u64;
        for span in &mut spans {
            // Keep the original address alignment of all subviews, including overlapping tensors.
            let padding = span.start.wrapping_sub(bytes) % 256;
            span.device = bytes.checked_add(padding).ok_or("asset layout overflow")?;
            bytes = span
                .device
                .checked_add(span.end - span.start)
                .ok_or("asset layout overflow")?;
        }
        let bytes = bytes
            .max(1)
            .checked_next_multiple_of(2)
            .ok_or("asset layout overflow")?;
        Ok(Self { spans, bytes })
    }
}

pub struct Resident {
    memory: MemOwn,
    layout: Layout,
    object: ContentRef,
}
// Device allocations are process-wide device addresses. The owner never moves
// its allocation out, all public access borrows it, and Arc pins outlive IPC calls.
unsafe impl Send for Resident {}
unsafe impl Sync for Resident {}
impl Resident {
    pub(super) fn object(&self) -> ContentRef {
        self.object
    }

    pub fn view(&self, offset: u64, bytes: u64) -> Result<MemRef<'_>> {
        if offset
            .checked_add(bytes)
            .is_none_or(|end| end > self.object.bytes())
        {
            return Err("asset view exceeds object".into());
        }
        let device = if bytes == 0 {
            0
        } else {
            let index = self.layout.spans.partition_point(|span| span.end <= offset);
            let span = self
                .layout
                .spans
                .get(index)
                .filter(|span| {
                    span.start <= offset
                        && offset.checked_add(bytes).is_some_and(|end| end <= span.end)
                })
                .ok_or("asset view outside resident ranges")?;
            span.device + (offset - span.start)
        };
        let offset = usize::try_from(device)?;
        // The Arc pin owns this whole allocation, including every tensor view.
        Ok(unsafe {
            MemRef::from_raw_parts(
                self.memory.as_ptr().cast::<u8>().add(offset).cast(),
                bytes,
                self.memory.dialect(),
                self,
            )
        })
    }
    pub fn memory(&self) -> &MemOwn {
        &self.memory
    }
}

/// An immutable sequence of GPU buffers, owned together by one setup result.
pub(crate) struct PreparedBuffers(pub(super) Vec<MemOwn>);
// As with Resident, the allocations remain owned by this Arc and only MemRefs
// are passed to the worker.
unsafe impl Send for PreparedBuffers {}
unsafe impl Sync for PreparedBuffers {}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct SetupKey {
    pub manifest: hellas_rpc::ContentId,
    pub entry: String,
    pub ranges: Vec<(ContentRef, u64, u64)>,
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
enum CacheKey {
    Asset(ContentRef, Layout),
    Setup(SetupKey),
}

enum Allocation {
    Asset(Arc<Resident>),
    Setup(Arc<PreparedBuffers>),
}

impl Allocation {
    fn available(&self) -> bool {
        match self {
            Self::Asset(owner) => Arc::strong_count(owner) == 1,
            Self::Setup(owner) => Arc::strong_count(owner) == 1,
        }
    }
}

struct Cached {
    allocation: Allocation,
    bytes: u64,
    accessed: u64,
}

struct State {
    entries: BTreeMap<CacheKey, Cached>,
    used: u64,
    clock: u64,
}

impl State {
    fn get(&mut self, key: &CacheKey) -> Option<&Allocation> {
        self.clock += 1;
        let cached = self.entries.get_mut(key)?;
        cached.accessed = self.clock;
        Some(&cached.allocation)
    }
    fn make_room(&mut self, bytes: u64, capacity: u64) -> Result<()> {
        if bytes > capacity {
            return Err("asset exceeds resident capacity".into());
        }
        while self.used > capacity - bytes {
            let victim = self
                .entries
                .iter()
                .filter(|(_, entry)| entry.allocation.available())
                .min_by_key(|(_, entry)| entry.accessed)
                .map(|(key, _)| key.clone())
                .ok_or("resident capacity pinned by running jobs")?;
            let evicted = self.entries.remove(&victim).unwrap().bytes;
            self.used -= evicted;
            tracing::info!(evicted, used = self.used, capacity, needed = bytes, "resident cache evicted an entry");
        }
        Ok(())
    }
    fn insert(&mut self, key: CacheKey, allocation: Allocation, bytes: u64) {
        self.used += bytes;
        self.entries.insert(
            key,
            Cached {
                allocation,
                bytes,
                accessed: self.clock,
            },
        );
    }
}
pub struct Assets {
    state: Mutex<State>,
    capacity: u64,
    dialect: GpuDialect,
}
impl Assets {
    pub fn new(capacity: u64, dialect: GpuDialect) -> Self {
        Self {
            state: Mutex::new(State {
                entries: BTreeMap::new(),
                used: 0,
                clock: 0,
            }),
            capacity,
            dialect,
        }
    }
    pub fn pin(&self, reader: VerifiedReader, object: ContentRef) -> Result<Arc<Resident>> {
        self.pin_for_job(
            reader,
            object,
            vec![(0, object.bytes())],
            &super::Cancellation::default(),
        )
    }
    pub(crate) fn pin_for_job(
        &self,
        reader: VerifiedReader,
        object: ContentRef,
        ranges: Vec<(u64, u64)>,
        cancel: &super::Cancellation,
    ) -> Result<Arc<Resident>> {
        let mut state = cancel.block_on(self.state.lock())?;
        let layout = Layout::new(object, ranges)?;
        let key = CacheKey::Asset(object, layout.clone());
        if let Some(Allocation::Asset(resident)) = state.get(&key) {
            tracing::info!(object = ?object.id(), bytes = layout.bytes, "resident asset hit");
            return Ok(resident.clone());
        }
        let padded = layout.bytes;
        tracing::info!(object = ?object.id(), bytes = padded, used = state.used, capacity = self.capacity, "resident asset miss: pinning");
        state.make_room(padded, self.capacity)?;
        // Keep the in-progress buffer private. Corruption, cancellation or an
        // upload error drops it before any module or cache can see the bytes.
        let mut memory = super::memory::zeroed(padded, self.dialect)?;
        stream_ranges(reader, object, &layout, cancel, |offset, block| {
            super::memory::write_range(&mut memory, offset, block)
        })?;
        let resident = Arc::new(Resident {
            memory,
            layout,
            object,
        });
        state.insert(key, Allocation::Asset(resident.clone()), padded);
        Ok(resident)
    }

    pub(super) fn prepare(
        &self,
        key: SetupKey,
        cancel: &super::Cancellation,
        run: impl FnOnce() -> Result<Vec<MemOwn>>,
    ) -> Result<Arc<PreparedBuffers>> {
        let mut state = cancel.block_on(self.state.lock())?;
        let key = CacheKey::Setup(key);
        if let Some(Allocation::Setup(buffers)) = state.get(&key) {
            tracing::info!("setup hit");
            return Ok(buffers.clone());
        }
        let buffers = run()?;
        let bytes = buffers
            .iter()
            .try_fold(0u64, |total, m| total.checked_add(m.byte_len()))
            .ok_or("setup buffer sizes exceed address space")?;
        if bytes == 0 {
            return Err("setup result must contain weight data".into());
        }
        tracing::info!(bytes, used = state.used, capacity = self.capacity, "setup miss: prepared");
        state.make_room(bytes, self.capacity)?;
        let owner = Arc::new(PreparedBuffers(buffers));
        state.insert(key, Allocation::Setup(owner.clone()), bytes);
        Ok(owner)
    }
}

const BLOCK: usize = 1 << 20;

/// Hash the same blocks we read, including gaps. The destination must start
/// zeroed for padding and may only be published after this returns success.
fn stream_ranges(
    mut reader: VerifiedReader,
    object: ContentRef,
    layout: &Layout,
    cancel: &super::Cancellation,
    mut write: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut hasher = hellas_xet::XetFileHasher::new();
    let mut buffer = vec![0; usize::try_from(object.bytes().min(BLOCK as u64))?];
    let mut position = 0;
    while position < object.bytes() {
        if cancel.is_cancelled() {
            return Err("asset upload interrupted".into());
        }
        let len = (object.bytes() - position).min(buffer.len() as u64) as usize;
        let block = &mut buffer[..len];
        reader.read_exact(block)?;
        hasher.update(block);
        let end = position + len as u64;
        let first = layout.spans.partition_point(|span| span.end <= position);
        for span in layout.spans[first..]
            .iter()
            .take_while(|span| span.start < end)
        {
            let from = span.start.max(position);
            let through = span.end.min(end);
            write(
                span.device + (from - span.start),
                &block[(from - position) as usize..(through - position) as usize],
            )?;
        }
        position = end;
    }
    if reader.read(&mut [0])? != 0 || hasher.finalize() != object.id().digest() {
        return Err("verified asset changed while reading".into());
    }
    if cancel.is_cancelled() {
        return Err("asset upload interrupted".into());
    }
    Ok(())
}

pub fn upload(bytes: &[u8], dialect: GpuDialect) -> Result<MemOwn> {
    let mut words = Vec::new();
    words.try_reserve_exact(bytes.len().div_ceil(2))?;
    for pair in bytes.chunks(2) {
        words.push(u16::from_ne_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    let memory = MemOwn::from_u16_slice(&words, dialect)?;
    if bytes.len().is_multiple_of(2) {
        return Ok(memory);
    }
    // Input ownership has an exact byte length; its allocation may have one padding byte.
    let ptr = memory.as_ptr();
    let mut memory = std::mem::ManuallyDrop::new(memory);
    match unsafe { MemOwn::from_raw_parts(ptr, bytes.len() as u64, dialect) } {
        Ok(exact) => Ok(exact),
        Err(error) => {
            unsafe {
                std::mem::ManuallyDrop::drop(&mut memory);
            }
            Err(error.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn reader(bytes: &[u8]) -> VerifiedReader {
        VerifiedReader::Memory(std::io::Cursor::new(bytes.to_vec().into()))
    }
    fn packed_words(
        reader: VerifiedReader,
        object: ContentRef,
        layout: &Layout,
    ) -> Result<Vec<u16>> {
        let mut bytes = vec![0u8; layout.bytes as usize];
        stream_ranges(
            reader,
            object,
            layout,
            &Default::default(),
            |offset, block| {
                let start = offset as usize;
                bytes[start..start + block.len()].copy_from_slice(block);
                Ok(())
            },
        )?;
        Ok(bytes
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_ne_bytes)
            .collect())
    }
    fn asset_words(reader: VerifiedReader, object: ContentRef) -> Result<Vec<u16>> {
        packed_words(
            reader,
            object,
            &Layout::new(object, vec![(0, object.bytes())])?,
        )
    }
    #[test]
    fn packed_ranges_merge_aliases_preserve_alignment_and_verify_gaps() {
        let bytes = (0u8..=255).cycle().take(3000).collect::<Vec<_>>();
        let object = ContentRef::for_bytes(&bytes);
        let layout = Layout::new(object, vec![(258, 6), (260, 8), (258, 6), (2050, 3)]).unwrap();
        assert_eq!(layout.spans.len(), 2);
        assert_eq!(layout.bytes, 262);
        let words = packed_words(reader(&bytes), object, &layout).unwrap();
        let packed: Vec<u8> = words.into_iter().flat_map(u16::to_ne_bytes).collect();
        assert_eq!(&packed[2..12], &bytes[258..268]);
        assert_eq!(&packed[258..261], &bytes[2050..2053]);
        assert!(packed[12..258].iter().all(|&x| x == 0));
        let mut wrong = bytes;
        wrong[1000] ^= 1;
        assert!(packed_words(reader(&wrong), object, &layout).is_err());
        assert!(Layout::new(object, vec![(3000, 1)]).is_err());
    }

    #[test]
    fn block_boundaries_and_cancellation() -> Result<()> {
        let bytes = (0u8..=250).cycle().take(2 * BLOCK + 7).collect::<Vec<_>>();
        let object = ContentRef::for_bytes(&bytes);
        let layout = Layout::new(object, vec![(0, object.bytes())])?;
        let mut next = 0;
        stream_ranges(
            reader(&bytes),
            object,
            &layout,
            &Default::default(),
            |offset, data| {
                assert_eq!(offset as usize, next);
                assert!(data.len() <= BLOCK);
                assert_eq!(data, &bytes[next..next + data.len()]);
                next += data.len();
                Ok(())
            },
        )?;
        assert_eq!(next, bytes.len());
        let cancel = super::super::Cancellation::default();
        let mut writes = 0;
        assert!(
            stream_ranges(reader(&bytes), object, &layout, &cancel, |_, _| {
                writes += 1;
                cancel.cancel();
                Ok(())
            })
            .is_err()
        );
        assert_eq!(writes, 1);
        assert!(
            stream_ranges(
                reader(&bytes),
                object,
                &layout,
                &Default::default(),
                |_, _| Err("copy failed".into())
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires Catena GPU runtime"]
    fn device_ranges_only_published_after_verification() -> Result<()> {
        let dialect = match std::env::var("CATENA_GPU_DIALECT").as_deref() {
            Ok("cuda") => GpuDialect::Cuda,
            Ok("hip") => GpuDialect::Hip,
            _ => return Err("set CATENA_GPU_DIALECT to hip or cuda".into()),
        };
        let bytes = (0u8..=250).cycle().take(2 * BLOCK + 7).collect::<Vec<_>>();
        let object = ContentRef::for_bytes(&bytes);
        let spans = vec![(1, 3), (BLOCK as u64 - 2, BLOCK as u64 + 9)];
        let layout = Layout::new(object, spans.clone())?;
        let expected = packed_words(reader(&bytes), object, &layout)?
            .into_iter()
            .flat_map(u16::to_ne_bytes)
            .collect::<Vec<_>>();
        let assets = Assets::new(layout.bytes, dialect);
        let mut wrong = bytes.clone();
        wrong[5] ^= 1;
        assert!(
            assets
                .pin_for_job(reader(&wrong), object, spans.clone(), &Default::default())
                .is_err()
        );
        assert_eq!(assets.state.try_lock().unwrap().used, 0);
        let resident = assets.pin_for_job(reader(&bytes), object, spans, &Default::default())?;
        assert_eq!(resident.memory().try_to_u8_vec()?, expected);
        assert_eq!(assets.state.try_lock().unwrap().used, layout.bytes);
        Ok(())
    }

    #[test]
    fn ram_assets_preserve_exact_bytes_and_private_padding() {
        let bytes = [0x11, 0x22, 0x33];
        let object = ContentRef::for_bytes(&bytes);
        let words = asset_words(reader(&bytes), object).unwrap();
        assert_eq!(words.len(), 2);
        assert_eq!(words[0].to_ne_bytes(), [0x11, 0x22]);
        assert_eq!(words[1].to_ne_bytes(), [0x33, 0]);
        assert!(asset_words(reader(&bytes), ContentRef::new(object.id(), 4)).is_err());
        assert!(asset_words(reader(&[0x44, 0x22, 0x33]), object).is_err());
    }
    #[tokio::test]
    async fn file_mutation_after_verified_open_is_rejected_before_publication() {
        use hellas_store::content::{
            ContentStore, DiskStore, IndexMode, LocalStore, Reservations, Scope,
        };
        let root = tempfile::tempdir().unwrap();
        let lower = root.path().join("lower");
        std::fs::create_dir(&lower).unwrap();
        let path = lower.join("weights");
        std::fs::write(&path, b"original").unwrap();
        let node = DiskStore::open(
            hellas_private::StoreLocation::for_test(root.path()).child("upper"),
            vec![lower],
            IndexMode::Resume,
            None,
            Reservations::ram(1 << 20),
            false,
        )
        .await
        .unwrap();
        node.finish_recovery().await.unwrap();
        let object = ContentRef::for_bytes(b"original");
        let target = hellas_channel::content::object_pin(object).unwrap();
        node.set_pin(
            &Scope::Owner,
            &target.name,
            None,
            Some(hellas_store::content::PinValue {
                target: hellas_store::content::Target::Object(object),
                policy: target.policy,
                expires: None,
            }),
        )
        .await
        .unwrap();
        let handle = LocalStore::Disk(node.clone())
            .open_verified(&Scope::Owner, object, None)
            .await
            .unwrap()
            .unwrap();
        std::fs::write(&path, b"modified").unwrap();
        assert!(asset_words(handle, object).is_err());
        node.close().await;
    }

    #[test]
    fn resident_pin_lock_wait_ends_on_interruption_or_release() {
        let assets = Assets::new(0, GpuDialect::Hip);
        let held = assets.state.try_lock().unwrap();
        let object = ContentRef::for_bytes(b"not accessed");
        let pin = |cancel: super::super::Cancellation| {
            let result = assets.pin_for_job(
                reader(b"not accessed"),
                object,
                vec![(0, object.bytes())],
                &cancel,
            );
            result.err().unwrap().to_string()
        };
        std::thread::scope(|scope| {
            // With the lock held throughout, only the interruption ends this wait.
            let cancel = super::super::Cancellation::default();
            let waiter = scope.spawn({
                let cancel = cancel.clone();
                move || pin(cancel)
            });
            cancel.time_out();
            assert_eq!(waiter.join().unwrap(), "Catena execution timed out");
            // Releasing the lock wakes an uninterrupted waiter; it then
            // reaches the capacity check.
            let waiter = scope.spawn(move || pin(Default::default()));
            drop(held);
            assert!(waiter.join().unwrap().contains("exceeds resident capacity"));
        });
    }
}
