use std::cell::Cell;
use std::mem::size_of;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

// Rust slices may not describe more than `isize::MAX` bytes. Leave enough
// headroom for the arena's eight-byte bump alignment as well.
pub const MAX_ARENA_BYTES: usize = (isize::MAX as usize) & !7;

#[cold]
#[inline(never)]
fn arena_capacity_overflow() -> ! {
    panic!("link arena allocation exceeds the addressable slice size")
}

#[inline(always)]
pub fn validate_arena_size(bytes: usize) -> usize {
    if bytes > MAX_ARENA_BYTES {
        arena_capacity_overflow();
    }
    bytes
}

#[inline(always)]
pub fn arena_array_size<T>(len: usize) -> usize {
    let element = size_of::<T>();
    if element != 0 && len > MAX_ARENA_BYTES / element {
        arena_capacity_overflow();
    }
    len * element
}

#[inline(always)]
pub fn checked_arena_add(left: usize, right: usize) -> usize {
    left.checked_add(right)
        .filter(|&size| size <= MAX_ARENA_BYTES)
        .unwrap_or_else(|| arena_capacity_overflow())
}

#[inline(always)]
fn rounded_valid_arena_size(bytes: usize) -> usize {
    debug_assert!(bytes <= MAX_ARENA_BYTES);
    (bytes + 7) & !7
}

#[repr(C)]
pub struct OwnedHeader {
    next: *mut OwnedHeader,
    drop: unsafe fn(*mut OwnedHeader),
}

#[repr(C)]
struct Owned<T> {
    header: OwnedHeader,
    value: T,
}

/// Storage retained for exactly one link.
///
/// The hot arena path remains worker-local and lock-free. Only cold block
/// refills and explicitly retained objects join this owner's intrusive list.
/// References returned by this storage cannot outlive it, while the CLI may
/// still deliberately retain the whole owner at its one-shot process boundary.
#[derive(Clone)]
pub struct StorageOwner {
    // Kept beside the Arc to avoid a dependent load on every bump allocation.
    id: usize,
    arena_counter: Option<Arc<bald_arena_counter::ArenaCounter>>,
    inner: Arc<StorageOwnerInner>,
}

pub struct StorageOwnerInner {
    owned: AtomicPtr<OwnedHeader>,
    name_hash: bald_input_name::NameHashContext,
    one_shot: bool,
    mappings: AtomicPtr<Mapping>,
}

impl StorageOwner {
    pub fn downgrade(&self) -> Weak<StorageOwnerInner> {
        Arc::downgrade(&self.inner)
    }

    pub fn new() -> Self {
        Self::with_policy(false)
    }

    /// Storage for the executable's single-link process boundary.
    ///
    /// Link data still has an explicit owner, but callers may use this bit to
    /// skip teardown that process exit will perform more cheaply. Embedders
    /// should use `new`, which requests ordinary scoped destruction.
    pub fn new_one_shot() -> Self {
        Self::with_policy(true)
    }

    /// Attach opt-in arena accounting to this link owner.
    pub fn with_arena_counter(mut self, counter: Arc<bald_arena_counter::ArenaCounter>) -> Self {
        self.arena_counter = Some(counter);
        self
    }

    fn with_policy(one_shot: bool) -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        assert_ne!(id, 0, "link-storage identifier overflow");
        Self {
            id,
            arena_counter: None,
            inner: Arc::new(StorageOwnerInner {
                owned: AtomicPtr::new(std::ptr::null_mut()),
                name_hash: bald_input_name::NameHashContext::default(),
                one_shot,
                mappings: AtomicPtr::new(std::ptr::null_mut()),
            }),
        }
    }

    pub fn is_one_shot(&self) -> bool {
        self.inner.one_shot
    }

    pub fn name_hash(&self) -> &bald_input_name::NameHashContext {
        &self.inner.name_hash
    }

    /// Retain one value for this link and return its stable address.
    pub fn retain<'link, T: Send + 'link>(&'link self, value: T) -> &'link T {
        let node = self.retain_ptr(value);
        // SAFETY: the node is retained until `self` is dropped, and the
        // returned borrow prevents that drop while the reference is live.
        unsafe { node.as_ref() }
    }

    pub fn retain_mapping(&self, mapping: Mapping) -> &Mapping {
        let mapping = self.retain(mapping);
        let pointer = mapping as *const Mapping as *mut Mapping;
        let mut head = self.inner.mappings.load(Ordering::Relaxed);
        loop {
            mapping.next.store(head, Ordering::Relaxed);
            match self.inner.mappings.compare_exchange_weak(
                head,
                pointer,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => return mapping,
                Err(actual) => head = actual,
            }
        }
    }

    /// Reclaim anonymous arena pages in parallel, then terminate successfully.
    /// `heap`, the global allocator's carved region, is reclaimed too when
    /// every other thread is asleep; the process then exits without running
    /// destructors or exit handlers.
    /// # Safety
    /// All link work, reports, persistence and scoped destructors must be done.
    /// No thread may subsequently access arena contents. The owner and mapping
    /// metadata must remain retained outside the arenas until process exit.
    /// After `before_exit`, nothing but this exit may use the heap region.
    /// `read_only` lists page-aligned ranges of read-only file mappings that
    /// are never read again; they are discarded alongside the arenas.
    #[cfg(target_os = "linux")]
    pub unsafe fn exit_after_arena_cleanup(
        &self,
        workers: usize,
        heap: Option<(usize, usize)>,
        read_only: &[(usize, usize)],
        before_exit: impl FnOnce(),
    ) -> ! {
        assert!(self.is_one_shot());
        let mut chunks = read_only.to_vec();
        let mut bytes = read_only
            .iter()
            .fold(0usize, |n, &(_, len)| n.saturating_add(len));
        let mut next = self.inner.mappings.load(Ordering::Acquire);
        while !next.is_null() {
            // SAFETY: this owner's retained mapping records are stable and live.
            let mapping = unsafe { &*next };
            bytes = bytes.saturating_add(mapping.size);
            for offset in (0..mapping.size).step_by(128 << 20) {
                chunks.push((
                    mapping.address() as usize + offset,
                    (mapping.size - offset).min(128 << 20),
                ));
            }
            next = mapping.next.load(Ordering::Relaxed);
        }
        let heap = heap.filter(|(start, end)| end.saturating_sub(*start) >= 256 << 20);
        let total = bytes.saturating_add(heap.map_or(0, |(start, end)| end - start));
        if bytes < 256 << 20 && heap.is_none() {
            before_exit();
            std::process::exit(0)
        }
        // Four workers suffice for a small heap, but inputs handed over by
        // the link took up to 32 pool workers before joining this pass;
        // capping them at four cost small release links 2-4% on devbox.
        let small = total < 2 << 30 && read_only.is_empty();
        let workers = workers.clamp(1, if small { 4 } else { 16 });
        // SAFETY: forwarded from this function's contract.
        unsafe { exit::discard_and_exit(&chunks, workers, heap, before_exit) }
    }

    fn retain_ptr<'link, T: Send + 'link>(&'link self, value: T) -> std::ptr::NonNull<T> {
        unsafe fn drop_owned<T>(header: *mut OwnedHeader) {
            // SAFETY: `header` is the first field of the `Owned<T>` allocated
            // by `retain`, and each list node is removed and dropped once.
            unsafe { drop(Box::from_raw(header.cast::<Owned<T>>())) };
        }

        let node = Box::into_raw(Box::new(Owned {
            header: OwnedHeader {
                next: std::ptr::null_mut(),
                drop: drop_owned::<T>,
            },
            value,
        }));
        // SAFETY: `node` is exclusively owned until its header is published.
        let header = unsafe { &raw mut (*node).header };
        let mut head = self.inner.owned.load(Ordering::Relaxed);
        loop {
            // SAFETY: no other thread can reach `header` before the successful
            // compare-exchange publishes it.
            unsafe { (*header).next = head };
            match self.inner.owned.compare_exchange_weak(
                head,
                header,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => head = actual,
            }
        }
        // SAFETY: Box never yields a null pointer, and `value` remains within
        // the retained node until this storage is dropped.
        unsafe { std::ptr::NonNull::new_unchecked(&raw mut (*node).value) }
    }
}

impl Default for StorageOwner {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for StorageOwnerInner {
    fn drop(&mut self) {
        let mut node = self.owned.swap(std::ptr::null_mut(), Ordering::Acquire);
        while !node.is_null() {
            // SAFETY: exclusive `&mut self` prevents concurrent publication;
            // every node belongs to this list and carries its exact drop fn.
            unsafe {
                let next = (*node).next;
                ((*node).drop)(node);
                node = next;
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod exit;

/// A thread-local bump arena handing out link-owned, 8-byte-aligned ranges.
/// Archive members are only 2-byte aligned, so each object's structural
/// tables must be copied to an aligned buffer before being `Pod`-cast; bumping
/// from a few large blocks replaces thousands of heap allocations.
/// `StorageOwner` retains and eventually releases the blocks. The bump
/// pointers are plain `Cell`s because this is on the per-file hot path.
pub struct AlignArena {
    /// Link owner whose block `cur..end` belongs to. A new link resets these
    /// pointers before allocating, so sequential in-process links cannot
    /// write into a previous owner's storage.
    owner: Cell<usize>,
    /// Next free byte of the current block. Always 8-aligned; dangling (not
    /// null — zero-length allocs return it as a slice pointer) at startup.
    cur: Cell<*mut u8>,
    /// One past the end of the current block.
    end: Cell<*mut u8>,
    /// Destructor chain for values allocated from the current block. Compact
    /// arenas give every worker its own head, so linking a value is a plain
    /// worker-local pointer update rather than a contended atomic operation.
    drops: Cell<*const DropHead>,
    /// Blocks this arena has mapped for its owner; sizes the next block.
    blocks: Cell<u32>,
}

/// Opt-in `--stats` accounting, kept out of line so the inlined allocation
/// fast path is the same size whether or not a counter is attached.
#[cold]
#[inline(never)]
fn count_arena_bytes(counter: &bald_arena_counter::ArenaCounter, len: usize) {
    counter.add(len);
}

impl AlignArena {
    pub fn owns(&self, storage: &StorageOwner) -> bool {
        self.owner.get() == storage.id
    }

    /// First block size; each later block doubles, up to `MAX_BLOCK_SHIFT`.
    const BLOCK: usize = 2 * 1024 * 1024;
    /// Largest block growth step: 2 MiB << 4 = 32 MiB.
    const MAX_BLOCK_SHIFT: u32 = 4;
    /// Smallest block given transparent huge pages. A huge-page fault zeroes
    /// all 2 MiB at once, on whichever worker touches it first, and every
    /// worker's partly used page is zeroed in full. On links that fit in a
    /// few blocks per worker that cost 1-2 ms of a 5-20 ms link at 16
    /// threads. Only arenas that have already grown past 14 MiB, or single
    /// allocations this large, use enough of each page to repay it.
    /// Workers of a pool this wide fault small-page blocks; one narrower, or
    /// the main thread, keeps huge pages for every 2 MiB block, since a
    /// single worker uses each page it faults and small pages cost it 1,800
    /// extra faults on a 20 ms link.
    #[cfg(unix)]
    fn huge_advice_min() -> usize {
        const WIDE_WORKERS: usize = 4;
        // Off a pool there is no index, so this never starts the global pool.
        let wide =
            rayon::current_thread_index().is_some() && rayon::current_num_threads() >= WIDE_WORKERS;
        if wide { 16 << 20 } else { 2 << 20 }
    }
    pub const fn new() -> Self {
        let dangling = std::ptr::dangling_mut::<u64>().cast::<u8>();
        AlignArena {
            owner: Cell::new(0),
            cur: Cell::new(dangling),
            end: Cell::new(dangling),
            drops: Cell::new(std::ptr::null()),
            blocks: Cell::new(0),
        }
    }

    #[inline]
    fn select(&self, storage: &StorageOwner) {
        if self.owner.get() != storage.id {
            let dangling = std::ptr::dangling_mut::<u64>().cast::<u8>();
            self.owner.set(storage.id);
            self.cur.set(dangling);
            self.end.set(dangling);
            self.drops.set(std::ptr::null());
            self.blocks.set(0);
        }
    }

    /// Reserve `len` bytes, 8-byte aligned and zero-filled. The returned slice
    /// is exactly `len` bytes; any padding up to the 8-byte bump boundary stays
    /// within the block and zeroed.
    #[inline]
    #[expect(
        clippy::mut_from_ref,
        reason = "the thread-local monotonic bump pointer returns a fresh disjoint range"
    )]
    pub fn alloc<'link>(&self, storage: &'link StorageOwner, len: usize) -> &'link mut [u8] {
        let len = validate_arena_size(len);
        self.select(storage);
        if let Some(counter) = &storage.arena_counter {
            count_arena_bytes(counter, len);
        }
        let need = rounded_valid_arena_size(len);
        let cur = self.cur.get();
        // The free tail; zero at startup (cur == end == dangling).
        if need > self.end.get() as usize - cur as usize {
            return self.alloc_slow(storage, len, need);
        }
        // SAFETY: `cur..cur+need` lies inside the current retained, zeroed
        // block and is never handed out again (the bump below).
        unsafe {
            self.cur.set(cur.add(need));
            std::slice::from_raw_parts_mut(cur, len)
        }
    }

    /// Start a fresh block and serve `len` from it. Any tail left in the old
    /// block is abandoned (at most a probe's worth — see `mmap_input`).
    #[cold]
    #[expect(
        clippy::mut_from_ref,
        reason = "a newly retained arena block provides a fresh disjoint range"
    )]
    fn alloc_slow<'link>(
        &self,
        storage: &'link StorageOwner,
        len: usize,
        need: usize,
    ) -> &'link mut [u8] {
        // Each block costs mmap/munmap/madvise calls under the process-wide
        // mmap_lock, so a busy arena doubles its block size up to 32 MiB.
        // Untouched tails cost no memory.
        let blocks = self.blocks.get();
        self.blocks.set(blocks.saturating_add(1));
        let block_size = Self::BLOCK << blocks.min(Self::MAX_BLOCK_SHIFT);
        let block = Self::map_block(storage, need.max(block_size));
        let start = block.bytes.as_mut_ptr();
        self.drops.set(block.drops);
        // SAFETY: fresh block of at least `need` bytes.
        unsafe {
            self.end.set(start.add(block.bytes.len()));
            self.cur.set(start.add(need));
            std::slice::from_raw_parts_mut(start, len)
        }
    }

    /// Seed a fresh worker with its compact first block. A thread that has
    /// already allocated must retain its existing bump pointers; replacing
    /// them would let later allocations overwrite live arena data.
    /// # Safety
    /// The aligned, zeroed block and drop head must belong to storage and
    /// remain exclusively assigned to this arena until storage is dropped.
    pub unsafe fn install_compact_block(
        &self,
        storage: &StorageOwner,
        block: &mut [u8],
        drops: &DropHead,
    ) {
        self.select(storage);
        let dangling = std::ptr::dangling_mut::<u64>().cast::<u8>();
        if !std::ptr::eq(self.cur.get(), dangling) || !std::ptr::eq(self.end.get(), dangling) {
            return;
        }
        let start = block.as_mut_ptr();
        // SAFETY: `block` is a fresh reservation retained by StorageOwner.
        unsafe {
            self.cur.set(start);
            self.end.set(start.add(block.len()));
            self.drops.set(drops);
        }
    }

    #[inline]
    /// # Safety
    /// The initialized record and its value must belong to this arena, and
    /// may be linked only once before its storage owner is dropped.
    pub unsafe fn link_drop(&self, record: *mut ArenaDrop) {
        let head = self.drops.get();
        debug_assert!(!head.is_null());
        // SAFETY: each arena/head pair is mutated by one worker only. Final
        // StorageOwner destruction cannot run until all storage borrows end.
        unsafe {
            let head = &*head;
            (*record).next = head.0.load(Ordering::Relaxed);
            head.0.store(record, Ordering::Relaxed);
        }
    }

    /// Shrink the most recent `alloc` to `used` bytes, merging the tail back
    /// into the free region, so a file read can reserve pessimistically.
    /// `buf` must be the latest allocation (checked). `dirtied` is how many
    /// bytes from the start the caller wrote: every byte the arena hands out
    /// must be zero, so the written part of the recycled tail is scrubbed.
    /// Bytes past `dirtied` are already zero and are not rewritten.
    pub fn shrink_last<'link>(
        &self,
        buf: &'link mut [u8],
        used: usize,
        dirtied: usize,
    ) -> &'link mut [u8] {
        assert!(dirtied <= buf.len() && used <= dirtied);
        let need_old = rounded_valid_arena_size(buf.len());
        let need_new = rounded_valid_arena_size(used);
        unsafe {
            let end = buf.as_mut_ptr().add(need_old);
            assert!(
                std::ptr::eq(end, self.cur.get()),
                "shrink_last: not the latest allocation"
            );
            // Scrub from `used`: `grow_last` hands the kept padding out again.
            if dirtied > used {
                std::ptr::write_bytes(buf.as_mut_ptr().add(used), 0, dirtied - used);
            }
            self.cur.set(buf.as_mut_ptr().add(need_new));
        }
        &mut buf[..used]
    }

    /// Extend the most recent `alloc` to `len` bytes when its block has the
    /// room, so a buffer read before its final size was known can grow in
    /// place; `Err` hands it back unchanged otherwise. The added bytes are
    /// zero: the bump pointer has never been past them (`shrink_last` scrubs
    /// what it recycles).
    pub fn grow_last<'link>(
        &self,
        buf: &'link mut [u8],
        len: usize,
    ) -> Result<&'link mut [u8], &'link mut [u8]> {
        let len = validate_arena_size(len);
        let start = buf.as_mut_ptr();
        // SAFETY: one past the rounded end of `buf`, within its block.
        let end = unsafe { start.add(rounded_valid_arena_size(buf.len())) };
        if len < buf.len()
            || !std::ptr::eq(end, self.cur.get())
            || rounded_valid_arena_size(len) > self.end.get() as usize - start as usize
        {
            return Err(buf);
        }
        // SAFETY: `buf` was the latest allocation and the block's free tail
        // covers the extension; nothing else can hold those bytes.
        unsafe {
            self.cur.set(start.add(rounded_valid_arena_size(len)));
            Ok(std::slice::from_raw_parts_mut(start, len))
        }
    }

    /// Ask for transparent huge pages over a 2 MiB-aligned block. Linux-only:
    /// Darwin has no `madvise` opt-in, and the alignment alone still helps.
    #[inline]
    #[cfg(unix)]
    fn advise_huge(_addr: *mut libc::c_void, _size: usize) {
        #[cfg(target_os = "linux")]
        unsafe {
            bald_memory_advice::arena(_addr, _size);
        }
    }

    /// Keep a block below `huge_advice_min` on small pages even where THP is
    /// enabled system-wide.
    #[inline]
    #[cfg(unix)]
    fn advise_small(_addr: *mut u8, _size: usize) {
        // Only THP's `always` mode backs unadvised memory with huge pages.
        // Elsewhere the advice is a wasted syscall that splits the VMA under
        // the exclusive mmap lock while other workers fault pages in.
        #[cfg(target_os = "linux")]
        if thp_always() {
            unsafe {
                libc::madvise(_addr.cast(), _size, libc::MADV_NOHUGEPAGE);
            }
        }
    }

    /// mmap a zeroed block. Large blocks are 2 MiB-aligned (by over-mapping
    /// and trimming) so THP can back them. The block stays mapped until its
    /// owner is destroyed.
    #[cfg(unix)]
    fn map_block<'link>(storage: &'link StorageOwner, bytes: usize) -> ArenaBlock<'link> {
        const HUGE: usize = 2 * 1024 * 1024;
        // Darwin has no advice to withhold, so only its alignment matters.
        let small_pages = if cfg!(target_os = "linux") {
            Self::huge_advice_min()
        } else {
            HUGE
        };
        // Small-page blocks skip the alignment dance: THP will not back
        // them, and the trims cost two syscalls.
        if bytes < small_pages {
            if let Some(raw) = map_anonymous(bytes) {
                if bytes >= HUGE {
                    Self::advise_small(raw, bytes);
                }
                unsafe {
                    let mapping = storage.retain_mapping(Mapping::new(raw, bytes, 1));
                    return ArenaBlock {
                        bytes: std::slice::from_raw_parts_mut(mapping.address(), mapping.size),
                        drops: &mapping.drop_heads[0],
                    };
                }
            }
            let mut block = storage.retain_ptr(HeapBlock::new(bytes));
            // SAFETY: retain_ptr returned a new node not exposed elsewhere.
            let block = unsafe { block.as_mut() };
            return ArenaBlock {
                bytes: &mut bytemuck::cast_slice_mut(&mut block.words)[..bytes],
                drops: &block.drop_head,
            };
        }
        let size = bytes
            .checked_next_multiple_of(HUGE)
            .unwrap_or_else(|| arena_capacity_overflow());
        let mapping_size = checked_arena_add(size, HUGE);
        unsafe {
            let Some(raw) = map_anonymous(mapping_size) else {
                // Fall back to the allocator; 8-byte alignment still holds.
                let mut block = storage.retain_ptr(HeapBlock::new(size));
                // SAFETY: retain_ptr returned a new node not exposed elsewhere.
                let block = block.as_mut();
                return ArenaBlock {
                    bytes: bytemuck::cast_slice_mut(&mut block.words),
                    drops: &block.drop_head,
                };
            };
            let raw_addr = raw as usize;
            let trimmed = raw_addr.checked_next_multiple_of(HUGE).and_then(|addr| {
                let tail = raw_addr
                    .checked_add(mapping_size)?
                    .checked_sub(addr.checked_add(size)?)?;
                Some((addr, tail))
            });
            let Some((addr, tail)) = trimmed else {
                libc::munmap(raw.cast(), mapping_size);
                arena_capacity_overflow();
            };
            if addr > raw_addr {
                libc::munmap(raw.cast(), addr - raw_addr);
            }
            if tail > 0 {
                libc::munmap((addr + size) as *mut libc::c_void, tail);
            }
            Self::advise_huge(addr as *mut libc::c_void, size);
            let mapping = storage.retain_mapping(Mapping::new(addr as *mut u8, size, 1));
            ArenaBlock {
                bytes: std::slice::from_raw_parts_mut(mapping.address(), mapping.size),
                drops: &mapping.drop_heads[0],
            }
        }
    }

    /// Windows equivalent of the anonymous mmap path above. `VirtualAlloc`
    /// returns committed, demand-zero memory without eagerly touching it, so
    /// the arena keeps the same one-pass behavior as Unix instead of paying
    /// for `vec![0; size]` before the parser writes into the block.
    #[cfg(windows)]
    fn map_block<'link>(storage: &'link StorageOwner, bytes: usize) -> ArenaBlock<'link> {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
        };

        let size = bytes
            .checked_next_multiple_of(64 * 1024)
            .unwrap_or_else(|| arena_capacity_overflow());
        let raw = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                size,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        if raw.is_null() {
            let mut block = storage.retain_ptr(HeapBlock::new(size));
            // SAFETY: retain_ptr returned a new node not exposed elsewhere.
            let block = unsafe { block.as_mut() };
            return ArenaBlock {
                bytes: &mut bytemuck::cast_slice_mut(&mut block.words)[..size],
                drops: &block.drop_head,
            };
        }
        // SAFETY: VirtualAlloc returned a private, writable, demand-zero
        // allocation of exactly `size` bytes, now owned by the mapping.
        let mapping = storage.retain_mapping(unsafe { Mapping::new(raw.cast::<u8>(), size, 1) });
        ArenaBlock {
            bytes: unsafe { std::slice::from_raw_parts_mut(mapping.address(), mapping.size) },
            drops: &mapping.drop_heads[0],
        }
    }
}

struct ArenaBlock<'link> {
    bytes: &'link mut [u8],
    drops: *const DropHead,
}

/// One worker's destructor chain. Publication is worker-local and relaxed;
/// the atomic pointer only makes the head `Send`/`Sync` so `StorageOwner` can
/// destroy it from another thread.
pub struct DropHead(AtomicPtr<ArenaDrop>);

impl DropHead {
    fn new() -> Self {
        Self(AtomicPtr::new(std::ptr::null_mut()))
    }

    /// # Safety
    /// No worker may still access these records or their retained values.
    unsafe fn drain(&self) {
        // SAFETY: StorageOwner is being destroyed, so no arena can still
        // publish records into this head.
        let mut record = self.0.swap(std::ptr::null_mut(), Ordering::Relaxed);
        while !record.is_null() {
            unsafe {
                let next = (*record).next;
                ((*record).drop_value)((*record).value);
                record = next;
            }
        }
    }
}

#[repr(C)]
pub struct ArenaDrop {
    pub next: *mut ArenaDrop,
    pub value: *mut u8,
    pub drop_value: unsafe fn(*mut u8),
}

pub struct HeapBlock {
    // Drop records must run while their arena addresses are still allocated.
    drop_head: DropHead,
    words: Vec<u64>,
}

impl HeapBlock {
    fn new(bytes: usize) -> Self {
        debug_assert!(bytes <= MAX_ARENA_BYTES && bytes.is_multiple_of(8));
        Self {
            drop_head: DropHead::new(),
            words: vec![0u64; bytes / 8],
        }
    }
}

impl Drop for HeapBlock {
    fn drop(&mut self) {
        unsafe { self.drop_head.drain() };
    }
}

/// A fresh private, demand-zero, read-write anonymous mapping of `bytes`, or
/// None when the kernel refuses one.
#[cfg(unix)]
pub fn map_anonymous(bytes: usize) -> Option<*mut u8> {
    // SAFETY: a new anonymous mapping aliases no existing memory.
    let raw = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    (raw != libc::MAP_FAILED).then(|| raw.cast())
}

pub struct Mapping {
    /// AtomicPtr preserves the mapping pointer's provenance while making its
    /// transfer to the final owner explicit. It is loaded only on cold block
    /// installation and destruction paths.
    address: AtomicPtr<u8>,
    next: AtomicPtr<Mapping>,
    size: usize,
    drop_heads: Vec<DropHead>,
}

impl Mapping {
    pub fn drop_heads(&self) -> &[DropHead] {
        &self.drop_heads
    }

    /// # Safety
    /// The caller transfers a live, uniquely owned OS mapping of this size.
    pub unsafe fn new(address: *mut u8, size: usize, heads: usize) -> Self {
        Self {
            address: AtomicPtr::new(address),
            next: AtomicPtr::new(std::ptr::null_mut()),
            size,
            drop_heads: (0..heads).map(|_| DropHead::new()).collect(),
        }
    }

    #[inline]
    pub fn address(&self) -> *mut u8 {
        self.address.load(Ordering::Relaxed)
    }

    /// # Safety
    /// All workers and borrows into this mapping must have finished.
    unsafe fn drain_drops(&self) {
        for head in &self.drop_heads {
            unsafe { head.drain() };
        }
    }
}

#[cfg(unix)]
impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe {
            self.drain_drops();
            libc::munmap(self.address().cast(), self.size);
        }
    }
}

#[cfg(windows)]
impl Drop for Mapping {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
        unsafe {
            self.drain_drops();
            VirtualFree(self.address().cast(), 0, MEM_RELEASE);
        }
    }
}

impl Default for AlignArena {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether transparent huge pages back all anonymous memory by default.
#[cfg(target_os = "linux")]
fn thp_always() -> bool {
    static ALWAYS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALWAYS.get_or_init(|| {
        std::fs::read("/sys/kernel/mm/transparent_hugepage/enabled")
            .map_or(true, |mode| mode.starts_with(b"[always]"))
    })
}
