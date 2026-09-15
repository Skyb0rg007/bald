use anyhow::Result;
use std::mem::{align_of, size_of};

// Rust slices may not describe more than `isize::MAX` bytes. Leave enough
// headroom for the arena's eight-byte bump alignment as well.
const MAX_ARENA_BYTES: usize = (isize::MAX as usize) & !7;

#[cold]
#[inline(never)]
fn arena_capacity_overflow() -> ! {
    panic!("link arena allocation exceeds the addressable slice size")
}

#[inline(always)]
fn validate_arena_size(bytes: usize) -> usize {
    if bytes > MAX_ARENA_BYTES {
        arena_capacity_overflow();
    }
    bytes
}

#[inline(always)]
fn arena_array_size<T>(len: usize) -> usize {
    let element = size_of::<T>();
    if element != 0 && len > MAX_ARENA_BYTES / element {
        arena_capacity_overflow();
    }
    len * element
}

#[inline(always)]
fn checked_arena_add(left: usize, right: usize) -> usize {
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
struct OwnedHeader {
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
pub struct LinkStorage {
    // Keep the hot arena discriminator beside the Arc. Reaching through the
    // Arc for every bump allocation added an otherwise unnecessary dependent
    // load on the parser's hottest allocation path.
    id: usize,
    arena_counter: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    inner: std::sync::Arc<LinkStorageInner>,
}

struct LinkStorageInner {
    owned: std::sync::atomic::AtomicPtr<OwnedHeader>,
    name_hash: bald_input_name::NameHashContext,
    one_shot: bool,
}

impl LinkStorage {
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
    pub fn with_arena_counter(
        mut self,
        counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Self {
        self.arena_counter = Some(counter);
        self
    }

    fn with_policy(one_shot: bool) -> Self {
        static NEXT_ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert_ne!(id, 0, "link-storage identifier overflow");
        Self {
            id,
            arena_counter: None,
            inner: std::sync::Arc::new(LinkStorageInner {
                owned: std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()),
                name_hash: bald_input_name::NameHashContext::default(),
                one_shot,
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
        let mut head = self.inner.owned.load(std::sync::atomic::Ordering::Relaxed);
        loop {
            // SAFETY: no other thread can reach `header` before the successful
            // compare-exchange publishes it.
            unsafe { (*header).next = head };
            match self.inner.owned.compare_exchange_weak(
                head,
                header,
                std::sync::atomic::Ordering::Release,
                std::sync::atomic::Ordering::Relaxed,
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

impl Default for LinkStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LinkStorageInner {
    fn drop(&mut self) {
        let mut node = self
            .owned
            .swap(std::ptr::null_mut(), std::sync::atomic::Ordering::Acquire);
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

/// A thread-local bump arena handing out link-owned, 8-byte-aligned ranges.
/// Archive members are only 2-byte aligned, so each object's small structural
/// tables (headers/symbols/relocations) must be copied to a naturally-aligned
/// buffer before we can `Pod`-cast them. A busy link copies ~10k such tables;
/// giving each its own heap allocation meant ~10k allocator round-trips. Bumping
/// from a few large retained blocks instead keeps the copy volume identical while
/// collapsing the allocation count to a handful per thread. Parsing runs under
/// rayon, so the arena is thread-local; `LinkStorage` retains and eventually
/// releases its blocks.
/// Interior mutability via two `Cell` bump pointers rather than a
/// `RefCell<&mut [u8]>`: the arena is on the per-file hot path (~10 allocs
/// per input file), and the borrow-flag bookkeeping plus the take/split_at
/// slice reconstruction measured ~50 instructions per call — for a pointer
/// bump. `Cell<*mut u8>` gets the fast path down to load/compare/store.
struct AlignArena {
    /// Link owner whose block `cur..end` belongs to. A new link resets these
    /// pointers before allocating, so sequential in-process links cannot
    /// write into a previous owner's storage.
    owner: std::cell::Cell<usize>,
    /// Next free byte of the current block. Always 8-aligned; dangling (not
    /// null — zero-length allocs return it as a slice pointer) at startup.
    cur: std::cell::Cell<*mut u8>,
    /// One past the end of the current block.
    end: std::cell::Cell<*mut u8>,
    /// Destructor chain for values allocated from the current block. Compact
    /// arenas give every worker its own head, so linking a value is a plain
    /// worker-local pointer update rather than a contended atomic operation.
    drops: std::cell::Cell<*const DropHead>,
}

impl AlignArena {
    /// Block size: one transparent huge page. Input bytes stream through this
    /// arena (small files are read into it — see `mmap_input`), so the write
    /// traffic is megabytes per link; with 4 KiB pages every block cost ~500
    /// anonymous page faults under memcpy. A 2 MiB-aligned, MADV_HUGEPAGE
    /// block takes a single fault instead (when THP is available; otherwise
    /// it degrades to ordinary pages with no correctness impact).
    const BLOCK: usize = 2 * 1024 * 1024;
    const fn new() -> Self {
        let dangling = std::ptr::dangling_mut::<u64>().cast::<u8>();
        AlignArena {
            owner: std::cell::Cell::new(0),
            cur: std::cell::Cell::new(dangling),
            end: std::cell::Cell::new(dangling),
            drops: std::cell::Cell::new(std::ptr::null()),
        }
    }

    #[inline]
    fn select(&self, storage: &LinkStorage) {
        if self.owner.get() != storage.id {
            let dangling = std::ptr::dangling_mut::<u64>().cast::<u8>();
            self.owner.set(storage.id);
            self.cur.set(dangling);
            self.end.set(dangling);
            self.drops.set(std::ptr::null());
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
    fn alloc<'link>(&self, storage: &'link LinkStorage, len: usize) -> &'link mut [u8] {
        self.select(storage);
        if let Some(counter) = &storage.arena_counter {
            counter.fetch_add(len, std::sync::atomic::Ordering::Relaxed);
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
        storage: &'link LinkStorage,
        len: usize,
        need: usize,
    ) -> &'link mut [u8] {
        let block = Self::map_block(storage, need.max(Self::BLOCK));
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
    fn install_compact_block(&self, storage: &LinkStorage, block: &mut [u8], drops: &DropHead) {
        self.select(storage);
        let dangling = std::ptr::dangling_mut::<u64>().cast::<u8>();
        if !std::ptr::eq(self.cur.get(), dangling) || !std::ptr::eq(self.end.get(), dangling) {
            return;
        }
        let start = block.as_mut_ptr();
        // SAFETY: `block` is a fresh reservation retained by LinkStorage.
        unsafe {
            self.cur.set(start);
            self.end.set(start.add(block.len()));
            self.drops.set(drops);
        }
    }

    #[inline]
    unsafe fn link_drop(&self, record: *mut ArenaDrop) {
        let head = self.drops.get();
        debug_assert!(!head.is_null());
        // SAFETY: each arena/head pair is mutated by one worker only. Final
        // LinkStorage destruction cannot run until all storage borrows end.
        unsafe {
            let head = &*head;
            (*record).next = head.0.load(std::sync::atomic::Ordering::Relaxed);
            head.0.store(record, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Shrink the most recent `alloc` to `used` bytes, merging the tail back
    /// into the free region. Lets a file read reserve pessimistically and
    /// keep only what it filled — the copy a staging buffer would need
    /// disappears. `buf` must be the latest allocation with no `alloc` in
    /// between (checked). `dirtied` is how many bytes from the start the
    /// caller actually WROTE (a file read's byte count): this is the ONE
    /// place the bump pointer retreats, and `arena_slice_zeroed`'s entire
    /// safety story is that every byte the arena hands out is still zero —
    /// a dirty recycled tail here intermittently fed object-file bytes into
    /// "zeroed" tables (the long-standing glibc_static_hello flake). Only
    /// the written-then-recycled range needs scrubbing, though: a file that
    /// fit its probe (used == dirtied, the overwhelmingly common case)
    /// recycles bytes the read never touched, and re-zeroing megabytes of
    /// already-zero tail measured 12% of a 2000-object link.
    fn shrink_last<'link>(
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
            let tail = buf.as_mut_ptr().add(need_new);
            if dirtied > need_new {
                std::ptr::write_bytes(tail, 0, dirtied - need_new);
            }
            self.cur.set(tail);
        }
        &mut buf[..used]
    }

    /// mmap a zeroed block, 2 MiB-aligned and advised MADV_HUGEPAGE so the
    /// kernel backs it with huge pages on first touch. Alignment is earned by
    /// over-mapping one huge page and trimming both ends — THP only lands on
    /// naturally aligned ranges. The block remains mapped until its
    /// LinkStorage owner is destroyed.
    /// Ask for transparent huge pages over a 2 MiB-aligned block.
    ///
    /// Linux-only: THP is what makes the alignment dance above worth two
    /// `munmap`s. Darwin has no `madvise` equivalent to opt a mapping in
    /// (its superpages are an mmap-time request that needs wired memory and
    /// usually fails), and arm64 already pages at 16 KiB, so the TLB
    /// pressure this hint relieves is a sixteenth of what it is on x86-64.
    /// The alignment itself still helps locality, so the caller keeps it.
    #[inline]
    #[cfg(unix)]
    fn advise_huge(_addr: *mut libc::c_void, _size: usize) {
        #[cfg(target_os = "linux")]
        unsafe {
            libc::madvise(_addr, _size, libc::MADV_HUGEPAGE);
        }
    }

    #[cfg(unix)]
    fn map_block<'link>(storage: &'link LinkStorage, bytes: usize) -> ArenaBlock<'link> {
        const HUGE: usize = 2 * 1024 * 1024;
        // Sub-huge requests (the staging buffer) skip the alignment dance:
        // they cannot be THP-backed anyway, and the trims cost two syscalls.
        if bytes < HUGE {
            unsafe {
                let raw = libc::mmap(
                    std::ptr::null_mut(),
                    bytes,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                if raw != libc::MAP_FAILED {
                    let mapping = storage.retain(Mapping::new(raw.cast(), bytes, 1));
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
            let raw = libc::mmap(
                std::ptr::null_mut(),
                mapping_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if raw == libc::MAP_FAILED {
                // Fall back to the allocator; 8-byte alignment still holds.
                let mut block = storage.retain_ptr(HeapBlock::new(size));
                // SAFETY: retain_ptr returned a new node not exposed elsewhere.
                let block = block.as_mut();
                return ArenaBlock {
                    bytes: bytemuck::cast_slice_mut(&mut block.words),
                    drops: &block.drop_head,
                };
            }
            let raw_addr = raw as usize;
            let Some(addr) = raw_addr.checked_next_multiple_of(HUGE) else {
                libc::munmap(raw, mapping_size);
                arena_capacity_overflow();
            };
            let Some(mapping_end) = raw_addr.checked_add(mapping_size) else {
                libc::munmap(raw, mapping_size);
                arena_capacity_overflow();
            };
            let Some(used_end) = addr.checked_add(size) else {
                libc::munmap(raw, mapping_size);
                arena_capacity_overflow();
            };
            let Some(tail) = mapping_end.checked_sub(used_end) else {
                libc::munmap(raw, mapping_size);
                arena_capacity_overflow();
            };
            if addr > raw_addr {
                libc::munmap(raw, addr - raw_addr);
            }
            if tail > 0 {
                libc::munmap((addr + size) as *mut libc::c_void, tail);
            }
            Self::advise_huge(addr as *mut libc::c_void, size);
            let mapping = storage.retain(Mapping::new(addr as *mut u8, size, 1));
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
    fn map_block<'link>(storage: &'link LinkStorage, bytes: usize) -> ArenaBlock<'link> {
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
        // allocation of exactly `size` bytes. LinkStorage retains the block.
        let mapping = storage.retain(Mapping::new(raw.cast::<u8>(), size, 1));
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

/// One worker's destructor chain.
///
/// Publication into a head remains worker-local and uses relaxed operations;
/// the atomic pointer exists to make the cross-thread ownership contract part
/// of the representation. `LinkStorage` can therefore carry heads between the
/// worker that fills an arena and the thread that eventually destroys it
/// without an ad-hoc `Send`/`Sync` assertion.
struct DropHead(std::sync::atomic::AtomicPtr<ArenaDrop>);

impl DropHead {
    fn new() -> Self {
        Self(std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()))
    }

    unsafe fn drain(&self) {
        // SAFETY: LinkStorage is being destroyed, so no arena can still
        // publish records into this head.
        let mut record = self
            .0
            .swap(std::ptr::null_mut(), std::sync::atomic::Ordering::Relaxed);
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
struct ArenaDrop {
    next: *mut ArenaDrop,
    value: *mut u8,
    drop_value: unsafe fn(*mut u8),
}

struct HeapBlock {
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

struct Mapping {
    /// AtomicPtr preserves the mapping pointer's provenance while making its
    /// transfer to the final owner explicit. It is loaded only on cold block
    /// installation and destruction paths.
    address: std::sync::atomic::AtomicPtr<u8>,
    size: usize,
    drop_heads: Vec<DropHead>,
}

impl Mapping {
    fn new(address: *mut u8, size: usize, heads: usize) -> Self {
        Self {
            address: std::sync::atomic::AtomicPtr::new(address),
            size,
            drop_heads: (0..heads).map(|_| DropHead::new()).collect(),
        }
    }

    #[inline]
    fn address(&self) -> *mut u8 {
        self.address.load(std::sync::atomic::Ordering::Relaxed)
    }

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

const COMPACT_ARENA_BLOCK: usize = 256 * 1024;
const COMPACT_ARENA_REGION: usize = 64 * 1024 * 1024;

/// Owned first blocks that a worker pool can install from its start handler.
/// Each slot is claimed once, so even repeated or concurrent index requests
/// cannot expose the same storage to two thread-local arenas.
pub struct CompactArenaSeed {
    storage: LinkStorage,
    base: usize,
    block_bytes: usize,
    slots: Vec<(std::sync::atomic::AtomicBool, usize)>,
}

impl CompactArenaSeed {
    pub fn reserve(storage: LinkStorage, workers: usize) -> Option<Self> {
        Self::reserve_with_block(storage, workers, COMPACT_ARENA_BLOCK)
    }

    /// Seed workers with the same configurable first-block size supported by
    /// `CompactArena::install_current_pool_with_block`.
    pub fn reserve_with_block(
        storage: LinkStorage,
        workers: usize,
        block_bytes: usize,
    ) -> Option<Self> {
        let (workers, bytes) = compact_arena_size(workers, block_bytes)?;
        let (base, heads) = map_compact_arena(&storage, bytes, workers)?;
        // Mapping owns the drop heads and is itself retained by storage. Keep
        // addresses here so this owned initializer can move into a 'static
        // start handler without borrowing the caller's LinkStorage handle.
        let slots = heads.iter().map(|head| {
            (std::sync::atomic::AtomicBool::new(false), head as *const DropHead as usize)
        }).collect();
        Some(Self {
            storage,
            base,
            block_bytes,
            slots,
        })
    }

    pub fn install_worker(&self, index: usize) {
        let Some((claimed, head)) = self.slots.get(index) else {
            return;
        };
        if claimed.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        ALIGN_ARENA.with(|arena| {
            // SAFETY: the atomic claim grants this slot to only one call.
            // Distinct slots do not overlap, and storage owns both the zeroed
            // mapping and its drop heads until all link borrows have ended.
            // install_compact_block preserves an already active local arena.
            unsafe {
                let block = std::slice::from_raw_parts_mut(
                    (self.base + index * self.block_bytes) as *mut u8,
                    self.block_bytes,
                );
                arena.install_compact_block(&self.storage, block, &*(*head as *const DropHead));
            }
        });
    }
}

/// One reservation owned by a link for the compact first blocks of a wide
/// expansion pool.
pub struct CompactArena<'link> {
    base: usize,
    bytes: usize,
    block_bytes: usize,
    drop_heads: &'link [DropHead],
    _storage: &'link LinkStorage,
}

impl<'link> CompactArena<'link> {
    /// Reserve the compact region and seed every worker in the current Rayon
    /// pool with one disjoint, zero-filled first block.
    pub fn install_current_pool(storage: &'link LinkStorage) -> Option<Self> {
        Self::install_current_pool_with_block(storage, COMPACT_ARENA_BLOCK)
    }

    /// As [`Self::install_current_pool`], with a caller-selected block size.
    /// The block must be nonzero, eight-byte aligned, and no larger than the
    /// compact reservation limit.
    pub fn install_current_pool_with_block(
        storage: &'link LinkStorage,
        block_bytes: usize,
    ) -> Option<Self> {
        let (workers, bytes) = compact_arena_size(rayon::current_num_threads(), block_bytes)?;
        let (base, drop_heads) = map_compact_arena(storage, bytes, workers)?;
        let arena = Self {
            base,
            bytes,
            block_bytes,
            drop_heads,
            _storage: storage,
        };
        rayon::broadcast(|context| {
            if let Some(block) = arena.block(context.index()) {
                ALIGN_ARENA.with(|local| {
                    local.install_compact_block(storage, block, &arena.drop_heads[context.index()])
                });
            }
        });
        Some(arena)
    }

    fn block(&self, worker: usize) -> Option<&'link mut [u8]> {
        let offset = worker.checked_mul(self.block_bytes)?;
        offset
            .checked_add(self.block_bytes)
            .filter(|&end| end <= self.bytes)?;
        // SAFETY: Rayon gives every worker a unique stable index, so each gets
        // one disjoint block inside the retained anonymous mapping. Fresh pages
        // satisfy the zero-fill invariant and the stride preserves alignment.
        unsafe {
            Some(std::slice::from_raw_parts_mut(
                (self.base + offset) as *mut u8,
                self.block_bytes,
            ))
        }
    }
}

fn compact_arena_size(workers: usize, block_bytes: usize) -> Option<(usize, usize)> {
    if block_bytes == 0 || !block_bytes.is_multiple_of(8) || block_bytes > COMPACT_ARENA_REGION {
        return None;
    }
    let workers = workers.min(COMPACT_ARENA_REGION / block_bytes);
    (workers != 0).then(|| (workers, workers * block_bytes))
}

#[cfg(unix)]
fn map_compact_arena(
    storage: &LinkStorage,
    bytes: usize,
    workers: usize,
) -> Option<(usize, &[DropHead])> {
    unsafe {
        let raw = libc::mmap(
            std::ptr::null_mut(),
            bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if raw == libc::MAP_FAILED {
            None
        } else {
            let mapping = storage.retain(Mapping::new(raw.cast(), bytes, workers));
            Some((mapping.address() as usize, mapping.drop_heads.as_slice()))
        }
    }
}

#[cfg(windows)]
fn map_compact_arena(
    storage: &LinkStorage,
    bytes: usize,
    workers: usize,
) -> Option<(usize, &[DropHead])> {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
    };
    let base = unsafe {
        VirtualAlloc(
            std::ptr::null_mut(),
            bytes,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        ) as usize
    };
    (base != 0).then(|| {
        let mapping = storage.retain(Mapping::new(base as *mut u8, bytes, workers));
        (mapping.address() as usize, mapping.drop_heads.as_slice())
    })
}

thread_local! {
    static ALIGN_ARENA: AlignArena = const { AlignArena::new() };
}

/// Thread-scoped access to one link's monotonic allocation arena.
///
/// The capability cannot leave [`LinkStorage::with_arena`]. Its mutable
/// borrow makes allocation explicit at call sites instead of presenting a
/// shared `&LinkStorage -> &mut T` interface. Allocated values still borrow
/// the link owner rather than this short-lived capability, so callers retain
/// the arena's existing zero-copy lifetime and allocation strategy.
pub struct LinkArena<'arena, 'link> {
    state: &'arena AlignArena,
    storage: &'link LinkStorage,
}

impl LinkStorage {
    /// Run `f` with this thread's arena capability for the current link.
    ///
    /// Keeping the TLS access at this boundary lets a caller perform several
    /// allocations through one capability without repeating the lookup.
    #[inline(always)]
    pub fn with_arena<'link, R>(
        &'link self,
        f: impl for<'arena> FnOnce(&mut LinkArena<'arena, 'link>) -> R,
    ) -> R {
        ALIGN_ARENA.with(|state| {
            let mut arena = LinkArena {
                state,
                storage: self,
            };
            f(&mut arena)
        })
    }
}

impl<'link> LinkArena<'_, 'link> {
    #[inline(always)]
    pub fn alloc(&mut self, len: usize) -> &'link mut [u8] {
        let len = validate_arena_size(len);
        self.state.alloc(self.storage, len)
    }

    #[inline(always)]
    pub fn shrink_last(
        &mut self,
        buf: &'link mut [u8],
        used: usize,
        dirtied: usize,
    ) -> &'link mut [u8] {
        debug_assert_eq!(self.state.owner.get(), self.storage.id);
        self.state.shrink_last(buf, used, dirtied)
    }

    /// Copy bytes into a link-owned 8-byte-aligned buffer. Used for archive members,
    /// which the ar format only aligns to 2 bytes — our zero-copy `Pod` casts
    /// need natural alignment. Members that happen to be aligned skip this.
    #[inline(always)]
    pub fn aligned_copy(&mut self, data: &[u8]) -> &'link [u8] {
        validate_arena_size(data.len());
        let buf = self.state.alloc(self.storage, data.len());
        buf.copy_from_slice(data);
        &*buf
    }

    /// Move a value into the arena and return a link-lifetime reference to it.
    /// This is the malloc-free equivalent of boxing one value and retaining it,
    /// used for per-file `ObjectFile`s that travel through the input pipeline
    /// while their enums stay pointer-sized.
    #[inline(always)]
    pub fn boxed<T: 'link>(&mut self, val: T) -> &'link mut T {
        const {
            assert!(
                align_of::<T>() <= 8,
                "LinkArena::boxed: alignment above 8 unsupported"
            );
        }
        let record_size = if std::mem::needs_drop::<T>() {
            size_of::<ArenaDrop>().next_multiple_of(align_of::<T>())
        } else {
            0
        };
        let bytes = self
            .state
            .alloc(self.storage, checked_arena_add(record_size, size_of::<T>()));
        // SAFETY: fresh, exclusive, suitably aligned arena memory; the value
        // is moved in before the reference is formed. Drop-bearing values
        // carry an intrusive record in the same bump allocation, so reusable
        // callers release nested Vec/map allocations without a malloc here.
        unsafe {
            let ptr = bytes.as_mut_ptr().add(record_size).cast::<T>();
            ptr.write(val);
            if std::mem::needs_drop::<T>() {
                let record = bytes.as_mut_ptr().cast::<ArenaDrop>();
                record.write(ArenaDrop {
                    next: std::ptr::null_mut(),
                    value: ptr.cast(),
                    drop_value: |value| std::ptr::drop_in_place(value.cast::<T>()),
                });
                self.state.link_drop(record);
            }
            &mut *ptr
        }
    }

    /// Bump-allocate a link-owned ZEROED slice without writing it: arena blocks are
    /// fresh anonymous mappings and the bump pointer never moves backwards, so
    /// every byte handed out is virgin kernel-zeroed memory. This skips the
    /// userspace fill pass only — the kernel still zeroes each page at first
    /// touch — so it saves one of two passes over the allocation, not both.
    pub fn slice_zeroed<T: Copy + bytemuck::Zeroable>(&mut self, len: usize) -> &'link mut [T] {
        const {
            assert!(
                align_of::<T>() <= 8,
                "LinkArena::slice_zeroed: alignment above 8 unsupported"
            );
        }
        let bytes = arena_array_size::<T>(len);
        // SAFETY: `arena_array_size` proved that this element count is
        // representable by a Rust slice.
        unsafe { self.slice_zeroed_trusted_len_impl(len, bytes) }
    }

    /// Bump-allocate a zeroed slice whose byte length was established by the
    /// caller from an already-valid input slice or another checked aggregate.
    ///
    /// # Safety
    ///
    /// `len * size_of::<T>()` must not exceed `MAX_ARENA_BYTES`.
    #[inline(always)]
    pub unsafe fn slice_zeroed_trusted_len<T: Copy + bytemuck::Zeroable>(
        &mut self,
        len: usize,
    ) -> &'link mut [T] {
        const {
            assert!(
                align_of::<T>() <= 8,
                "LinkArena::slice_zeroed_trusted_len: alignment above 8 unsupported"
            );
        }
        // SAFETY: required by this function's contract.
        unsafe { self.slice_zeroed_trusted_len_impl(len, len * size_of::<T>()) }
    }

    #[inline(always)]
    unsafe fn slice_zeroed_trusted_len_impl<T: Copy + bytemuck::Zeroable>(
        &mut self,
        len: usize,
        bytes: usize,
    ) -> &'link mut [T] {
        let bytes = self.state.alloc(self.storage, bytes);
        // SAFETY: fresh, aligned, never-reused arena memory; anonymous-map
        // virgin pages are zero, and T: Zeroable makes all-zero bytes a
        // valid T.
        unsafe { std::slice::from_raw_parts_mut(bytes.as_mut_ptr().cast::<T>(), len) }
    }

    /// Bump-allocate uninitialized slots for builders that write a prefix once
    /// and expose only that initialized prefix. Keeping the element type wrapped
    /// in `MaybeUninit` makes the allocation itself safe; the caller must prove
    /// initialization before casting any part to `T`.
    pub fn slice_uninit<T>(&mut self, len: usize) -> &'link mut [std::mem::MaybeUninit<T>] {
        const {
            assert!(
                align_of::<T>() <= 8,
                "LinkArena::slice_uninit: alignment above 8 unsupported"
            );
        }
        let bytes = arena_array_size::<T>(len);
        // SAFETY: `arena_array_size` proved that this element count is
        // representable by a Rust slice.
        unsafe { self.slice_uninit_trusted_len_impl(len, bytes) }
    }

    /// Bump-allocate uninitialized slots whose byte length was established by
    /// the caller from an already-valid input slice or checked aggregate.
    ///
    /// # Safety
    ///
    /// `len * size_of::<T>()` must not exceed `MAX_ARENA_BYTES`.
    #[inline(always)]
    pub unsafe fn slice_uninit_trusted_len<T>(
        &mut self,
        len: usize,
    ) -> &'link mut [std::mem::MaybeUninit<T>] {
        const {
            assert!(
                align_of::<T>() <= 8,
                "LinkArena::slice_uninit_trusted_len: alignment above 8 unsupported"
            );
        }
        // SAFETY: required by this function's contract.
        unsafe { self.slice_uninit_trusted_len_impl(len, len * size_of::<T>()) }
    }

    #[inline(always)]
    unsafe fn slice_uninit_trusted_len_impl<T>(
        &mut self,
        len: usize,
        bytes: usize,
    ) -> &'link mut [std::mem::MaybeUninit<T>] {
        let bytes = self.state.alloc(self.storage, bytes);
        // SAFETY: the arena returned fresh, 8-byte-aligned storage of exactly
        // the requested size. `MaybeUninit<T>` permits arbitrary contents.
        unsafe {
            std::slice::from_raw_parts_mut(
                bytes.as_mut_ptr().cast::<std::mem::MaybeUninit<T>>(),
                len,
            )
        }
    }

    /// Bump-allocate uninitialized slots and touch one byte per 4 KiB span in
    /// allocation order. Counting-sort scatters can then initialize every slot
    /// without paying either a full-value fill or random first-touch faults. At
    /// most one unaligned trailing page is left for the scatter to touch.
    #[inline]
    pub fn slice_sparse_prefault<T>(
        &mut self,
        len: usize,
    ) -> &'link mut [std::mem::MaybeUninit<T>] {
        let slice = self.slice_uninit::<T>(len);
        let bytes = std::mem::size_of_val(slice);
        for off in (0..bytes).step_by(4096) {
            // SAFETY: `off` is within the allocated MaybeUninit byte range.
            unsafe {
                std::ptr::write_volatile(slice.as_mut_ptr().cast::<u8>().add(off), 0);
            }
        }
        slice
    }
}

/// allocator-api2 Allocator backed by the link-owned thread-local arena, for
/// hash tables that live to the end of the link (resolve's interning
/// shards, COMDAT dedup). The glibc heap serves such tables from plain
/// 4K-faulting pages — tens of MB of table costs >10k page faults per
/// link, most of resolve's kernel time — while arena blocks are
/// MADV_HUGEPAGE and fault ~500x less often. Individual deallocation is a
/// no-op; LinkStorage reclaims the arena in bulk.
#[derive(Clone)]
pub struct ArenaAlloc {
    storage: LinkStorage,
}

impl ArenaAlloc {
    pub fn new(storage: &LinkStorage) -> Self {
        Self {
            storage: storage.clone(),
        }
    }
}

unsafe impl allocator_api2::alloc::Allocator for ArenaAlloc {
    fn allocate(
        &self,
        layout: std::alloc::Layout,
    ) -> Result<std::ptr::NonNull<[u8]>, allocator_api2::alloc::AllocError> {
        // The arena hands out 8-aligned memory; hashbrown's group scans
        // want 16. Over-allocate and round the pointer up — the slack is
        // retained with the rest of the arena.
        let align = layout.align();
        if align > 16 {
            return Err(allocator_api2::alloc::AllocError);
        }
        let extra = align.saturating_sub(8);
        let raw =
            ALIGN_ARENA.with(|a| a.alloc(&self.storage, checked_arena_add(layout.size(), extra)));
        let p = (raw.as_mut_ptr() as usize + align - 1) & !(align - 1);
        // SAFETY: p is non-null (arena pointers are), aligned, and
        // p + size stays within the raw allocation (see `extra`).
        unsafe {
            Ok(std::ptr::NonNull::new_unchecked(
                std::ptr::slice_from_raw_parts_mut(p as *mut u8, layout.size()),
            ))
        }
    }
    unsafe fn deallocate(&self, _ptr: std::ptr::NonNull<u8>, _layout: std::alloc::Layout) {}
}

/// Bump-allocate a link-owned slice of `len` copies of `fill` from the arena.
/// The malloc-free replacement for the per-file `vec![fill; n]` tables that
/// live for the rest of the link anyway: a glibc malloc + eventual free pair
/// per file was ~a third of the link's single-core instructions in aggregate.
/// Thread-local under rayon, so parallel builders never contend.
impl<'link> LinkArena<'_, 'link> {
    pub fn slice<T: Copy>(&mut self, len: usize, fill: T) -> &'link mut [T] {
        const {
            assert!(
                align_of::<T>() <= 8,
                "LinkArena::slice: alignment above 8 unsupported"
            );
        }
        let bytes = arena_array_size::<T>(len);
        // SAFETY: `arena_array_size` proved that this element count is
        // representable by a Rust slice.
        unsafe { self.slice_trusted_len_impl(len, bytes, fill) }
    }

    /// Bump-allocate and initialize a slice whose byte length was established by
    /// the caller from an already-valid input slice or another checked aggregate.
    ///
    /// # Safety
    ///
    /// `len * size_of::<T>()` must not exceed `MAX_ARENA_BYTES`.
    #[inline(always)]
    pub unsafe fn slice_trusted_len<T: Copy>(&mut self, len: usize, fill: T) -> &'link mut [T] {
        const {
            assert!(
                align_of::<T>() <= 8,
                "LinkArena::slice_trusted_len: alignment above 8 unsupported"
            );
        }
        // SAFETY: required by this function's contract.
        unsafe { self.slice_trusted_len_impl(len, len * size_of::<T>(), fill) }
    }

    #[inline(always)]
    unsafe fn slice_trusted_len_impl<T: Copy>(
        &mut self,
        len: usize,
        bytes: usize,
        fill: T,
    ) -> &'link mut [T] {
        let bytes = self.state.alloc(self.storage, bytes);
        // SAFETY: the arena hands out fresh, 8-byte-aligned (≥ align_of::<T>,
        // checked above), never-reused memory of exactly the right size;
        // every element is initialized before the slice is formed.
        unsafe {
            let ptr = bytes.as_mut_ptr().cast::<T>();
            for i in 0..len {
                ptr.add(i).write(fill);
            }
            std::slice::from_raw_parts_mut(ptr, len)
        }
    }
}

/// Collect a fallible indexed parallel map without rayon's unindexed
/// fallible path. `collect::<Result<Vec<_>>>` on a parallel iterator funnels
/// every item through per-thread buffers and tree merges (measured ~1M
/// instructions on a 2000-file phase); collecting the `Result`s positionally
/// keeps the indexed write-each-slot-once path, and the serial unwrap pass
/// is a linear scan.
pub fn par_collect_ok<T, I>(iter: I) -> Result<Vec<T>>
where
    I: rayon::iter::IndexedParallelIterator<Item = Result<T>>,
    T: Send,
{
    let tmp: Vec<Result<T>> = iter.collect();
    let mut out = Vec::with_capacity(tmp.len());
    for r in tmp {
        out.push(r?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "link arena allocation exceeds the addressable slice size")]
    fn arena_rounding_rejects_unaddressable_slices() {
        validate_arena_size(MAX_ARENA_BYTES + 1);
    }

    #[test]
    #[should_panic(expected = "link arena allocation exceeds the addressable slice size")]
    fn arena_array_size_rejects_multiplication_overflow() {
        arena_array_size::<u64>(usize::MAX);
    }

    #[test]
    fn zero_sized_arena_arrays_do_not_overflow() {
        assert_eq!(arena_array_size::<()>(usize::MAX), 0);
    }

    #[test]
    fn compact_arena_seeds_distinct_worker_blocks() {
        for workers in [4, 16] {
            let storage = LinkStorage::new();
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .unwrap();
            let arena = pool
                .install(|| CompactArena::install_current_pool(&storage))
                .expect("compact reservation");
            let mut addresses =
                pool.broadcast(|_| storage.with_arena(|arena| arena.alloc(8).as_mut_ptr() as usize));
            addresses.sort_unstable();
            addresses.dedup();
            assert_eq!(addresses.len(), workers);
            assert_eq!(arena.bytes, workers * COMPACT_ARENA_BLOCK);
            assert_eq!(arena.block_bytes, COMPACT_ARENA_BLOCK);
            assert_eq!(arena.drop_heads.len(), workers);
            assert!(
                addresses
                    .iter()
                    .all(|&address| (arena.base..arena.base + arena.bytes).contains(&address))
            );
        }
    }

    #[test]
    fn compact_start_handler_seeds_all_workers_without_replacing_live_ranges() {
        for (workers, block_bytes) in [(8, 256 * 1024), (16, 512 * 1024)] {
            let storage = LinkStorage::new();
            let seed = std::sync::Arc::new(CompactArenaSeed::reserve_with_block(storage.clone(), workers, block_bytes).unwrap());
            let start = seed.clone();
            let pool = rayon::ThreadPoolBuilder::new().num_threads(workers)
                .start_handler(move |index| start.install_worker(index)).build().unwrap();
            let addresses = pool.broadcast(|context| {
                let first = storage.with_arena(|arena| arena.alloc(8));
                first.fill(context.index() as u8 + 1);
                seed.install_worker(context.index());
                let second = storage.with_arena(|arena| arena.alloc(8));
                assert_eq!(first.as_ptr() as usize + 8, second.as_ptr() as usize);
                assert!(first.iter().all(|&byte| byte == context.index() as u8 + 1));
                first.as_ptr() as usize
            });
            for (index, address) in addresses.into_iter().enumerate() {
                assert_eq!(address, seed.base + index * block_bytes);
            }
        }
    }

    #[test]
    fn compact_seed_duplicate_claims_on_other_threads_cannot_alias() {
        let storage = LinkStorage::new();
        let seed = CompactArenaSeed::reserve(storage.clone(), 1).unwrap();
        let barrier = std::sync::Barrier::new(8);
        let buffers = std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..8u8).map(|index| {
                let (storage, seed, barrier) = (&storage, &seed, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    seed.install_worker(0);
                    let bytes = storage.with_arena(|arena| arena.alloc(8));
                    bytes.fill(index);
                    (index, bytes)
                })
            }).collect();
            jobs.into_iter().map(|job| job.join().unwrap()).collect::<Vec<_>>()
        });
        assert_eq!(buffers.iter().filter(|(_, bytes)| bytes.as_ptr() as usize == seed.base).count(), 1);
        for (index, bytes) in buffers {
            assert!(bytes.iter().all(|&byte| byte == index));
        }
    }

    #[test]
    fn compact_seed_owns_mapping_until_its_last_storage_handle_drops() {
        let storage = LinkStorage::new();
        let weak = std::sync::Arc::downgrade(&storage.inner);
        let seed = CompactArenaSeed::reserve(storage.clone(), 1).unwrap();
        drop(storage);
        assert!(weak.upgrade().is_some());
        seed.install_worker(0);
        seed.storage.with_arena(|arena| arena.alloc(8).fill(42));
        drop(seed);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn arena_accounting_is_opt_in_and_link_local() {
        let counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let measured = LinkStorage::new().with_arena_counter(counter.clone());
        measured.with_arena(|arena| {
            let _ = arena.alloc(13);
            let _ = arena.alloc(7);
        });
        assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 20);

        let ordinary = LinkStorage::new();
        ordinary.with_arena(|arena| {
            let _ = arena.alloc(64);
        });
        assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 20);
    }

    #[test]
    fn arena_box_runs_nested_destructors_when_link_storage_drops() {
        struct Probe(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl Drop for Probe {
            fn drop(&mut self) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }

        let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let storage = LinkStorage::new();
            let _probe = storage.with_arena(|arena| arena.boxed(Probe(drops.clone())));
            assert_eq!(drops.load(std::sync::atomic::Ordering::Relaxed), 0);
        }
        assert_eq!(drops.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}
