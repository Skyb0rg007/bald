use std::mem::size_of;

// Rust slices may not describe more than `isize::MAX` bytes. Leave enough
// headroom for the arena's eight-byte bump alignment as well.
pub const MAX_ARENA_BYTES: usize = (isize::MAX as usize) & !7;

#[cold]
#[inline(never)]
pub fn arena_capacity_overflow() -> ! {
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
pub fn rounded_valid_arena_size(bytes: usize) -> usize {
    debug_assert!(bytes <= MAX_ARENA_BYTES);
    (bytes + 7) & !7
}

#[repr(C)]
pub struct OwnedHeader {
    next: *mut OwnedHeader,
    drop: unsafe fn(*mut OwnedHeader),
}

#[repr(C)]
pub struct Owned<T> {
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
    // Keep the hot arena discriminator beside the Arc. Reaching through the
    // Arc for every bump allocation added an otherwise unnecessary dependent
    // load on the parser's hottest allocation path.
    id: usize,
    arena_counter: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    inner: std::sync::Arc<StorageOwnerInner>,
}

pub struct StorageOwnerInner {
    owned: std::sync::atomic::AtomicPtr<OwnedHeader>,
    name_hash: bald_input_name::NameHashContext,
    one_shot: bool,
    mappings: std::sync::atomic::AtomicPtr<Mapping>,
}

impl StorageOwner {
    pub fn downgrade(&self) -> std::sync::Weak<StorageOwnerInner> {
        std::sync::Arc::downgrade(&self.inner)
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
            inner: std::sync::Arc::new(StorageOwnerInner {
                owned: std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()),
                name_hash: bald_input_name::NameHashContext::default(),
                one_shot,
                mappings: std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()),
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
        let mut head = self
            .inner
            .mappings
            .load(std::sync::atomic::Ordering::Relaxed);
        loop {
            mapping
                .next
                .store(head, std::sync::atomic::Ordering::Relaxed);
            match self.inner.mappings.compare_exchange_weak(
                head,
                pointer,
                std::sync::atomic::Ordering::Release,
                std::sync::atomic::Ordering::Relaxed,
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
    #[cfg(target_os = "linux")]
    pub unsafe fn exit_after_arena_cleanup(
        &self,
        workers: usize,
        heap: Option<(usize, usize)>,
        before_exit: impl FnOnce(),
    ) -> ! {
        assert!(self.is_one_shot());
        let mut chunks = Vec::new();
        let mut bytes = 0usize;
        let mut next = self
            .inner
            .mappings
            .load(std::sync::atomic::Ordering::Acquire);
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
            next = mapping.next.load(std::sync::atomic::Ordering::Relaxed);
        }
        let heap = heap.filter(|(start, end)| end.saturating_sub(*start) >= 256 << 20);
        let total = bytes.saturating_add(heap.map_or(0, |(start, end)| end - start));
        if bytes < 256 << 20 && heap.is_none() {
            before_exit();
            std::process::exit(0)
        }
        let workers = workers.clamp(1, if total < 2 << 30 { 4 } else { 16 });
        // SAFETY: forwarded from this function's contract.
        unsafe { exit::discard_and_exit(&chunks, workers, heap, before_exit) }
    }

    pub fn retain_ptr<'link, T: Send + 'link>(&'link self, value: T) -> std::ptr::NonNull<T> {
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

impl Default for StorageOwner {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for StorageOwnerInner {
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
/// rayon, so the arena is thread-local; `StorageOwner` retains and eventually
/// releases its blocks.
/// Interior mutability via two `Cell` bump pointers rather than a
/// `RefCell<&mut [u8]>`: the arena is on the per-file hot path (~10 allocs
/// per input file), and the borrow-flag bookkeeping plus the take/split_at
/// slice reconstruction measured ~50 instructions per call — for a pointer
/// bump. `Cell<*mut u8>` gets the fast path down to load/compare/store.
#[cfg(target_os = "linux")]
mod exit;

pub struct AlignArena {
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
    /// Blocks this arena has mapped for its owner; sizes the next block.
    blocks: std::cell::Cell<u32>,
}

impl AlignArena {
    pub fn owns(&self, storage: &StorageOwner) -> bool {
        self.owner.get() == storage.id
    }

    /// Block size: one transparent huge page. Input bytes stream through this
    /// arena (small files are read into it — see `mmap_input`), so the write
    /// traffic is megabytes per link; with 4 KiB pages every block cost ~500
    /// anonymous page faults under memcpy. A 2 MiB-aligned, MADV_HUGEPAGE
    /// block takes a single fault instead (when THP is available; otherwise
    /// it degrades to ordinary pages with no correctness impact).
    const BLOCK: usize = 2 * 1024 * 1024;
    /// Largest block growth step: 2 MiB << 4 = 32 MiB.
    const MAX_BLOCK_SHIFT: u32 = 4;
    pub const fn new() -> Self {
        let dangling = std::ptr::dangling_mut::<u64>().cast::<u8>();
        AlignArena {
            owner: std::cell::Cell::new(0),
            cur: std::cell::Cell::new(dangling),
            end: std::cell::Cell::new(dangling),
            drops: std::cell::Cell::new(std::ptr::null()),
            blocks: std::cell::Cell::new(0),
        }
    }

    #[inline]
    pub fn select(&self, storage: &StorageOwner) {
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
        storage: &'link StorageOwner,
        len: usize,
        need: usize,
    ) -> &'link mut [u8] {
        // Each block costs an mmap, alignment trims and advice, all under
        // the process-wide mmap_lock that every other worker's page faults
        // wait on. Double a busy arena's blocks up to 32 MiB: a 19k-input
        // link mapped ~1,000 2 MiB blocks. Untouched tails cost no memory.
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
            let tail = buf.as_mut_ptr().add(need_new);
            if dirtied > need_new {
                std::ptr::write_bytes(tail, 0, dirtied - need_new);
            }
            self.cur.set(tail);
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

    /// mmap a zeroed block, 2 MiB-aligned and advised MADV_HUGEPAGE so the
    /// kernel backs it with huge pages on first touch. Alignment is earned by
    /// over-mapping one huge page and trimming both ends — THP only lands on
    /// naturally aligned ranges. The block remains mapped until its
    /// StorageOwner owner is destroyed.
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
            bald_memory_advice::arena(_addr, _size);
        }
    }

    #[cfg(unix)]
    pub fn map_block<'link>(storage: &'link StorageOwner, bytes: usize) -> ArenaBlock<'link> {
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
                    let mapping = storage.retain_mapping(Mapping::new(raw.cast(), bytes, 1));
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
    pub fn map_block<'link>(storage: &'link StorageOwner, bytes: usize) -> ArenaBlock<'link> {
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
        // allocation of exactly `size` bytes. StorageOwner retains the block.
        // SAFETY: VirtualAlloc returned this uniquely owned mapping.
        let mapping = storage.retain_mapping(unsafe { Mapping::new(raw.cast::<u8>(), size, 1) });
        ArenaBlock {
            bytes: unsafe { std::slice::from_raw_parts_mut(mapping.address(), mapping.size) },
            drops: &mapping.drop_heads[0],
        }
    }
}

pub struct ArenaBlock<'link> {
    pub bytes: &'link mut [u8],
    pub drops: *const DropHead,
}

/// One worker's destructor chain.
///
/// Publication into a head remains worker-local and uses relaxed operations;
/// the atomic pointer exists to make the cross-thread ownership contract part
/// of the representation. `StorageOwner` can therefore carry heads between the
/// worker that fills an arena and the thread that eventually destroys it
/// without an ad-hoc `Send`/`Sync` assertion.
pub struct DropHead(std::sync::atomic::AtomicPtr<ArenaDrop>);

impl DropHead {
    fn new() -> Self {
        Self(std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()))
    }

    /// # Safety
    /// No worker may still access these records or their retained values.
    pub unsafe fn drain(&self) {
        // SAFETY: StorageOwner is being destroyed, so no arena can still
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
    pub fn new(bytes: usize) -> Self {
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

pub struct Mapping {
    /// AtomicPtr preserves the mapping pointer's provenance while making its
    /// transfer to the final owner explicit. It is loaded only on cold block
    /// installation and destruction paths.
    address: std::sync::atomic::AtomicPtr<u8>,
    next: std::sync::atomic::AtomicPtr<Mapping>,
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
            address: std::sync::atomic::AtomicPtr::new(address),
            next: std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()),
            size,
            drop_heads: (0..heads).map(|_| DropHead::new()).collect(),
        }
    }

    #[inline]
    pub fn address(&self) -> *mut u8 {
        self.address.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// # Safety
    /// All workers and borrows into this mapping must have finished.
    pub unsafe fn drain_drops(&self) {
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
