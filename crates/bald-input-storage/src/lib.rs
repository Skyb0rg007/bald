mod native_names;
use anyhow::Result;
use bald_arena_core::{
    AlignArena, ArenaDrop, DropHead, Mapping, StorageOwner, arena_array_size, checked_arena_add,
    validate_arena_size,
};
use bald_input_policy::ParsePolicy;
use std::mem::{MaybeUninit, align_of, needs_drop, size_of};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
/// One link's storage owner, and the parse policy of that link's inputs.
#[derive(Clone, Default)]
pub struct LinkStorage {
    owner: StorageOwner,
    /// Shared by every clone: the policy is the link's, set once.
    parse: Arc<ParsePolicy>,
}
impl LinkStorage {
    pub fn new() -> Self {
        Self::owned_by(StorageOwner::new())
    }
    pub fn new_one_shot() -> Self {
        Self::owned_by(StorageOwner::new_one_shot())
    }
    fn owned_by(owner: StorageOwner) -> Self {
        Self {
            owner,
            parse: Arc::default(),
        }
    }
    pub fn with_arena_counter(self, counter: Arc<bald_arena_counter::ArenaCounter>) -> Self {
        Self {
            owner: self.owner.with_arena_counter(counter),
            parse: self.parse,
        }
    }
    /// Whether parsing this link's inputs records section GC's name facts
    /// (`SectionClass::with_gc_name`). Set before the inputs are parsed: only
    /// `--gc-sections` reads them, and the name checks cost every other link.
    pub fn classify_gc_names(&self, enabled: bool) {
        self.parse.gc_names.store(enabled, Ordering::Relaxed);
    }
    #[inline]
    pub fn gc_names_enabled(&self) -> bool {
        self.parse.gc_names.load(Ordering::Relaxed)
    }
    /// Set before parsing inputs, including LTO-generated machine objects.
    pub fn validate_lld_inputs(&self, enabled: bool) {
        self.parse.lld.store(enabled, Ordering::Relaxed);
    }
    #[inline]
    pub fn lld_input_validation(&self) -> bool {
        self.parse.lld.load(Ordering::Relaxed)
    }
    pub fn note_dependent_libraries(&self) {
        self.parse
            .dependent_libraries
            .store(true, Ordering::Relaxed);
    }
    pub fn has_dependent_libraries(&self) -> bool {
        self.parse.dependent_libraries.load(Ordering::Relaxed)
    }
}
impl std::ops::Deref for LinkStorage {
    type Target = StorageOwner;
    fn deref(&self) -> &Self::Target {
        &self.owner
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
    slots: Vec<(AtomicBool, usize)>,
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
        // Mapping owns the drop heads and storage retains the mapping. Save addresses
        // so the 'static start handler can move without borrowing LinkStorage.
        let slots = heads
            .iter()
            .map(|head| (AtomicBool::new(false), head as *const DropHead as usize))
            .collect();
        Some(Self {
            storage,
            base,
            block_bytes,
            slots,
        })
    }
    /// The retained anonymous range, for nondestructive OS page advice.
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    pub fn mapping_range(&self) -> (*mut u8, usize) {
        (self.base as *mut u8, self.slots.len() * self.block_bytes)
    }
    pub fn install_worker(&self, index: usize) {
        let Some((claimed, head)) = self.slots.get(index) else {
            return;
        };
        if claimed.swap(true, Ordering::AcqRel) {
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
/// Link-owned reservation for a wide expansion pool's compact first blocks.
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
                    // SAFETY: each Rayon worker installs its own aligned, zeroed
                    // block and drop head, both retained by this storage owner.
                    unsafe {
                        local.install_compact_block(
                            storage,
                            block,
                            &arena.drop_heads[context.index()],
                        )
                    }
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
    let raw = bald_arena_core::map_anonymous(bytes)?;
    // SAFETY: the mapping is new, of `bytes`, and owned by nothing else.
    let mapping = storage.retain_mapping(unsafe { Mapping::new(raw, bytes, workers) });
    Some((mapping.address() as usize, mapping.drop_heads()))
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
        // SAFETY: the successful VirtualAlloc reservation is transferred to storage.
        let mapping =
            storage.retain_mapping(unsafe { Mapping::new(base as *mut u8, bytes, workers) });
        (mapping.address() as usize, mapping.drop_heads())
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
#[cfg_attr(doctest, doc = include_str!("../tests/arena_contracts.md"))]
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

    /// Shrink the latest complete allocation, scrubbing its written tail.
    ///
    /// # Safety
    /// `buf` must be the whole latest allocation from this arena, without
    /// any outstanding borrows of its tail. Bytes past `dirtied` must be zero.
    ///
    /// A subslice can retain a rounded end equal to the bump pointer while
    /// its tail is still borrowed. Rewinding or extending it needs a proof
    /// that only an unsafe caller can supply:
    /// ```compile_fail,E0133
    /// use bald_input_storage::LinkStorage;
    /// let storage = LinkStorage::new();
    /// storage.with_arena(|arena| {
    ///     let (head, tail) = arena.alloc(16).split_at_mut(9);
    ///     let head = arena.shrink_last(head, 1, 9);
    ///     let replacement = arena.alloc(16);
    ///     tail[0] = 1; // would alias replacement
    ///     assert_eq!(replacement[1], 1);
    ///     let _ = head;
    /// });
    /// ```
    #[inline(always)]
    pub unsafe fn shrink_last(
        &mut self,
        buf: &'link mut [u8],
        used: usize,
        dirtied: usize,
    ) -> &'link mut [u8] {
        debug_assert!(self.state.owns(self.storage));
        // SAFETY: the caller supplies the complete allocation and zero-tail proof.
        unsafe { self.state.shrink_last(buf, used, dirtied) }
    }

    /// Extend the latest allocation in place when its block has the room;
    /// see `AlignArena::grow_last`.
    ///
    /// # Safety
    /// `buf` must be the whole allocation from this arena, without any
    /// outstanding borrows into the memory the returned slice would cover.
    /// ```compile_fail,E0133
    /// use bald_input_storage::LinkStorage;
    /// let storage = LinkStorage::new();
    /// storage.with_arena(|arena| {
    ///     let (head, tail) = arena.alloc(16).split_at_mut(9);
    ///     let grown = arena.grow_last(head, 32).unwrap();
    ///     tail[0] = 1; // would alias grown
    ///     let _ = grown[9];
    /// });
    /// ```
    #[inline(always)]
    pub unsafe fn grow_last(
        &mut self,
        buf: &'link mut [u8],
        len: usize,
    ) -> Result<&'link mut [u8], &'link mut [u8]> {
        debug_assert!(self.state.owns(self.storage));
        // SAFETY: the caller supplies the complete allocation and exclusive range.
        unsafe { self.state.grow_last(buf, len) }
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
    /// Values must be `Send`: the last storage owner may drop on another thread.
    /// ```compile_fail,E0277
    /// use bald_input_storage::LinkStorage;
    /// let storage = LinkStorage::new();
    /// let local = std::rc::Rc::new(());
    /// storage.with_arena(|arena| { arena.boxed(local); });
    /// // Before the Send bound, this could drop `local` on another thread.
    /// std::thread::spawn(move || drop(storage)).join().unwrap();
    /// ```
    #[cfg_attr(doctest, doc = include_str!("../tests/retained_lifetime.txt"))]
    #[inline(always)]
    pub fn boxed<T: Send + 'static>(&mut self, val: T) -> &'link mut T {
        // SAFETY: an owned 'static value cannot borrow expired stack data.
        unsafe { self.boxed_borrowed(val) }
    }

    /// Move a value with link-owned borrows into the arena.
    /// # Safety
    /// Borrowed data accessed by T's destructor must remain live until the
    /// storage's final clone is destroyed, regardless of the returned borrow.
    #[inline(always)]
    pub unsafe fn boxed_borrowed<T: Send + 'link>(&mut self, val: T) -> &'link mut T {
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
    pub fn slice_uninit<T>(&mut self, len: usize) -> &'link mut [MaybeUninit<T>] {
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

    /// Bump-allocate uninitialized slots sized from a valid input slice or checked aggregate.
    ///
    /// # Safety
    ///
    /// `len * size_of::<T>()` must not exceed `MAX_ARENA_BYTES`.
    #[inline(always)]
    pub unsafe fn slice_uninit_trusted_len<T>(
        &mut self,
        len: usize,
    ) -> &'link mut [MaybeUninit<T>] {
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
    ) -> &'link mut [MaybeUninit<T>] {
        let bytes = self.state.alloc(self.storage, bytes);
        // SAFETY: the arena returned fresh, 8-byte-aligned storage of exactly
        // the requested size. `MaybeUninit<T>` permits arbitrary contents.
        unsafe { std::slice::from_raw_parts_mut(bytes.as_mut_ptr().cast::<MaybeUninit<T>>(), len) }
    }

    /// Bump-allocate uninitialized slots and touch one byte per 4 KiB span in
    /// allocation order. Counting-sort scatters can then initialize every slot
    /// without paying either a full-value fill or random first-touch faults. At
    /// most one unaligned trailing page is left for the scatter to touch.
    #[inline]
    pub fn slice_sparse_prefault<T>(&mut self, len: usize) -> &'link mut [MaybeUninit<T>] {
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

impl<'link> LinkArena<'_, 'link> {
    /// Bump-allocate a link-owned slice of `len` copies of `fill`: the
    /// malloc-free replacement for per-file `vec![fill; n]` tables that live
    /// for the rest of the link anyway. Thread-local under rayon, so parallel
    /// builders never contend.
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

    /// Bump-allocate a copy of `source`, writing each element once.
    pub fn copy_slice<T: Copy>(&mut self, source: &[T]) -> &'link mut [T] {
        let copy = self.slice_uninit::<T>(source.len());
        // SAFETY: `copy` is a fresh allocation of exactly `source.len()`
        // elements, fully initialized by the copy before it is exposed.
        unsafe {
            std::ptr::copy_nonoverlapping(
                source.as_ptr(),
                copy.as_mut_ptr().cast::<T>(),
                source.len(),
            );
            &mut *(copy as *mut [MaybeUninit<T>] as *mut [T])
        }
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
/// every item through per-thread buffers and tree merges; collecting the
/// `Result`s positionally keeps the indexed write-each-slot-once path, and
/// the serial unwrap pass is a linear scan.
pub fn par_collect_ok<T, I>(iter: I) -> Result<Vec<T>>
where
    I: rayon::iter::IndexedParallelIterator<Item = Result<T>>,
    T: Send,
{
    unwrap_results(iter.collect())
}

fn unwrap_results<T>(tmp: Vec<Result<T>>) -> Result<Vec<T>> {
    // Reuse the indexed buffer when doing so cannot retain a larger
    // allocation or change successful values' destructor ordering.
    if !needs_drop::<T>()
        && size_of::<T>() == size_of::<Result<T>>()
        && align_of::<T>() == align_of::<Result<T>>()
    {
        return tmp.into_iter().collect();
    }
    let mut out = Vec::with_capacity(tmp.len());
    for r in tmp {
        out.push(r?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_arena_core::MAX_ARENA_BYTES;
    use std::sync::atomic::AtomicUsize;

    #[derive(Debug)]
    struct CollectHeader<'a> {
        anchor: &'a u8,
        payload: [usize; 13],
    }

    #[test]
    fn same_layout_results_reuse_the_indexed_allocation() {
        let anchor = 7;
        let items: Vec<Result<CollectHeader<'_>>> = (0..1201)
            .map(|i| {
                Ok(CollectHeader {
                    anchor: &anchor,
                    payload: [i; 13],
                })
            })
            .collect();
        assert_eq!(
            size_of::<CollectHeader<'_>>(),
            size_of::<Result<CollectHeader<'_>>>()
        );
        let pointer = items.as_ptr() as usize;
        let capacity = items.capacity();
        let out = unwrap_results(items).unwrap();
        assert_eq!(out.as_ptr() as usize, pointer);
        assert_eq!(out.capacity(), capacity);
        assert_eq!(out.len(), 1201);
        for (i, header) in out.iter().enumerate() {
            assert_eq!(header.payload, [i; 13]);
            assert_eq!(*header.anchor, 7);
        }
    }

    #[test]
    fn in_place_error_returns_the_first_error_and_drops_the_rest() {
        #[derive(Debug)]
        struct ErrorDrop(usize, Arc<AtomicUsize>);
        impl std::fmt::Display for ErrorDrop {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "error {}", self.0)
            }
        }
        impl std::error::Error for ErrorDrop {}
        impl Drop for ErrorDrop {
            fn drop(&mut self) {
                self.1.fetch_add(1, Ordering::Relaxed);
            }
        }
        let drops = Arc::new(AtomicUsize::new(0));
        let anchor = 7;
        let items = (0..5)
            .map(|i| {
                if i == 2 || i == 4 {
                    Err(anyhow::Error::new(ErrorDrop(i, drops.clone())))
                } else {
                    Ok(CollectHeader {
                        anchor: &anchor,
                        payload: [i; 13],
                    })
                }
            })
            .collect();
        let error = unwrap_results(items).unwrap_err();
        assert_eq!(error.to_string(), "error 2");
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        drop(error);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn parallel_error_keeps_index_order_and_drops_every_owned_value_once() {
        use rayon::iter::{IntoParallelIterator, ParallelIterator};
        #[derive(Debug)]
        struct ValueDrop(Arc<AtomicUsize>);
        impl Drop for ValueDrop {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let drops = Arc::new(AtomicUsize::new(0));
        let visits = AtomicUsize::new(0);
        let error = par_collect_ok((0..5).into_par_iter().map(|i| {
            visits.fetch_add(1, Ordering::Relaxed);
            if i == 2 || i == 4 {
                anyhow::bail!("error {i}");
            }
            Ok(ValueDrop(drops.clone()))
        }))
        .unwrap_err();
        assert_eq!(error.to_string(), "error 2");
        assert_eq!(visits.load(Ordering::Relaxed), 5);
        assert_eq!(drops.load(Ordering::Relaxed), 3);
    }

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
    fn only_the_latest_allocation_grows_and_its_tail_is_zero() {
        let storage = LinkStorage::new();
        storage.with_arena(|arena| {
            let buf = arena.alloc(13);
            buf.fill(0xff);
            // SAFETY: all resize inputs below are complete allocations with no
            // tail borrows; only the first 13 bytes of buf were dirtied.
            let buf = unsafe { arena.grow_last(buf, 100) }.expect("room in the block");
            assert_eq!(buf.len(), 100);
            assert!(buf[..13].iter().all(|&b| b == 0xff) && buf[13..].iter().all(|&b| b == 0));
            let buf = unsafe { arena.shrink_last(buf, 20, 20) };
            let next = arena.alloc(8);
            assert!(
                unsafe { arena.grow_last(buf, 40) }.is_err(),
                "no longer the latest"
            );
            assert!(unsafe { arena.grow_last(next, 16) }.is_ok());
        });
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
            let mut addresses = pool
                .broadcast(|_| storage.with_arena(|arena| arena.alloc(8).as_mut_ptr() as usize));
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
        for (workers, block_bytes) in [(8, 256 * 1024), (16, 512 * 1024), (8, 8 << 20)] {
            let storage = LinkStorage::new();
            let seed = Arc::new(
                CompactArenaSeed::reserve_with_block(storage.clone(), workers, block_bytes)
                    .unwrap(),
            );
            let start = seed.clone();
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .start_handler(move |index| start.install_worker(index))
                .build()
                .unwrap();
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
            let jobs: Vec<_> = (0..8u8)
                .map(|index| {
                    let (storage, seed, barrier) = (&storage, &seed, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        seed.install_worker(0);
                        let bytes = storage.with_arena(|arena| arena.alloc(8));
                        bytes.fill(index);
                        (index, bytes)
                    })
                })
                .collect();
            jobs.into_iter()
                .map(|job| job.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            buffers
                .iter()
                .filter(|(_, bytes)| bytes.as_ptr() as usize == seed.base)
                .count(),
            1
        );
        for (index, bytes) in buffers {
            assert!(bytes.iter().all(|&byte| byte == index));
        }
    }

    #[test]
    fn compact_seed_owns_mapping_until_its_last_storage_handle_drops() {
        let storage = LinkStorage::new();
        let weak = storage.downgrade();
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
        let counter = Arc::new(bald_arena_counter::ArenaCounter::new());
        let measured = LinkStorage::new().with_arena_counter(counter.clone());
        measured.with_arena(|arena| {
            let _ = arena.alloc(13);
            let _ = arena.alloc(7);
        });
        assert_eq!(counter.total(), 20);
        let ordinary = LinkStorage::new();
        ordinary.with_arena(|arena| {
            let _ = arena.alloc(64);
        });
        assert_eq!(counter.total(), 20);
    }

    #[test]
    fn arena_box_runs_nested_destructors_when_link_storage_drops() {
        struct Probe(Arc<AtomicUsize>);
        impl Drop for Probe {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let drops = Arc::new(AtomicUsize::new(0));
        {
            let storage = LinkStorage::new();
            let _probe = storage.with_arena(|arena| arena.boxed(Probe(drops.clone())));
            assert_eq!(drops.load(Ordering::Relaxed), 0);
        }
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn arena_box_can_be_destroyed_by_a_different_thread() {
        struct Probe(Arc<std::sync::Mutex<Option<std::thread::ThreadId>>>);
        impl Drop for Probe {
            fn drop(&mut self) {
                *self.0.lock().unwrap() = Some(std::thread::current().id());
            }
        }
        let dropped_on = Arc::new(std::sync::Mutex::new(None));
        let storage = LinkStorage::new();
        storage.with_arena(|arena| {
            arena.boxed(Probe(dropped_on.clone()));
        });
        let thread = std::thread::spawn(move || {
            drop(storage);
            std::thread::current().id()
        })
        .join()
        .unwrap();
        assert_eq!(*dropped_on.lock().unwrap(), Some(thread));
    }
}
