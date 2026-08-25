use anyhow::Result;
use std::mem::{align_of, size_of};

/// A thread-local bump arena handing out leaked, 8-byte-aligned byte ranges.
/// Archive members are only 2-byte aligned, so each object's small structural
/// tables (headers/symbols/relocations) must be copied to a naturally-aligned
/// buffer before we can `Pod`-cast them. A busy link copies ~10k such tables;
/// giving each its own `Vec::leak` meant ~10k allocator round-trips. Bumping
/// from a few large leaked blocks instead keeps the copy volume identical while
/// collapsing the allocation count to a handful per thread. Parsing runs under
/// rayon, so the arena is thread-local; blocks are never freed (a linker leaks
/// intentionally — see the module docs).
/// Interior mutability via two `Cell` bump pointers rather than a
/// `RefCell<&mut [u8]>`: the arena is on the per-file hot path (~10 allocs
/// per input file), and the borrow-flag bookkeeping plus the take/split_at
/// slice reconstruction measured ~50 instructions per call — for a pointer
/// bump. `Cell<*mut u8>` gets the fast path down to load/compare/store.
struct AlignArena {
    /// Next free byte of the current block. Always 8-aligned; dangling (not
    /// null — zero-length allocs return it as a slice pointer) at startup.
    cur: std::cell::Cell<*mut u8>,
    /// One past the end of the current block.
    end: std::cell::Cell<*mut u8>,
}

impl AlignArena {
    /// Block size: one transparent huge page. Input bytes stream through this
    /// arena (small files are read into it — see `mmap_input`), so the write
    /// traffic is megabytes per link; with 4 KiB pages every block cost ~500
    /// anonymous page faults under memcpy. A 2 MiB-aligned, MADV_HUGEPAGE
    /// block takes a single fault instead (when THP is available; otherwise
    /// it degrades to ordinary pages with no correctness impact).
    const BLOCK: usize = 2 * 1024 * 1024;
    const WIDE_POOL: usize = 32;

    const fn new() -> Self {
        let dangling = std::ptr::dangling_mut::<u64>().cast::<u8>();
        AlignArena {
            cur: std::cell::Cell::new(dangling),
            end: std::cell::Cell::new(dangling),
        }
    }

    /// Reserve `len` bytes, 8-byte aligned and zero-filled. The returned slice
    /// is exactly `len` bytes; any padding up to the 8-byte bump boundary stays
    /// within the block and zeroed.
    #[inline]
    fn alloc(&self, len: usize) -> &'static mut [u8] {
        ARENA_TOTAL.fetch_add(len, std::sync::atomic::Ordering::Relaxed);
        let need = len.div_ceil(8) * 8;
        let cur = self.cur.get();
        // The free tail; zero at startup (cur == end == dangling).
        if need > self.end.get() as usize - cur as usize {
            return self.alloc_slow(len);
        }
        // SAFETY: `cur..cur+need` lies inside the current leaked, zeroed
        // block and is never handed out again (the bump below).
        unsafe {
            self.cur.set(cur.add(need));
            std::slice::from_raw_parts_mut(cur, len)
        }
    }

    /// Start a fresh block and serve `len` from it. Any tail left in the old
    /// block is abandoned (at most a probe's worth — see `mmap_input`).
    #[cold]
    fn alloc_slow(&self, len: usize) -> &'static mut [u8] {
        let need = len.div_ceil(8) * 8;
        // A very wide pool can give dozens of workers only a handful of tiny
        // objects each. Paying the 2 MiB arena's aligned over-map, two trims,
        // and huge-page advice on every such worker creates a burst of VM
        // lock contention that costs more than their parser work. Give those
        // workers one compact block from a shared reservation; a worker that
        // fills it promotes to the regular THP-sized block on its next slow
        // allocation. Narrow pools keep the established one-block path, where
        // every worker has enough sustained work to amortize it.
        let first = std::ptr::eq(self.cur.get(), std::ptr::dangling_mut::<u64>().cast::<u8>());
        let compact = COMPACT_WIDE_ARENA.load(std::sync::atomic::Ordering::Relaxed);
        let compact_first = first
            && compact
            && need <= COMPACT_ARENA_BLOCK
            && rayon::current_num_threads() > Self::WIDE_POOL;
        let block = if compact_first {
            compact_arena_block().unwrap_or_else(|| Self::map_block(Self::BLOCK))
        } else {
            Self::map_block(need.max(Self::BLOCK))
        };
        let start = block.as_mut_ptr();
        // SAFETY: fresh block of at least `need` bytes.
        unsafe {
            self.end.set(start.add(block.len()));
            self.cur.set(start.add(need));
            std::slice::from_raw_parts_mut(start, len)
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
    fn shrink_last(
        &self,
        buf: &'static mut [u8],
        used: usize,
        dirtied: usize,
    ) -> &'static mut [u8] {
        let need_old = buf.len().div_ceil(8) * 8;
        let need_new = used.div_ceil(8) * 8;
        debug_assert!(dirtied <= buf.len() && used <= dirtied);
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
    /// naturally aligned ranges. The block is deliberately never unmapped
    /// (the arena hands out `&'static` ranges; a linker leaks by design).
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
    fn map_block(bytes: usize) -> &'static mut [u8] {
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
                    return std::slice::from_raw_parts_mut(raw as *mut u8, bytes);
                }
            }
            let words: &'static mut [u64] = Vec::leak(vec![0u64; bytes.div_ceil(8)]);
            return &mut bytemuck::cast_slice_mut(words)[..bytes];
        }
        let size = bytes.next_multiple_of(HUGE);
        unsafe {
            let raw = libc::mmap(
                std::ptr::null_mut(),
                size + HUGE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if raw == libc::MAP_FAILED {
                // Fall back to the allocator; 8-byte alignment still holds.
                let words: &'static mut [u64] = Vec::leak(vec![0u64; size / 8]);
                return bytemuck::cast_slice_mut(words);
            }
            let addr = (raw as usize).next_multiple_of(HUGE);
            if addr > raw as usize {
                libc::munmap(raw, addr - raw as usize);
            }
            let tail = (raw as usize + size + HUGE) - (addr + size);
            if tail > 0 {
                libc::munmap((addr + size) as *mut libc::c_void, tail);
            }
            Self::advise_huge(addr as *mut libc::c_void, size);
            std::slice::from_raw_parts_mut(addr as *mut u8, size)
        }
    }

    /// Windows equivalent of the anonymous mmap path above. `VirtualAlloc`
    /// returns committed, demand-zero memory without eagerly touching it, so
    /// the arena keeps the same one-pass behavior as Unix instead of paying
    /// for `vec![0; size]` before the parser writes into the block.
    #[cfg(windows)]
    fn map_block(bytes: usize) -> &'static mut [u8] {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
        };

        let size = bytes.next_multiple_of(64 * 1024);
        let raw = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                size,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        if raw.is_null() {
            let words: &'static mut [u64] = Vec::leak(vec![0u64; size.div_ceil(8)]);
            return &mut bytemuck::cast_slice_mut(words)[..size];
        }
        // SAFETY: VirtualAlloc returned a private, writable, demand-zero
        // allocation of exactly `size` bytes. The linker intentionally leaks
        // arena blocks on every platform.
        unsafe { std::slice::from_raw_parts_mut(raw.cast::<u8>(), size) }
    }
}

/// Total bytes ever handed out by all arenas (diagnostic; see BALD_MEM).
pub static ARENA_TOTAL: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static COMPACT_WIDE_ARENA: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static RANDOM_MMAP_INPUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const COMPACT_ARENA_BLOCK: usize = 256 * 1024;
const COMPACT_ARENA_REGION: usize = 64 * 1024 * 1024;
static COMPACT_ARENA_BASE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
static COMPACT_ARENA_TOP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Use a compact first per-thread arena when a very wide, byte-light
/// link is likely to hand each worker only a few tiny objects.
pub fn configure_compact_wide_arena(enabled: bool) {
    COMPACT_WIDE_ARENA.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Suppress speculative file readahead for giant sparse-access links. Their
/// selected archive members are copied in output order, not archive order;
/// normal sequential readahead therefore creates pages that no nearby worker
/// consumes and contends with output page-cache insertion.
pub fn configure_random_mmap_input(enabled: bool) {
    RANDOM_MMAP_INPUT.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Carve one zero-filled first block from a single process-wide reservation.
/// The link is one-shot and blocks are disjoint, so they need neither headers
/// nor reclamation. This turns one mmap per lightly used worker into one mmap
/// for the whole wide pool.
fn compact_arena_block() -> Option<&'static mut [u8]> {
    let base = *COMPACT_ARENA_BASE.get_or_init(map_compact_arena);
    if base == 0 {
        return None;
    }
    let offset = COMPACT_ARENA_TOP
        .fetch_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |offset| {
                offset
                    .checked_add(COMPACT_ARENA_BLOCK)
                    .filter(|&next| next <= COMPACT_ARENA_REGION)
            },
        )
        .ok()?;
    // SAFETY: fetch_add hands each caller one disjoint block inside a leaked
    // anonymous mapping. Fresh anonymous pages satisfy the arena's zero-fill
    // invariant and the 256 KiB stride preserves its 8-byte alignment.
    unsafe {
        Some(std::slice::from_raw_parts_mut(
            (base + offset) as *mut u8,
            COMPACT_ARENA_BLOCK,
        ))
    }
}

#[cfg(unix)]
fn map_compact_arena() -> usize {
    unsafe {
        let raw = libc::mmap(
            std::ptr::null_mut(),
            COMPACT_ARENA_REGION,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if raw == libc::MAP_FAILED {
            0
        } else {
            raw as usize
        }
    }
}

#[cfg(windows)]
fn map_compact_arena() -> usize {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
    };
    unsafe {
        VirtualAlloc(
            std::ptr::null_mut(),
            COMPACT_ARENA_REGION,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        ) as usize
    }
}

thread_local! {
    static ALIGN_ARENA: AlignArena = const { AlignArena::new() };
}

pub fn arena_alloc(len: usize) -> &'static mut [u8] {
    ALIGN_ARENA.with(|arena| arena.alloc(len))
}

pub fn arena_shrink_last(buf: &'static mut [u8], used: usize, dirtied: usize) -> &'static mut [u8] {
    ALIGN_ARENA.with(|arena| arena.shrink_last(buf, used, dirtied))
}

pub fn random_mmap_input() -> bool {
    RANDOM_MMAP_INPUT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Copy bytes into a leaked 8-byte-aligned buffer. Used for archive members,
/// which the ar format only aligns to 2 bytes — our zero-copy `Pod` casts
/// need natural alignment. Members that happen to be aligned skip this.
pub fn aligned_static_copy(data: &[u8]) -> &'static [u8] {
    ALIGN_ARENA.with(|a| {
        let buf = a.alloc(data.len());
        buf.copy_from_slice(data);
        &*buf
    })
}

/// Move a value into the arena and return a leaked reference to it. Like
/// `Box::leak(Box::new(val))` without the allocator round-trip — used for
/// the per-file `ObjectFile`s that travel through the input pipeline (the
/// enums stay pointer-sized) and never need freeing.
pub fn arena_box<T>(val: T) -> &'static mut T {
    const {
        assert!(
            align_of::<T>() <= 8,
            "arena_box: alignment above 8 unsupported"
        );
    }
    ALIGN_ARENA.with(|a| {
        let bytes = a.alloc(size_of::<T>());
        // SAFETY: fresh, exclusive, suitably aligned arena memory; the value
        // is moved in before the reference is formed.
        unsafe {
            let ptr = bytes.as_mut_ptr().cast::<T>();
            ptr.write(val);
            &mut *ptr
        }
    })
}

/// Bump-allocate a leaked ZEROED slice without writing it: arena blocks are
/// fresh anonymous mappings and the bump pointer never moves backwards, so
/// every byte handed out is virgin kernel-zeroed memory. This skips the
/// userspace fill pass only — the kernel still zeroes each page at first
/// touch — so it saves one of two passes over the allocation, not both.
pub fn arena_slice_zeroed<T: Copy + bytemuck::Zeroable>(len: usize) -> &'static mut [T] {
    const {
        assert!(
            align_of::<T>() <= 8,
            "arena_slice_zeroed: alignment above 8 unsupported"
        );
    }
    ALIGN_ARENA.with(|a| {
        let bytes = a.alloc(len * size_of::<T>());
        // SAFETY: fresh, aligned, never-reused arena memory; anonymous-map
        // virgin pages are zero, and T: Zeroable makes all-zero bytes a
        // valid T.
        unsafe { std::slice::from_raw_parts_mut(bytes.as_mut_ptr().cast::<T>(), len) }
    })
}

/// Bump-allocate uninitialized slots for builders that write a prefix once
/// and expose only that initialized prefix. Keeping the element type wrapped
/// in `MaybeUninit` makes the allocation itself safe; the caller must prove
/// initialization before casting any part to `T`.
pub fn arena_slice_uninit<T>(len: usize) -> &'static mut [std::mem::MaybeUninit<T>] {
    const {
        assert!(
            align_of::<T>() <= 8,
            "arena_slice_uninit: alignment above 8 unsupported"
        );
    }
    ALIGN_ARENA.with(|a| {
        let bytes = a.alloc(len * size_of::<T>());
        // SAFETY: the arena returned fresh, 8-byte-aligned storage of exactly
        // the requested size. `MaybeUninit<T>` permits arbitrary contents.
        unsafe {
            std::slice::from_raw_parts_mut(
                bytes.as_mut_ptr().cast::<std::mem::MaybeUninit<T>>(),
                len,
            )
        }
    })
}

/// Bump-allocate uninitialized slots and touch one byte per 4 KiB span in
/// allocation order. Counting-sort scatters can then initialize every slot
/// without paying either a full-value fill or random first-touch faults. At
/// most one unaligned trailing page is left for the scatter to touch.
#[inline]
pub fn arena_slice_sparse_prefault<T>(len: usize) -> &'static mut [std::mem::MaybeUninit<T>] {
    let slice = arena_slice_uninit::<T>(len);
    let bytes = std::mem::size_of_val(slice);
    for off in (0..bytes).step_by(4096) {
        // SAFETY: `off` is within the allocated MaybeUninit byte range.
        unsafe {
            std::ptr::write_volatile(slice.as_mut_ptr().cast::<u8>().add(off), 0);
        }
    }
    slice
}

/// allocator-api2 Allocator backed by the leaked thread-local arena, for
/// hash tables that live to the end of the link (resolve's interning
/// shards, COMDAT dedup). The glibc heap serves such tables from plain
/// 4K-faulting pages — tens of MB of table costs >10k page faults per
/// link, most of resolve's kernel time — while arena blocks are
/// MADV_HUGEPAGE and fault ~500x less often. Deallocation is a no-op
/// (a grow leaks the old table; the arena is leaked by design).
#[derive(Clone, Copy, Default)]
pub struct ArenaAlloc;

unsafe impl allocator_api2::alloc::Allocator for ArenaAlloc {
    fn allocate(
        &self,
        layout: std::alloc::Layout,
    ) -> Result<std::ptr::NonNull<[u8]>, allocator_api2::alloc::AllocError> {
        // The arena hands out 8-aligned memory; hashbrown's group scans
        // want 16. Over-allocate and round the pointer up — the slack is
        // arena-leaked like everything else.
        let align = layout.align();
        if align > 16 {
            return Err(allocator_api2::alloc::AllocError);
        }
        let extra = align.saturating_sub(8);
        let raw = ALIGN_ARENA.with(|a| a.alloc(layout.size() + extra));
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

/// Bump-allocate a leaked slice of `len` copies of `fill` from the arena.
/// The malloc-free replacement for the per-file `vec![fill; n]` tables that
/// live for the rest of the link anyway: a glibc malloc + eventual free pair
/// per file was ~a third of the link's single-core instructions in aggregate.
/// Thread-local under rayon, so parallel builders never contend.
pub fn arena_slice<T: Copy>(len: usize, fill: T) -> &'static mut [T] {
    const {
        assert!(
            align_of::<T>() <= 8,
            "arena_slice: alignment above 8 unsupported"
        );
    }
    ALIGN_ARENA.with(|a| {
        let bytes = a.alloc(len * size_of::<T>());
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
    })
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
