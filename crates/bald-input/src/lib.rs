//! Input file loading and zero-copy object file parsing.
//!
//! Files are mmapped and intentionally leaked: a linker is a short-lived
//! process and the kernel reclaims everything at exit. Leaking gives us
//! `&'static [u8]` views, which keeps every downstream data structure free of
//! lifetime plumbing and lets us share slices across rayon tasks with zero
//! overhead. mold does the same thing (it never frees input buffers).

use anyhow::{Context, Result, bail};
use memmap2::Mmap;
use rayon::prelude::*;
use std::fs::File;
use std::mem::size_of;
use std::path::{Path, PathBuf};

pub mod archive;
pub mod cache;
pub mod elf32;

/// The --incremental slot rule (see bald-layout-bin::incremental_slot,
/// which delegates here). Lives in this lowest-layer crate because the
/// cache's size-drift patcher must recompute the exact same quantized
/// slot: a patch is sound only while slot(new) == slot(old).
pub fn incremental_slot_of(size: u64) -> u64 {
    if size == 0 {
        return 0;
    }
    // 1-1.5-2 ladder (64, 96, 128, 192, 256, 384, ...): the smallest rung
    // that fits the section plus 50% + 48 bytes of headroom. The ladder —
    // rather than plain rounding — keeps the growth tolerance PROPORTIONAL
    // at every size (~22-33%): a fixed alignment quantum left a 20-byte
    // function 3 bytes of drift room and a 10 KB function 40, both useless.
    let need = size + size / 2 + 48;
    let mut v = 64u64;
    loop {
        if v >= need {
            return v;
        }
        let v2 = v + v / 2;
        if v2 >= need {
            return v2;
        }
        v *= 2;
    }
}
use archive::{ARCHIVE_MAGIC, THIN_MAGIC};

/// Per-global parse product: name length + deterministic routing sample +
/// keyed identity hash. `#[repr(C)]` + Pod so the
/// warm-relink cache can serialize the table as raw bytes and serve it
/// back zero-copy from its mmap.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
pub struct GsymMeta {
    pub len: u32,
    pub _pad: u32,
    pub h: u64,
    pub c: u64,
}

/// Shared width of the name-route partitions used by resolution and COMDAT.
pub const NAME_SHARDS: usize = 16;
static COMDAT_OFFSETS_ZERO: [u32; NAME_SHARDS + 1] = [0; NAME_SHARDS + 1];

/// Parse-time COMDAT descriptor. Dedup needs only the deterministic shard,
/// keyed identity, signature length, and member list — retaining the full
/// route hash plus a fat signature slice made every record 48 bytes for data
/// that was never read again.
#[derive(Clone, Copy)]
pub struct ComdatGroup {
    pub confirm: u64,
    pub content: &'static [u32],
    pub sig_len: u32,
    pub shard: u8,
}

const _: [(); 32] = [(); std::mem::size_of::<ComdatGroup>()];
use bald_args::{Input, InputKind};
use bald_elf::*;

/// Merge RISC-V processor flags according to the ELF psABI. Capability bits
/// accumulate, while fields that select an incompatible calling convention
/// must match. Unknown bits are deliberately treated as ABI selectors: until
/// their merge rule is known, accepting a disagreement would be unsafe.
pub fn merge_riscv_eflags(flags: impl IntoIterator<Item = u32>) -> Result<u32> {
    let union_mask = EF_RISCV_RVC | EF_RISCV_TSO;
    let abi_mask = EF_RISCV_FLOAT_ABI | EF_RISCV_RVE | EF_RISCV_RV64ILP32;
    let mut flags = flags.into_iter();
    let Some(first) = flags.next() else {
        return Ok(0);
    };
    let mut merged = first;
    for next in flags {
        if (first ^ next) & EF_RISCV_FLOAT_ABI != 0 {
            bail!("incompatible RISC-V floating-point ABIs in input files");
        }
        if (first ^ next) & EF_RISCV_RVE != 0 {
            bail!("cannot link RISC-V base and embedded ABIs together");
        }
        if (first ^ next) & EF_RISCV_RV64ILP32 != 0 {
            bail!("cannot link RISC-V LP64 and RV64ILP32 ABIs together");
        }
        let known = union_mask | abi_mask;
        if (first ^ next) & !known != 0 {
            bail!("incompatible unknown RISC-V ELF header flags");
        }
        merged |= next & union_mask;
    }
    Ok(merged)
}

/// Processor-specific flags for the output image/object.
pub fn merged_e_flags(files: &[FileRef], arch: Arch) -> Result<u32> {
    let matching = files
        .iter()
        .filter(|f| f.e_machine == arch.e_machine())
        .map(|f| f.e_flags);
    if arch == Arch::Riscv64 {
        merge_riscv_eflags(matching)
    } else {
        Ok(matching.into_iter().next().unwrap_or(0))
    }
}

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

/// Files at or below this size are `read` into an arena instead of mmapped.
/// mmap takes the process-wide mmap_lock in the kernel, so parallel mmaps of
/// thousands of small objects serialize — and every byte the link later
/// touches pays a page fault on top. A plain read has neither cost (measured
/// >2x faster over 2000 small objects, before counting the avoided faults).
/// > Large files — archives above all — keep mmap: their unused members' pages
/// > are never faulted in at all, which reading would forfeit.
/// > Size of the optimistic read when the caller deliberately skipped stat.
/// > An object that exceeds this probe will be mmapped, so every speculative
/// > byte is otherwise wasted. This also tells the driver when the sampled
/// > input shape is large enough to prefer one size lookup over probing.
pub const SMALL_READ_LIMIT: u64 = 4 * 1024;
const PROBE: usize = SMALL_READ_LIMIT as usize;

/// Once a file size is already known, objects through this larger limit are
/// read directly into the arena. There is no abandoned probe in this mode:
/// it avoids a contended mmap plus later page faults at the cost of copying
/// only bytes that the parser will consume.
const KNOWN_READ_LIMIT: usize = 16 * 1024;

/// `mmap_input` plus the file's mtime in nanoseconds, for the warm-relink
/// cache key. The fstat is on the already-open fd (no path walk) and is
/// skipped on cache-disabled tiny-object-shaped links. Large-file-shaped
/// links deliberately use it as their one size lookup; that size is passed
/// to mmap so it never becomes a second statx.
pub fn mmap_input_meta(path: &Path) -> Result<(&'static [u8], u64)> {
    mmap_input_meta_mode(path, false)
}

fn mmap_input_meta_mode(path: &Path, prefer_known_len: bool) -> Result<(&'static [u8], u64)> {
    let path = &*remapped(path);
    let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    // Cache-enabled links already need metadata for the identity ledger. A
    // large-file-shaped cold link may request it too: one fstat then chooses
    // exact-read vs mmap, and the known mmap length suppresses memmap2's own
    // fstat. Tiny-object links leave this unset and keep the stat-free probe.
    let meta = (cache::enabled() || prefer_known_len)
        .then(|| file.metadata().ok())
        .flatten();
    let mtime_ns = if cache::enabled() {
        meta.as_ref().map(|m| metadata_identity(m).1).unwrap_or(0)
    } else {
        0
    };
    let known_len = meta.and_then(|m| usize::try_from(m.len()).ok());
    let data = mmap_opened(path, file, known_len)?;
    // Null-link ledger: every file the link consumes, with the identity the
    // next invocation will re-check (see cache::try_null_link).
    cache::note_input(&path.to_string_lossy(), data, mtime_ns);
    Ok((data, mtime_ns))
}

/// `--dependency-file`: the paths this link opened, in the order it opened
/// them.
///
/// A build system re-runs the link when an input changed, and to do that it
/// has to be told what the inputs were — including the ones only the linker
/// knows, the archives and shared objects a `-l` resolved to. Recording is
/// off unless the flag asked for it, so an ordinary link never takes the
/// lock.
static DEPS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
static RECORD_DEPS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static VERBOSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `--verbose`: report every file the link opens, and every path it tried
/// and did not find.
pub fn verbose_opens() {
    VERBOSE.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// `--remap-inputs`: a rule set that rewrites an input path just before it is
/// opened. Installed by the driver, which owns the glob matcher; the input
/// layer only needs to know that every open goes through it.
type Remap = Box<dyn Fn(&Path) -> Option<PathBuf> + Send + Sync>;
static REMAP: std::sync::OnceLock<Remap> = std::sync::OnceLock::new();

pub fn set_input_remap(remap: Remap) {
    let _ = REMAP.set(remap);
}

/// The path an open should actually use. Nothing is installed on an ordinary
/// link, so this is one relaxed load and a branch.
fn remapped(path: &Path) -> std::borrow::Cow<'_, Path> {
    match REMAP.get().and_then(|remap| remap(path)) {
        Some(to) => {
            if VERBOSE.load(std::sync::atomic::Ordering::Relaxed) {
                eprintln!(
                    "bald: remapping {} to {}",
                    path.display(),
                    to.display()
                );
            }
            std::borrow::Cow::Owned(to)
        }
        None => std::borrow::Cow::Borrowed(path),
    }
}

pub fn record_dependencies() {
    RECORD_DEPS.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Every path opened since recording began, first occurrence only.
pub fn dependencies() -> Vec<PathBuf> {
    let mut seen = rustc_hash::FxHashSet::default();
    DEPS.lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .filter(|p| seen.insert((*p).clone()))
        .cloned()
        .collect()
}

pub fn mmap_input(path: &Path) -> Result<&'static [u8]> {
    let path = &*remapped(path);
    let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    mmap_opened(path, file, None)
}

fn mmap_opened(path: &Path, file: File, known_len: Option<usize>) -> Result<&'static [u8]> {
    if RECORD_DEPS.load(std::sync::atomic::Ordering::Relaxed) {
        DEPS.lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(path.to_path_buf());
    }
    if VERBOSE.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!("bald: attempt to open {} succeeded", path.display());
    }
    let staged = match known_len {
        // Passing a known length to MmapOptions below suppresses its fstat;
        // below the cutoff it also turns the old probe+EOF read into one
        // exact read.
        Some(len) if len <= KNOWN_READ_LIMIT => {
            ALIGN_ARENA.with(|a| -> std::io::Result<Option<&'static [u8]>> {
                let buf = a.alloc(len);
                let n = read_full(&file, buf)?;
                if n != len {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "input changed size while being read",
                    ));
                }
                Ok(Some(a.shrink_last(buf, n, n)))
            })
        }
        Some(_) => Ok(None),
        // Tiny-object-shaped links avoid a stat entirely. A failed optimistic
        // read is abandoned: rewinding it would have to zero the bytes pread
        // just dirtied before the arena can safely reuse them.
        None => ALIGN_ARENA.with(|a| -> std::io::Result<Option<&'static [u8]>> {
            let buf = a.alloc(PROBE + 1);
            let n = read_full(&file, buf)?;
            if n <= PROBE {
                return Ok(Some(a.shrink_last(buf, n, n)));
            }
            Ok(None)
        }),
    };
    match staged {
        Ok(Some(data)) => return Ok(data),
        Ok(None) => {}
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
    // Opening inputs does not scale, and it is worth knowing by how much:
    // instrumented on the mold self-link (715 inputs), the SUMMED per-input
    // work is 36.99 ms at one thread, 52.00 at four and 117.46 at sixteen —
    // the same work costs 3.18x more CPU when sixteen workers do it. Each
    // `mmap` takes the process's mmap_lock in WRITE mode, which blocks every
    // other worker's page faults. That is the effect `pool::install_sized`
    // is sizing around.
    //
    // Serialising the syscall was tried: a global mutex here cuts the summed
    // work (77.29 -> 67.17 ms) and even the expand phase's own wall clock
    // (6.13 -> 5.17 ms), but LOSES on the full link — paired A/B, n=21,
    // median ratio 1.111 on W6 and 1.004 on W10, with a 3-input control at
    // 0.999. Serialising 715 syscalls puts ~1.4 ms on the critical path to
    // remove contention the pool was already overlapping. A bounded gate
    // A BOUNDED gate was then tested too — round-robin over N mutexes so N
    // threads may enter `mmap` at once, swept N = 1, 2, 4, 8 against
    // ungated, n=13 paired. Ungated wins or ties everywhere: on W6
    // 1.000 against 1.671 / 1.443 / 1.755 / 1.066, on W10 1.000 against
    // 1.155 / 0.992 / 1.049 / 1.056. The best gated result is 0.992, inside
    // the noise. The contention is real but the pool already overlaps it;
    // every way of throttling the syscall costs the critical path more than
    // it recovers.
    // SAFETY: standard mmap caveat — the mapping is UB if the file is
    // concurrently truncated. Every linker accepts this.
    let mmap = match known_len {
        Some(len) => unsafe { memmap2::MmapOptions::new().len(len).map(&file) },
        None => unsafe { Mmap::map(&file) },
    }
    .with_context(|| format!("cannot mmap {}", path.display()))?;
    #[cfg(target_os = "linux")]
    if RANDOM_MMAP_INPUT.load(std::sync::atomic::Ordering::Relaxed) {
        unsafe {
            libc::madvise(
                mmap.as_ptr() as *mut libc::c_void,
                mmap.len(),
                libc::MADV_RANDOM,
            );
        }
    }
    // Explicit WILLNEED/POPULATE advice was measured slower: each per-file
    // call takes mmap_lock while the other workers are mapping and faulting.
    // Demand paging plus the kernel's normal readahead wins here.
    Ok(Box::leak(Box::new(mmap)))
}

/// Read from the start of `file` via pread until `buf` is full or EOF,
/// returning the byte count. Tolerates short reads.
fn read_full(file: &File, buf: &mut [u8]) -> std::io::Result<usize> {
    read_at_full(file, buf, 0)
}

/// pread into `buf` starting at file offset `off` until full or EOF,
/// returning the byte count. Tolerates short reads.
fn read_at_full(file: &File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    let mut done = 0usize;
    while done < buf.len() {
        #[cfg(unix)]
        let n = {
            use std::os::unix::fs::FileExt;
            file.read_at(&mut buf[done..], off + done as u64)?
        };
        #[cfg(windows)]
        let n = {
            use std::os::windows::fs::FileExt;
            file.seek_read(&mut buf[done..], off + done as u64)?
        };
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

/// Cast a byte range of `data` to a slice of `T`, validating bounds. Never
/// fails on alignment: if the range is already naturally aligned (the common
/// case, and always so for command-line objects and aligned archive members)
/// it borrows in place; otherwise it copies just this table into a leaked
/// 8-byte-aligned buffer. This lets a 2-byte-aligned archive member keep its
/// bulk section *content* borrowed from the original mmap while only its small
/// structural tables (headers/symbols/relocations) are copied — replacing the
/// old whole-member copy, which duplicated megabytes of alignment-agnostic
/// debug bytes for nothing.
fn aligned_slice<T: bytemuck::Pod>(
    data: &'static [u8],
    offset: u64,
    count: usize,
    what: &str,
) -> Result<&'static [T]> {
    let offset = offset as usize;
    let len = count.checked_mul(size_of::<T>()).context("size overflow")?;
    let end = offset.checked_add(len).context("offset overflow")?;
    if end > data.len() {
        bail!(
            "{what} out of bounds (offset {offset}, len {len}, file size {})",
            data.len()
        );
    }
    let bytes = &data[offset..end];
    match bytemuck::try_cast_slice(bytes) {
        Ok(s) => Ok(s),
        // Misaligned: copy this range into an aligned buffer and cast that.
        Err(_) => Ok(bytemuck::cast_slice(aligned_static_copy(bytes))),
    }
}

/// The string-table bytes from `offset` onward, *not* NUL-terminated. For
/// prefix tests (`.starts_with`) that only inspect the first few bytes, this
/// skips the SIMD NUL scan `c_str` would run over the whole name — worth it
/// when checking every section name (LTO / .zdebug_ probes) across every file.
#[inline]
fn name_at(strtab: &[u8], offset: u32) -> &[u8] {
    strtab.get(offset as usize..).unwrap_or(&[])
}

/// Marker in `sec_name_lens` for a section whose type makes its name
/// irrelevant to the normal link. In particular, relocation-section names
/// mirror their targets (`.rela.text.<long mangled name>`) but the relocation
/// table is reached through `sh_info`, never by that name. Keeping these lazy
/// avoids a full NUL scan over every mirrored name during parse. A cold or
/// diagnostic caller can still ask for one: `section_name` falls back to the
/// bounded scanner when it sees this marker.
const SEC_NAME_LAZY: u32 = u32::MAX;

#[inline]
fn section_name_is_lazy(sh_type: u32) -> bool {
    matches!(
        sh_type,
        SHT_NULL | SHT_SYMTAB | SHT_STRTAB | SHT_RELA | SHT_GROUP | SHT_LLVM_ADDRSIG
    )
}

/// Byte offset of the first NUL in `rest` (`rest.len()` if none). SSE2
/// compares 16 bytes in ~5 instructions where the SWAR word loop paid ~11 —
/// and separating "find the length" from "consume the bytes" lets the name
/// hash loops below run branch-free over a known length. Long mangled C++
/// names (the mold link averages ~100 bytes per global) are exactly the
/// regime where this pays; a first-word NUL still exits after one compare.
#[cfg(target_arch = "x86_64")]
type NulLenFn = unsafe fn(&[u8]) -> usize;

#[cfg(target_arch = "x86_64")]
static NUL_LEN_IMPL: std::sync::atomic::AtomicPtr<()> =
    std::sync::atomic::AtomicPtr::new(nul_len_resolve as *mut ());

#[inline]
fn nul_len(rest: &[u8]) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        // ELF string tables are required to end in NUL. Proving that byte is
        // present makes libc's IFUNC-selected strlen safe here; its assembly
        // scanner is more aggressively tuned than an intrinsic loop. Keep
        // the bounded implementation for malformed or synthetic slices.
        if rest.last() == Some(&0) {
            // SAFETY: the last-byte check proves a NUL exists within rest.
            return unsafe { libc::strlen(rest.as_ptr().cast()) };
        }
        // Dispatch through a self-patching function pointer. Only the first
        // call performs feature detection; subsequent calls are one relaxed
        // load plus an indirect call to the selected implementation.
        let implementation = NUL_LEN_IMPL.load(std::sync::atomic::Ordering::Relaxed);
        // SAFETY: NUL_LEN_IMPL is initialized and updated only from NulLenFn
        // values, whose code remains live for the duration of the process.
        let implementation: NulLenFn = unsafe { std::mem::transmute(implementation) };
        // SAFETY: the resolver selects an implementation supported by this
        // CPU, and both implementations bound their loads by rest.len().
        unsafe { implementation(rest) }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        rest.iter().position(|&b| b == 0).unwrap_or(rest.len())
    }
}

#[cfg(target_arch = "x86_64")]
#[cold]
unsafe fn nul_len_resolve(rest: &[u8]) -> usize {
    let implementation: NulLenFn = if std::arch::is_x86_feature_detected!("avx2") {
        nul_len_avx2
    } else {
        nul_len_sse2
    };
    NUL_LEN_IMPL.store(
        implementation as *mut (),
        std::sync::atomic::Ordering::Relaxed,
    );
    // SAFETY: the selected implementation is supported by this CPU, and its
    // loads are bounded by rest.len().
    unsafe { implementation(rest) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn nul_len_avx2(rest: &[u8]) -> usize {
    use core::arch::x86_64::*;
    // SAFETY: every load is bounded by its loop condition.
    unsafe {
        let p = rest.as_ptr();
        let zero = _mm256_setzero_si256();
        let mut i = 0;
        while i + 32 <= rest.len() {
            let v = _mm256_loadu_si256(p.add(i).cast());
            let m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, zero)) as u32;
            if m != 0 {
                return i + m.trailing_zeros() as usize;
            }
            i += 32;
        }
        if i + 16 <= rest.len() {
            let v = _mm_loadu_si128(p.add(i).cast());
            let m = _mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_setzero_si128())) as u32;
            if m != 0 {
                return i + m.trailing_zeros() as usize;
            }
            i += 16;
        }
        while i < rest.len() {
            if *p.add(i) == 0 {
                return i;
            }
            i += 1;
        }
        rest.len()
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn nul_len_sse2(rest: &[u8]) -> usize {
    use core::arch::x86_64::*;
    // SAFETY: every load is bounded by its loop condition.
    unsafe {
        let p = rest.as_ptr();
        let zero = _mm_setzero_si128();
        let mut i = 0;
        while i + 16 <= rest.len() {
            let v = _mm_loadu_si128(p.add(i).cast());
            let m = _mm_movemask_epi8(_mm_cmpeq_epi8(v, zero)) as u32;
            if m != 0 {
                return i + m.trailing_zeros() as usize;
            }
            i += 16;
        }
        while i < rest.len() {
            if *p.add(i) == 0 {
                return i;
            }
            i += 1;
        }
        rest.len()
    }
}

fn c_str(strtab: &[u8], offset: u32) -> &[u8] {
    let offset = offset as usize;
    if offset >= strtab.len() {
        return b"";
    }
    let rest = &strtab[offset..];
    &rest[..nul_len(rest)]
}

/// Multiplier for the deterministic name-route sample (a random odd 64-bit
/// constant, same spirit as FxHasher's).
const NAME_HASH_K: u64 = 0xf135_7aea_2e62_a9c5;

#[inline]
fn name_hash_finish(h: u64, len: usize) -> u64 {
    // xor-fold finalizer: shard selection and table masks use the LOW bits,
    // and a bare multiply leaves them correlated with the input's low bytes.
    let mut h = h ^ len as u64;
    h ^= h >> 32;
    h = h.wrapping_mul(NAME_HASH_K);
    h ^ (h >> 32)
}

/// Deterministic routing sample for symbol names.
///
/// Name identity is established by the independent keyed NH lane below; this
/// value only assigns a name to one of resolution's deterministic shards (and
/// the equivalent COMDAT partition). A full word-by-word hash was therefore
/// proportional work for a four-bit decision. Sample the beginning, middle,
/// end and length instead, then avalanche them. The keyed hash is used for
/// hash-table bucket placement, so even deliberately equal route samples do
/// not create a collision chain.
#[inline]
fn name_route_hash(name: &[u8]) -> u64 {
    let len = name.len();
    let (head, middle, tail) = if len >= 8 {
        // SAFETY: all three unaligned words lie within `name`.
        unsafe {
            let p = name.as_ptr();
            (
                u64::from_le(p.cast::<u64>().read_unaligned()),
                u64::from_le(p.add((len - 8) / 2).cast::<u64>().read_unaligned()),
                u64::from_le(p.add(len - 8).cast::<u64>().read_unaligned()),
            )
        }
    } else {
        let mut word = 0u64;
        for (i, &b) in name.iter().enumerate() {
            word |= (b as u64) << (i * 8);
        }
        (word, word, word)
    };
    let sampled = head
        ^ middle.rotate_left(42)
        ^ tail.rotate_left(21)
        ^ (len as u64).wrapping_mul(NAME_HASH_K);
    name_hash_finish(sampled, len)
}

/// NUL-terminated name at `offset` plus its deterministic routing sample.
pub fn c_str_hash(strtab: &[u8], offset: u32) -> (&[u8], u64) {
    let offset = offset as usize;
    if offset >= strtab.len() {
        return (b"", name_hash_finish(0, 0));
    }
    let rest = &strtab[offset..];
    let len = nul_len(rest);
    let name = &rest[..len];
    (name, name_route_hash(name))
}

/// Pack the final 1..7 bytes at `start` as a zero-extended little-endian
/// word. Once the complete input is at least one word long, an overlapping
/// load ending at `bytes.len()` is in bounds; shifting away the preceding
/// bytes avoids rebuilding the tail one byte at a time.
#[inline]
fn load_partial_word(bytes: &[u8], start: usize) -> u64 {
    let n = bytes.len() - start;
    debug_assert!(n > 0 && n < 8);
    if bytes.len() >= 8 {
        // SAFETY: the unaligned word is exactly the last eight bytes of the
        // slice. After little-endian conversion, its high `n` bytes are the
        // requested tail.
        let word = unsafe {
            u64::from_le(
                bytes
                    .as_ptr()
                    .add(bytes.len() - 8)
                    .cast::<u64>()
                    .read_unaligned(),
            )
        };
        word >> ((8 - n) * 8)
    } else {
        let mut word = 0u64;
        for (i, &b) in bytes.iter().enumerate() {
            word |= (b as u64) << (i * 8);
        }
        word
    }
}

/// `c_str_hash` plus the keyed identity hash (`name_confirm`). Names longer
/// than one NH chunk (8KB) fall back to `name_confirm`'s recursive path — the
/// confirm value must be bit-identical because probe-time equality compares
/// values from both producers.
pub fn c_str_hash2(strtab: &[u8], offset: u32) -> (&[u8], u64, u64) {
    let offset = offset as usize;
    if offset >= strtab.len() {
        return (b"", name_hash_finish(0, 0), name_confirm(b""));
    }
    let keys = nh_keys();
    let rest = &strtab[offset..];
    // Find the length first (SIMD), then run the keyed lane with no per-word
    // NUL tests. The deterministic route value samples three words after the
    // length is known instead of multiplying every word a second time.
    let len = nul_len(rest);
    let name = &rest[..len];
    let confirm = if len <= NH_CHUNK_WORDS * 8 {
        // The length check proves every complete pair indexes `keys`; keep
        // that invariant outside the hot loop instead of rechecking it for
        // each 16 bytes. Over-limit names discard this state and use the
        // recursive producer below, so do not walk them twice.
        let mut acc: u128 = 0;
        let mut wi = 0usize;
        let mut pending: Option<u64> = None;
        let mut i = 0;
        unsafe {
            let p = rest.as_ptr();
            // SAFETY: `i + 16 <= len <= rest.len()` bounds both reads, and
            // `len <= NH_CHUNK_WORDS * 8` bounds both key indices.
            while i + 16 <= len {
                let w0 = u64::from_le(p.add(i).cast::<u64>().read_unaligned());
                let w1 = u64::from_le(p.add(i + 8).cast::<u64>().read_unaligned());
                let a = w0.wrapping_add(*keys.get_unchecked(wi));
                let b = w1.wrapping_add(*keys.get_unchecked(wi + 1));
                acc = acc.wrapping_add((a as u128).wrapping_mul(b as u128));
                wi += 2;
                i += 16;
            }
            // SAFETY: `i + 8 <= len <= rest.len()` bounds the read.
            if i + 8 <= len {
                let x = u64::from_le(p.add(i).cast::<u64>().read_unaligned());
                nh_push(x, &mut wi, &mut pending, &mut acc, keys);
                i += 8;
            }
            if i < len {
                nh_push(
                    load_partial_word(name, i),
                    &mut wi,
                    &mut pending,
                    &mut acc,
                    keys,
                );
            }
        }
        nh_push(len as u64, &mut wi, &mut pending, &mut acc, keys);
        if pending.is_some() {
            nh_push(0, &mut wi, &mut pending, &mut acc, keys);
        }
        (acc as u64) ^ ((acc >> 64) as u64)
    } else {
        name_confirm(name)
    };
    (name, name_route_hash(name), confirm)
}

/// Route sample of an in-hand name slice, identical to what `c_str_hash`
/// returns for the same bytes. For the rare non-strtab names — --wrap
/// renames, --defsym, linker-defined symbols.
pub fn name_bytes_hash(name: &[u8]) -> u64 {
    name_route_hash(name)
}

// --- Keyed confirmation hash for symbol-name identity. ---------------------
//
// Every hash table keyed on symbol names uses the keyed lane below for bucket
// placement and identity. Confirming with memcmp is a full pass over the name
// — ~500k confirmations of ~100-byte
// mangled names on a large C++ link, almost all of them true matches
// (the same name defined in hundreds of objects), measured ~5% of the
// link. Confirming with the deterministic route sample alone would be
// unsound: it deliberately reads only three words, so colliding names are
// trivial to construct and a collision would mean silent misresolution.
//
// This lane closes that gap: an NH universal hash (the UMAC/VMAC core —
// one widening 64x64 multiply per 16 bytes) under a key drawn fresh per
// process. For ANY two distinct names, over the key draw, the probability
// their confirm values collide is ~2^-63 (NH's 2^-64 almost-universality
// plus the 128->64 fold) — an attacker without the key cannot do better
// than that by construction. Tables also compare length, and sharded tables
// independently require the same deterministic route, but soundness and
// adversarial resistance do not assume those public bits are independent.
// Names never contain NUL, the padded word stream appends the byte length, and
// different word counts engage fresh key words, so distinct names map to
// distinct NH message vectors.
//
// The ROUTING sample stays keyless and deterministic on purpose: shard
// assignment decides interning order and thus output symbol order, and a
// random key there would make builds non-reproducible. The confirm lane's
// random bucket layout is never iterated and only answers "are these equal",
// so outputs remain reproducible (up to the collision bound).
const NH_CHUNK_WORDS: usize = 1024; // 8KB of name per NH level
pub(crate) const NH_KEY_WORDS: usize = NH_CHUNK_WORDS + 2;

static NH_KEYS: std::sync::OnceLock<[u64; NH_KEY_WORDS]> = std::sync::OnceLock::new();

/// Install the NH key material from a warm-relink cache, BEFORE any name
/// is hashed (cache::init_for_output runs ahead of input expansion). The
/// cached confirm hashes are functions of these keys, so a warm run must
/// hash with the same keys the cache was built with. Trust: an agent able
/// to tamper with the cache file could already forge the cached hashes
/// themselves, so persisting keys inside it adds no new attack surface —
/// cache integrity was always the boundary. Returns false if keys were
/// already fixed this process (the cache is then simply not used).
pub(crate) fn install_nh_keys(keys: &[u64; NH_KEY_WORDS]) -> bool {
    NH_KEYS.set(*keys).is_ok() || NH_KEYS.get() == Some(keys)
}

pub(crate) fn current_nh_keys() -> &'static [u64; NH_KEY_WORDS] {
    nh_keys()
}

/// Fill `bytes` at `buf` with kernel entropy. False if the OS declined, which
/// puts the caller on its own weaker fallback.
fn os_random(buf: *mut libc::c_void, bytes: usize) -> bool {
    #[cfg(target_os = "linux")]
    {
        unsafe { libc::getrandom(buf.cast(), bytes, 0) == bytes as isize }
    }
    // Darwin has no getrandom(2). getentropy(2) is the equivalent, capped at
    // 256 bytes per call — far above the key size, but chunked so the cap can
    // never silently truncate if NH_KEY_WORDS grows.
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let mut done = 0usize;
        while done < bytes {
            let n = (bytes - done).min(256);
            if unsafe { libc::getentropy(buf.cast::<u8>().add(done).cast(), n) } != 0 {
                return false;
            }
            done += n;
        }
        true
    }
    #[cfg(windows)]
    {
        // SAFETY: the caller supplies a live writable region of `bytes`
        // bytes. `getrandom` delegates to the Windows system RNG.
        let out = unsafe { std::slice::from_raw_parts_mut(buf.cast::<u8>(), bytes) };
        getrandom::fill(out).is_ok()
    }
}

/// Stable stat identity used by both cold input loading and the warm-relink
/// cache. Platform-specific implementations are compile-time selected so the
/// established Unix hot path remains unchanged.
#[cfg(unix)]
pub(crate) fn metadata_identity(md: &std::fs::Metadata) -> (u64, u64, u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let mtime_ns = (md.mtime() as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(md.mtime_nsec() as u64);
    (md.len(), mtime_ns, md.ino(), md.dev())
}

#[cfg(windows)]
pub(crate) fn metadata_identity(md: &std::fs::Metadata) -> (u64, u64, u64, u64) {
    use std::os::windows::fs::MetadataExt;
    (
        md.len(),
        md.last_write_time().wrapping_mul(100),
        // Keep this cheap: the unchanged-input sweep uses metadata only.
        // Race-sensitive proofs upgrade to the by-handle identity below.
        md.creation_time(),
        md.file_attributes() as u64,
    )
}

/// Strong by-handle identity for race-sensitive cache proofs. The ordinary
/// metadata helper above stays cheap for mtime-only input bookkeeping.
#[cfg(windows)]
pub(crate) fn file_identity(
    file: &std::fs::File,
    md: &std::fs::Metadata,
) -> Option<(u64, u64, u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut information) } == 0 {
        return None;
    }
    let file_index =
        ((information.nFileIndexHigh as u64) << 32) | information.nFileIndexLow as u64;
    Some((
        md.len(),
        metadata_identity(md).1,
        file_index,
        information.dwVolumeSerialNumber as u64,
    ))
}

fn nh_keys() -> &'static [u64; NH_KEY_WORDS] {
    NH_KEYS.get_or_init(|| {
        let mut k = [0u64; NH_KEY_WORDS];
        let bytes = std::mem::size_of_val(&k);
        if !os_random(k.as_mut_ptr().cast(), bytes) {
            // Fallback entropy (containers without getrandom): ASLR + time.
            // Weaker, but the scheme degrades toward "hard to predict", never
            // toward wrong linking — equality still requires the length to
            // agree, and sharded tables also require the deterministic route.
            let t = std::time::SystemTime::UNIX_EPOCH
                .elapsed()
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let a = &NH_KEYS as *const _ as u64;
            let mut x = (t as u64) ^ a.rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15;
            for w in k.iter_mut() {
                // splitmix64
                x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = x;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                *w = z ^ (z >> 31);
            }
        }
        k
    })
}

/// One NH word step: pair the word (⊞ its key word) with the previous
/// unpaired one and accumulate the widening product, or hold it as the
/// pending half of the next pair. Shared by `nh_chunk` and the direct
/// `c_str_hash2` so their accumulation is the same code, not two copies
/// that must be kept bit-identical by hand.
#[inline]
fn nh_push(
    w: u64,
    wi: &mut usize,
    pending: &mut Option<u64>,
    acc: &mut u128,
    keys: &[u64; NH_KEY_WORDS],
) {
    match pending.take() {
        None => *pending = Some(w.wrapping_add(keys[*wi])),
        Some(a) => {
            let b = w.wrapping_add(keys[*wi]);
            *acc = acc.wrapping_add((a as u128).wrapping_mul(b as u128));
        }
    }
    *wi += 1;
}

/// NH over one <= NH_CHUNK_WORDS chunk of 8-byte LE words (the final
/// partial word zero-padded), with `tag` appended as one more word. One
/// widening multiply per word pair, summed mod 2^128.
fn nh_chunk(bytes: &[u8], keys: &[u64; NH_KEY_WORDS], tag: u64) -> u128 {
    debug_assert!(bytes.len() <= NH_CHUNK_WORDS * 8);
    let mut acc: u128 = 0;
    let mut wi = 0usize; // word index (key position)
    let mut i = 0usize;
    unsafe {
        let p = bytes.as_ptr();
        while i + 16 <= bytes.len() {
            // SAFETY: i + 16 <= len bounds both reads. NH consumes pairs,
            // so keep the pair together instead of representing its midpoint
            // with an Option on every word.
            let w0 = u64::from_le(p.add(i).cast::<u64>().read_unaligned());
            let w1 = u64::from_le(p.add(i + 8).cast::<u64>().read_unaligned());
            let a = w0.wrapping_add(keys[wi]);
            let b = w1.wrapping_add(keys[wi + 1]);
            acc = acc.wrapping_add((a as u128).wrapping_mul(b as u128));
            wi += 2;
            i += 16;
        }
    }

    // The final 0..15 bytes are not a bulk pair. Keep the compact shared tail
    // for them; short C names should not pay for a branchy pair synthesizer.
    let mut pending: Option<u64> = None;
    unsafe {
        if i + 8 <= bytes.len() {
            // SAFETY: the guard bounds the read.
            let w = u64::from_le(bytes.as_ptr().add(i).cast::<u64>().read_unaligned());
            nh_push(w, &mut wi, &mut pending, &mut acc, keys);
            i += 8;
        }
    }
    if i < bytes.len() {
        let x = load_partial_word(bytes, i);
        nh_push(x, &mut wi, &mut pending, &mut acc, keys);
    }
    nh_push(tag, &mut wi, &mut pending, &mut acc, keys);
    if pending.is_some() {
        nh_push(0, &mut wi, &mut pending, &mut acc, keys);
    }
    acc
}

/// Keyed confirmation hash of a symbol name. Names longer than one NH
/// chunk (8KB — pathological template instantiations) hash chunkwise and
/// then hash the chunk digests, recursively; each level folds its level
/// number into the appended tag so levels cannot alias.
pub fn name_confirm(name: &[u8]) -> u64 {
    let keys = nh_keys();
    let mut level = 0u64;
    let mut acc128 = nh_chunk(
        &name[..name.len().min(NH_CHUNK_WORDS * 8)],
        keys,
        name.len() as u64,
    );
    if name.len() > NH_CHUNK_WORDS * 8 {
        // Chunk digests of the full name, then recurse over the digest bytes.
        let mut digests: Vec<u8> = Vec::with_capacity(16 * name.len().div_ceil(NH_CHUNK_WORDS * 8));
        for chunk in name.chunks(NH_CHUNK_WORDS * 8) {
            let d = nh_chunk(chunk, keys, name.len() as u64);
            digests.extend_from_slice(&d.to_le_bytes());
        }
        let mut cur = digests;
        level = 1;
        loop {
            if cur.len() <= NH_CHUNK_WORDS * 8 {
                acc128 = nh_chunk(&cur, keys, (name.len() as u64) | (level << 56));
                break;
            }
            let mut next: Vec<u8> = Vec::with_capacity(16 * cur.len().div_ceil(NH_CHUNK_WORDS * 8));
            for chunk in cur.chunks(NH_CHUNK_WORDS * 8) {
                let d = nh_chunk(chunk, keys, (name.len() as u64) | (level << 56));
                next.extend_from_slice(&d.to_le_bytes());
            }
            cur = next;
            level += 1;
        }
    }
    let _ = level;
    (acc128 as u64) ^ ((acc128 >> 64) as u64)
}

/// A parsed object, shared by reference for the rest of the link. Objects
/// live in the arena where they were parsed; the dense per-file tables all
/// hold these two-word borrows, so nothing ever moves a parsed object again.
pub type FileRef = &'static ObjectFile;

/// A parsed relocatable object file. All slices point into the leaked mmap.
pub struct ObjectFile {
    /// Display name (path, or "archive(member)"). Borrowed for the process
    /// lifetime — command-line paths borrow the leaked argv, member names
    /// are leaked once at construction — so no per-file String.
    pub name: &'static str,
    pub data: &'static [u8],
    /// Target machine of this object (EM_X86_64 / EM_AARCH64 / EM_RISCV).
    pub e_machine: u16,
    /// Processor-specific ELF header flags (riscv64: float-ABI + RVC bits).
    pub e_flags: u32,
    /// This object claims the GNU ABI, which the assembler stamps whenever it
    /// emits a GNU extension. It has to travel to the output: a reader decodes
    /// STB_GNU_UNIQUE and STT_GNU_IFUNC only for an object that claims it, so
    /// an unstamped image showed `<OS specific>: 10` where GNU ld's said
    /// `UNIQUE`, and reported no IFUNC symbols at all.
    pub gnu_osabi: bool,
    /// This object has at least one `.gnu.linkonce.*` section — vague
    /// linkage from before section groups. Answered while parse is already
    /// looking at each section's name for `.gnu.lto_`, so the dedup pass
    /// can skip every object (which is all of them, in practice) that has
    /// none.
    pub has_linkonce: bool,
    /// Whether this object carries LLVM's `.llvm.call-graph-profile`. The
    /// call-graph sort is on by default, so a link with no profile anywhere
    /// must be able to skip the pass without walking every section header a
    /// second time — the same reason `has_linkonce` is answered here.
    pub has_cg_profile: bool,
    /// Whether this object carries `SHT_LLVM_DEPENDENT_LIBRARIES` — a list
    /// of libraries it asks the link to add. bald does not add them, and
    /// says so; finding out costs one more section type in the header walk.
    pub has_deplibs: bool,
    pub sections: &'static [Shdr],
    pub shstrtab: &'static [u8],
    pub symbols: &'static [Sym],
    pub strtab: &'static [u8],
    /// SHT_SYMTAB_SHNDX extended section indices, parallel to `symbols`
    /// (empty in the overwhelmingly common sub-64k-section case). Consult
    /// through `sym_shndx`, never directly.
    pub shndx_ext: &'static [u32],
    /// Index of the first global symbol in `symbols` (sh_info of .symtab).
    pub first_global: usize,
    /// For each section index, the relocations targeting it (empty if none).
    /// Precomputed at parse so the hot relocation path is a plain index, and
    /// so a 2-aligned member's rela tables are aligned once rather than
    /// re-cast on every access. Arena-backed: one table per file, never freed.
    relas: &'static [&'static [Rela]],
    /// Number of relocations whose target has SHF_ALLOC. Accumulated while
    /// the parser installs the per-section relocation slices, so GC can size
    /// its edge builder without walking every section a second time.
    pub alloc_rela_count: usize,
    /// COMDAT groups decoded at parse. COMDAT dedup consumes this instead of
    /// re-reading scattered group sections and re-hashing long mangled
    /// signatures on resolve's critical path; validation (signature index
    /// bounds, group alignment) happens here, identically.
    pub comdat_groups: &'static [ComdatGroup],
    /// Stable group indices partitioned by `ComdatGroup::shard`, plus shard
    /// boundaries. Built while the decoded descriptors are cache-hot so
    /// resolution does not need a separate two-pass permutation phase.
    pub comdat_order: &'static [u32],
    pub comdat_offsets: &'static [u32; NAME_SHARDS + 1],
    /// (name length, deterministic route, keyed hash) per GLOBAL symbol
    /// (`symbols[first_global..]`),
    /// computed once at parse: extraction seeding, resolution phase 1, and
    /// COMDAT dedup each need every global's name and hash, and re-scanning
    /// the strtab in each phase measured as several percent of the link per
    /// pass. Hashing here also touches the strtab while its pages are first
    /// faulted for parsing. See `sym_name_hashed_at`.
    gsym_meta: &'static [GsymMeta],
    /// Section name LENGTH per section index, scanned ONCE at parse.
    /// Function-sections links carry hundreds of thousands of long
    /// `.text._Z...` names, and classification, gc precompute, and binning
    /// each re-ran the NUL scan over them; `section_name` now rebuilds the
    /// slice from `shstrtab + sh_name` and this length. Lengths, not fat
    /// pointers: a mold-scale link has ~300k sections, and 4 bytes per
    /// entry instead of 16 is ~3.6MB fewer fresh arena pages (each 4KB of
    /// which is a page fault on THP-less machines).
    sec_name_lens: &'static [u32],
    /// Decompressed contents of SHF_COMPRESSED (and legacy .zdebug_*)
    /// sections: shndx → (bytes, alignment). Everything downstream sees the
    /// uncompressed view — relocation offsets refer to it.
    /// Arena-boxed and optional: almost no object has compressed sections,
    /// and an inline FxHashMap made every ObjectFile move 48 bytes fatter
    /// while the hot `section_bytes` path tested `is_empty` on it.
    pub decompressed: Option<&'static rustc_hash::FxHashMap<u32, (&'static [u8], u64)>>,
}

impl ObjectFile {
    pub fn parse(name: &'static str, data: &'static [u8]) -> Result<&'static mut Self> {
        validate_elf64_section_table(name, data)?;
        // The probe is off, so `parse_impl` never returns None.
        Ok(Self::parse_impl(name, data, false, false, None, None)?.unwrap())
    }

    /// Parse, or classify as LTO input. With `probe_lto`, returns `None` as
    /// soon as a `.gnu.lto_*` section name is seen — the caller hands the
    /// raw bytes to the linker plugin instead of linking them.
    /// Returns the object already arena-boxed: constructing in place spares
    /// each caller two ~150-byte `ObjectFile` moves through the
    /// `Result<Option<Self>>` rewraps (measured per-file on the profile).
    fn parse_impl(
        name: &'static str,
        data: &'static [u8],
        probe_lto: bool,
        allow_slim_lto: bool,
        cache_key: Option<cache::Key>,
        prehashed_globals: Option<&'static [GsymMeta]>,
    ) -> Result<Option<&'static mut Self>> {
        // A 32-bit object becomes the 64-bit object it would have been
        // before anything below looks at it: every path from here on casts
        // the bytes into 64-bit shapes.
        let data = if elf32::is_elf32(data) {
            elf32::widen(name, data)?
        } else {
            data
        };
        if data.len() < size_of::<Ehdr>() {
            bail!("{name}: file too small to be an ELF file");
        }
        let ehdr: &Ehdr = &aligned_slice::<Ehdr>(data, 0, 1, "ELF header")?[0];
        if ehdr.e_ident[..4] != ELF_MAGIC {
            bail!("{name}: not an ELF file");
        }
        if ehdr.e_ident[4] != ELFCLASS64 || ehdr.e_ident[5] != ELFDATA2LSB {
            bail!("{name}: only 64-bit little-endian ELF is supported");
        }
        if ehdr.e_type != ET_REL {
            let e_type = ehdr.e_type;
            bail!("{name}: not a relocatable object file (e_type={e_type})");
        }
        // EM_NONE is the one machine that is not a mismatch: a `-b binary`
        // blob has no architecture, and an object that carries no code can
        // join a link for any of them.
        if ehdr.e_machine != 0 && Arch::from_machine(ehdr.e_machine).is_none() {
            let machine = ehdr.e_machine;
            bail!("{name}: unsupported machine {machine} (only x86-64, aarch64, riscv64)");
        }

        // e_shnum == 0 means the real count is in section 0's sh_size.
        let shnum = if ehdr.e_shnum == 0 && ehdr.e_shoff != 0 {
            let first: &[Shdr] = aligned_slice::<Shdr>(data, ehdr.e_shoff, 1, "section header 0")?;
            first[0].sh_size as usize
        } else {
            ehdr.e_shnum as usize
        };
        let sections: &'static [Shdr] =
            aligned_slice::<Shdr>(data, ehdr.e_shoff, shnum, "section headers")
                .with_context(|| format!("{name}: bad section header table"))?;

        // --- One fused walk over the section headers. This used to be five
        // separate passes (bounds validation, symtab search, slim-LTO name
        // probe, RELA/GROUP mapping, compressed-section scan) plus a
        // pre-parse `.gnu.lto_*` probe by the caller; each pass re-fetched
        // headers and names. The single sweep reads each header once and
        // each section name at most once.
        let shstrndx = if ehdr.e_shstrndx == SHN_XINDEX {
            sections.first().map(|s| s.sh_link as usize).unwrap_or(0)
        } else {
            ehdr.e_shstrndx as usize
        };
        let shstrtab = section_data(data, sections, shstrndx, name)?;

        let mut symtab: Option<&Shdr> = None;
        let mut shndx_ext_hdr: Option<&Shdr> = None;
        let mut group_sections = Vec::new();
        let mut any_rela = false;
        let mut any_compressed = false;
        let mut any_lto_name = false;
        let mut has_linkonce = false;
        let mut has_cg_profile = false;
        let mut has_deplibs = false;
        for (i, shdr) in sections.iter().enumerate() {
            // `.gnu.lto_*` marks LTO intermediate representation. When the
            // caller asked for the probe (the expansion path, where a plugin
            // may claim the file), stop immediately — the bits are the
            // plugin's problem, not ours.
            let nm = name_at(shstrtab, shdr.sh_name);
            // Extracted archive members arrive with parser-native global
            // metadata from `scan_member`. That same header walk already
            // proved the member has no `.gnu.lto_*` section (members that do
            // are routed to the plugin instead), so do not repeat the prefix
            // probe over every section during their full materialization.
            // `.gnu.lto_` and `.gnu.linkonce.` share their first six bytes,
            // so the common case pays one comparison for both.
            if nm.starts_with(b".gnu.l") {
                if prehashed_globals.is_none() && nm.starts_with(b".gnu.lto_") {
                    if probe_lto {
                        return Ok(None);
                    }
                    any_lto_name = true;
                }
                has_linkonce |= nm.starts_with(b".gnu.linkonce.");
            }
            if shdr.sh_flags & SHF_COMPRESSED != 0 || nm.starts_with(b".zdebug_") {
                any_compressed = true;
            }
            match shdr.sh_type {
                SHT_NULL | SHT_NOBITS => continue,
                SHT_SYMTAB => symtab = symtab.or(Some(shdr)),
                SHT_SYMTAB_SHNDX => shndx_ext_hdr = shndx_ext_hdr.or(Some(shdr)),
                SHT_RELA => any_rela = true,
                SHT_LLVM_CALL_GRAPH_PROFILE => has_cg_profile = true,
                SHT_LLVM_DEPENDENT_LIBRARIES => has_deplibs = true,
                SHT_GROUP => group_sections.push(i as u32),
                _ => {}
            }
            // Every section that carries file content must lie within the
            // file. A malformed sh_size/sh_offset — e.g. a section claiming
            // 0xffff_ffff_ffff_ffff bytes in a tiny object — would otherwise
            // flow into layout as a section size and overrun the output
            // image (panicking in the write-phase slice split). NOBITS
            // occupies no file bytes, so its sh_size is a memory size and is
            // left unchecked above.
            let fits = (shdr.sh_offset as usize)
                .checked_add(shdr.sh_size as usize)
                .is_some_and(|end| end <= data.len());
            if !fits {
                let (off, size) = (shdr.sh_offset, shdr.sh_size);
                bail!(
                    "{name}: section {i} extends past the file (offset {off}, size {size}, file size {})",
                    data.len()
                );
            }
        }

        // The symbol table (at most one SHT_SYMTAB per object).
        let mut symbols: &'static [Sym] = &[];
        let mut strtab: &'static [u8] = &[];
        let mut shndx_ext: &'static [u32] = &[];
        let mut first_global = 0usize;
        if let Some(shdr) = symtab {
            let count = (shdr.sh_size / size_of::<Sym>() as u64) as usize;
            symbols = aligned_slice::<Sym>(data, shdr.sh_offset, count, "symbol table")
                .with_context(|| format!("{name}: bad symbol table"))?;
            // sh_info is the index of the first global symbol; a malformed
            // object can set it past the table, so clamp it. Every consumer
            // slices `symbols[first_global..]`, which must stay in bounds.
            first_global = (shdr.sh_info as usize).min(count);
            // Extended section indices (>64k sections): a u32 per symtab
            // entry; symbols whose st_shndx is SHN_XINDEX take their real
            // index from it. Loaded before validation so XINDEX entries can
            // be bounds-checked here, making sym_shndx() infallible.
            if let Some(xh) = shndx_ext_hdr {
                let count = (xh.sh_size / 4) as usize;
                let tab =
                    aligned_slice::<u32>(data, xh.sh_offset, count, "extended section indices")
                        .with_context(|| format!("{name}: bad SHT_SYMTAB_SHNDX"))?;
                if tab.len() < symbols.len() {
                    bail!("{name}: SHT_SYMTAB_SHNDX shorter than the symbol table");
                }
                shndx_ext = tab;
            }
            // A defined symbol's section index (st_shndx, or its extended
            // entry for SHN_XINDEX) indexes the section (and hence per-file
            // `placements`) table; an index past the section count is
            // malformed and would panic downstream.
            if let Some((i, bad)) = symbols.iter().enumerate().find(|(i, s)| {
                if s.st_shndx == SHN_XINDEX {
                    shndx_ext.get(*i).is_none_or(|&x| x as usize >= shnum)
                } else {
                    s.st_shndx != SHN_UNDEF
                        && s.st_shndx < SHN_LORESERVE
                        && (s.st_shndx as usize) >= shnum
                }
            }) {
                bail!(
                    "{name}: symbol {i} section index {} exceeds {} sections",
                    if bad.st_shndx == SHN_XINDEX {
                        shndx_ext.get(i).copied().unwrap_or(u32::MAX)
                    } else {
                        bad.st_shndx as u32
                    },
                    shnum
                );
            }
            strtab = section_data(data, sections, shdr.sh_link as usize, name)?;
        }

        // GCC slim LTO objects (default -flto) carry only intermediate
        // representation — the __gnu_lto_slim marker means there is no
        // machine code to link. Erroring beats silently linking an object
        // whose every function is missing. (Fat LTO objects lack the marker
        // and link fine via their machine-code sections.)
        if !allow_slim_lto
            && any_lto_name
            && symbols
                .iter()
                .any(|s| c_str(strtab, s.st_name) == b"__gnu_lto_slim")
        {
            bail!(
                "{name}: GCC LTO object with no machine code (slim LTO). \
                 bald does not run LTO; recompile with -ffat-lto-objects, or without -flto"
            );
        }

        // Map each section to its RELA section so relocation application can
        // find relocations in O(1) per section. Symbol indices are validated
        // up front ONLY for relocations targeting SHF_ALLOC sections: those
        // feed the scan/layout fast paths that index `symbols`/`values` by
        // `rela.sym()` without bounds checks. Non-alloc targets (the DWARF
        // relocation flood — 88% of all relocations on a -g C++ link) are
        // exempt: their only consumers (`apply_relocations`, gc's
        // `target_of`, the -r rewriter) each bounds-check per relocation
        // anyway, and eagerly streaming megabytes of debug relocation
        // records here just to re-check what the consumer checks measured
        // ~1M instructions and ~65k cache misses per link.
        let relas: &'static mut [&'static [Rela]] = arena_slice(shnum, &[] as &[Rela]);
        let mut alloc_rela_count = 0usize;
        let nsyms = symbols.len() as u32;
        if any_rela {
            for shdr in sections {
                if shdr.sh_type != SHT_RELA {
                    continue;
                }
                let count = (shdr.sh_size / size_of::<Rela>() as u64) as usize;
                let secrelas: &'static [Rela] =
                    aligned_slice::<Rela>(data, shdr.sh_offset, count, "relocations")
                        .with_context(|| format!("{name}: bad relocation section"))?;
                let target = shdr.sh_info as usize;
                if target < shnum
                    && sections[target].sh_flags & SHF_ALLOC != 0
                    && let Some(bad) = secrelas.iter().find(|r| r.sym() >= nsyms)
                {
                    bail!(
                        "{name}: relocation references symbol {} but the table has {}",
                        bad.sym(),
                        nsyms
                    );
                }
                if target < shnum {
                    if sections[target].sh_flags & SHF_ALLOC != 0 {
                        alloc_rela_count -= relas[target].len();
                        alloc_rela_count += secrelas.len();
                    }
                    relas[target] = secrelas;
                }
            }
        }

        // Decompress SHF_COMPRESSED sections (compiled with -gz) up front so
        // every downstream consumer — sizing, copying, relocation offsets —
        // sees the uncompressed content the relocations were computed against.
        let mut decompressed = rustc_hash::FxHashMap::default();
        if any_compressed {
            for (i, shdr) in sections.iter().enumerate() {
                let is_zdebug = name_at(shstrtab, shdr.sh_name).starts_with(b".zdebug_");
                if shdr.sh_flags & SHF_COMPRESSED == 0 && !is_zdebug {
                    continue;
                }
                let raw = section_data(data, sections, i, name)?;
                let (bytes, align) =
                    decompress_section(raw, shdr, is_zdebug).with_context(|| {
                        format!(
                            "{name}: cannot decompress section {}",
                            String::from_utf8_lossy(c_str(shstrtab, shdr.sh_name))
                        )
                    })?;
                decompressed.insert(i as u32, (bytes, align));
            }
        }
        let decompressed = (!decompressed.is_empty()).then(|| &*arena_box(decompressed));
        // Warm-relink cache: after the file passes every validator (size,
        // mtime_ns, table shapes, and a content probe over the whole
        // symtab), the previous link's hash tables — per-global name
        // hashes AND COMDAT signature hashes — are served straight from
        // the cache mmap, skipping every c_str_hash2 scan below. Both
        // paths record their tables so the teardown child can refresh the
        // cache off the critical path.
        let mut served: Option<(&'static [GsymMeta], &'static [GsymMeta], &'static [u32])> = None;
        let mut probe = 0u64;
        if let Some(key) = cache_key
            && symbols.len() > first_global
        {
            // The probe pins the symtab (every st_name offset) AND the
            // section-name string table, so the cached name-length tables
            // below are covered by content, not just mtime.
            probe = cache::probe_hash(bytemuck::cast_slice(symbols))
                ^ cache::probe_hash(shstrtab).rotate_left(1);
            served = cache::lookup(
                key,
                data.len() as u64,
                symbols.len() as u32,
                first_global as u32,
                strtab.len() as u64,
                probe,
            );
        }

        // Name-length + deterministic route + keyed identity hash for every
        // global. Build this before COMDAT decoding: most group signatures
        // name a global symbol, so their metadata can be reused instead of
        // scanning and hashing the same long mangled name twice.
        let gsym_meta: &'static [GsymMeta] = if symbols.len() > first_global {
            let nglobals = symbols.len() - first_global;
            match served {
                Some((m, _, _)) => m,
                None if prehashed_globals.is_some_and(|m| m.len() == nglobals) => {
                    prehashed_globals.unwrap()
                }
                None => {
                    let m = arena_slice_zeroed::<GsymMeta>(nglobals);
                    for (i, sym) in symbols[first_global..].iter().enumerate() {
                        let (nm, h, c) = c_str_hash2(strtab, sym.st_name);
                        m[i] = GsymMeta {
                            len: nm.len() as u32,
                            _pad: 0,
                            h,
                            c,
                        };
                    }
                    m
                }
            }
        } else {
            &[]
        };

        let mut sig_meta: &'static [GsymMeta] = &[];
        let (comdat_groups, comdat_order, comdat_offsets): (
            &'static [ComdatGroup],
            &'static [u32],
            &'static [u32; NAME_SHARDS + 1],
        ) = if group_sections.is_empty() {
            (&[], &[], &COMDAT_OFFSETS_ZERO)
        } else {
            let empty = ComdatGroup {
                confirm: 0,
                content: &[],
                sig_len: 0,
                shard: 0,
            };
            let out = arena_slice(group_sections.len(), empty);
            let sig_out = arena_slice_zeroed::<GsymMeta>(group_sections.len());
            let cached_sigs = served.map(|(_, s, _)| s);
            let mut shard_counts = [0u32; NAME_SHARDS];
            let mut n = 0usize;
            for &gsec in &group_sections {
                let shdr = &sections[gsec as usize];
                let count = (shdr.sh_size / 4) as usize;
                let content = aligned_slice::<u32>(data, shdr.sh_offset, count, "section group")
                    .with_context(|| format!("{name}: bad section group"))?;
                if content.is_empty() || content[0] & GRP_COMDAT == 0 {
                    continue;
                }
                let sig_idx = shdr.sh_info as usize;
                if sig_idx >= symbols.len() {
                    bail!("{name}: group signature symbol index out of range");
                }
                let st_name = symbols[sig_idx].st_name as usize;
                if st_name >= strtab.len() {
                    bail!("{name}: group signature name offset out of range");
                }
                // Row n of the cached table IS the n-th emitted group —
                // the emission order is a pure function of the file
                // bytes the validators pinned down.
                let known = cached_sigs.and_then(|s| s.get(n)).copied().or_else(|| {
                    (sig_idx >= first_global).then(|| gsym_meta[sig_idx - first_global])
                });
                let (sig, hash, confirm) = match known.and_then(|GsymMeta { len, h, c, .. }| {
                    strtab
                        .get(st_name..)
                        .and_then(|rest| rest.get(..len as usize))
                        .map(|sig| (sig, h, c))
                }) {
                    Some(x) => x,
                    None => {
                        let (nm, h, c) = c_str_hash2(strtab, symbols[sig_idx].st_name);
                        (nm, h, c)
                    }
                };
                sig_out[n] = GsymMeta {
                    len: sig.len() as u32,
                    _pad: 0,
                    h: hash,
                    c: confirm,
                };
                let shard = (hash as usize & (NAME_SHARDS - 1)) as u8;
                out[n] = ComdatGroup {
                    confirm,
                    content,
                    sig_len: sig.len() as u32,
                    shard,
                };
                shard_counts[shard as usize] += 1;
                n += 1;
            }
            sig_meta = &sig_out[..n];
            let mut offsets = [0u32; NAME_SHARDS + 1];
            for sh in 0..NAME_SHARDS {
                offsets[sh + 1] = offsets[sh] + shard_counts[sh];
            }
            let order = arena_slice_zeroed::<u32>(n);
            let mut cursor = offsets;
            for (gi, g) in out[..n].iter().enumerate() {
                let sh = g.shard as usize;
                order[cursor[sh] as usize] = gi as u32;
                cursor[sh] += 1;
            }
            (&out[..n], &*order, &*arena_box(offsets))
        };

        let sec_name_lens: &'static [u32] = match served {
            // The cached lengths derive from shstrtab + sh_name, both
            // pinned by the probe; the count check is defensive.
            Some((_, _, sl)) if sl.len() == sections.len() => sl,
            _ => {
                let m = arena_slice_zeroed::<u32>(sections.len());
                for (i, shdr) in sections.iter().enumerate() {
                    m[i] = if section_name_is_lazy(shdr.sh_type) {
                        SEC_NAME_LAZY
                    } else {
                        c_str_static(shstrtab, shdr.sh_name).len() as u32
                    };
                }
                m
            }
        };

        if let Some(key) = cache_key
            && symbols.len() > first_global
        {
            cache::record(cache::ParsedFileRecord {
                key,
                data,
                nsyms: symbols.len() as u32,
                first_global: first_global as u32,
                strtab_len: strtab.len() as u64,
                symtab_hash: probe,
                meta: gsym_meta,
                sig: sig_meta,
                seclens: sec_name_lens,
                hit: served.is_some(),
            });
        }

        Ok(Some(arena_box(ObjectFile {
            name,
            data,
            e_machine: ehdr.e_machine,
            e_flags: ehdr.e_flags,
            gnu_osabi: ehdr.e_ident[EI_OSABI] == ELFOSABI_GNU,
            has_linkonce,
            has_cg_profile,
            has_deplibs,
            sections,
            shstrtab,
            symbols,
            strtab,
            shndx_ext,
            first_global,
            relas,
            alloc_rela_count,
            comdat_groups,
            comdat_order,
            comdat_offsets,
            gsym_meta,
            sec_name_lens,
            decompressed,
        })))
    }

    /// Section name, served from the parse-time per-section cache when
    /// `shdr` is one of this file's headers (recovered by pointer offset —
    /// every hot caller passes `&self.sections[i]`). A synthetic Shdr from
    /// anywhere else falls back to the strtab scan, so the contract is
    /// Effective section index of symbol `i`: st_shndx, or its
    /// SHT_SYMTAB_SHNDX entry when st_shndx is SHN_XINDEX (>64k-section
    /// objects). Parse bounds-checked every XINDEX entry against the
    /// section count, so for defined symbols the result always indexes
    /// `sections`/placements. Reserved indices (ABS/COMMON/UNDEF) pass
    /// through unchanged, widened to u32.
    #[inline]
    pub fn sym_shndx(&self, i: usize) -> u32 {
        let raw = self.symbols[i].st_shndx;
        if raw == SHN_XINDEX {
            self.shndx_ext[i]
        } else {
            raw as u32
        }
    }

    /// The section symbol `i` is defined in, or None when it has no real
    /// section (UNDEF, ABS, COMMON, other reserved indices). This is the
    /// XINDEX-aware form of the ubiquitous
    /// `st_shndx != SHN_UNDEF && st_shndx < SHN_LORESERVE` test.
    #[inline]
    pub fn sym_real_shndx(&self, i: usize) -> Option<u32> {
        let raw = self.symbols[i].st_shndx;
        if raw != SHN_UNDEF && raw < SHN_LORESERVE {
            Some(raw as u32)
        } else if raw == SHN_XINDEX {
            Some(self.shndx_ext[i])
        } else {
            None
        }
    }

    /// unchanged.
    #[inline]
    pub fn section_name(&self, shdr: &Shdr) -> &'static [u8] {
        let off = (shdr as *const Shdr as usize).wrapping_sub(self.sections.as_ptr() as usize);
        let idx = off / std::mem::size_of::<Shdr>();
        if off.is_multiple_of(std::mem::size_of::<Shdr>()) && idx < self.sec_name_lens.len() {
            let start = shdr.sh_name as usize;
            let len = self.sec_name_lens[idx];
            // In bounds by construction for an eagerly measured length. A
            // lazy entry deliberately takes the cold bounded fallback below.
            if len != SEC_NAME_LAZY
                && start
                    .checked_add(len as usize)
                    .is_some_and(|end| end <= self.shstrtab.len())
            {
                return &self.shstrtab[start..start + len as usize];
            }
        }
        c_str_static(self.shstrtab, shdr.sh_name)
    }

    #[inline]
    pub fn sym_name(&self, sym: &Sym) -> &'static [u8] {
        c_str_static(self.strtab, sym.st_name)
    }

    /// Visit the extraction-resolution summary already present in this parsed
    /// object. LTO needs the same definition/reference facts when resolving IR
    /// against regular objects; re-scanning the ELF section table and symbol
    /// bytes there would discard the parse-time symbol index and name cache.
    pub fn for_each_lazy_symbol(&self, mut visit: impl FnMut(LazySym)) {
        for (i, sym) in self.symbols.iter().enumerate().skip(self.first_global) {
            let name = self.sym_name(sym);
            let binding = sym.st_info >> 4;
            match self.sym_shndx(i) {
                shndx if shndx == SHN_UNDEF as u32 => {
                    if binding == STB_WEAK {
                        visit(LazySym::WeakUndef(name));
                    } else {
                        visit(LazySym::StrongUndef(name));
                    }
                }
                shndx if shndx == SHN_COMMON as u32 => visit(LazySym::Common(name)),
                _ if binding == STB_WEAK => visit(LazySym::Def(name)),
                _ => visit(LazySym::StrongDef(name)),
            }
        }
    }

    /// Unbounded string-table tail for cheap empty/prefix rejection. Callers
    /// must use `sym_name` before retaining the complete symbol name.
    #[inline]
    pub fn sym_name_tail(&self, sym: &Sym) -> &'static [u8] {
        name_at(self.strtab, sym.st_name)
    }

    /// Symbol name and its deterministic routing sample (see `c_str_hash`).
    #[inline]
    pub fn sym_name_hashed(&self, sym: &Sym) -> (&'static [u8], u64) {
        c_str_hash(self.strtab, sym.st_name)
    }

    /// Name + routing sample of `symbols[sym_idx]`, served from the parse-time
    /// per-global cache (`gsym_meta`) — no strtab scan. Falls back to the
    /// direct producer for locals (rare callers) or a missing cache.
    #[inline]
    pub fn sym_name_hashed_at(&self, sym_idx: usize) -> (&'static [u8], u64) {
        let (name, h, _) = self.sym_name_hashed2_at(sym_idx);
        (name, h)
    }

    /// The per-global name metadata, indexed from `first_global`.
    ///
    /// Exposed so a caller that only needs to REJECT a symbol can read the
    /// routing sample without also touching the symbol table: `Sym` and
    /// `GsymMeta` are 24 bytes each, so walking both is two streams per
    /// global where a rejected symbol needs neither its `Sym` nor its name.
    /// Shorter than the global count (or empty) when the parse could not
    /// build it — callers must handle a short slice.
    #[inline]
    pub fn gsym_meta_all(&self) -> &'static [GsymMeta] {
        self.gsym_meta
    }

    /// Name + routing sample + keyed identity hash (see `name_confirm`).
    #[inline]
    pub fn sym_name_hashed2_at(&self, sym_idx: usize) -> (&'static [u8], u64, u64) {
        if sym_idx >= self.first_global
            && let Some(&GsymMeta { len, h, c, .. }) =
                self.gsym_meta.get(sym_idx - self.first_global)
        {
            let start = self.symbols[sym_idx].st_name as usize;
            if start < self.strtab.len() {
                return (&self.strtab[start..start + len as usize], h, c);
            }
            return (b"", h, c);
        }
        c_str_hash2(self.strtab, self.symbols[sym_idx].st_name)
    }

    /// File contents of section `idx` (empty for SHT_NOBITS; compressed
    /// sections yield their decompressed content).
    #[inline]
    pub fn section_bytes(&self, idx: usize) -> Result<&'static [u8]> {
        // Most objects have no SHF_COMPRESSED sections; skip the map lookup.
        if let Some(m) = self.decompressed
            && let Some(&(bytes, _)) = m.get(&(idx as u32))
        {
            return Ok(bytes);
        }
        let Some(shdr) = self.sections.get(idx) else {
            bail!("{}: section index {idx} out of range", self.name);
        };
        if matches!(shdr.sh_type, SHT_NOBITS | SHT_NULL) {
            return Ok(&[]);
        }
        // No offset/size validation here: the fused walk in `parse_impl`
        // already proved every non-NULL, non-NOBITS section's
        // `sh_offset + sh_size` range lies within the file (it bails
        // otherwise), so this slice cannot fail. This method runs ~10x per
        // section over a link (binning, merging, gc, eh-frame, copy,
        // relocation); re-checking on every call measured ~1.2M instructions
        // per 2000-object link — pure re-validation of a parse-time fact.
        let start = shdr.sh_offset as usize;
        Ok(&self.data[start..start + shdr.sh_size as usize])
    }

    /// Output-relevant (size, alignment) of section `idx`: the decompressed
    /// geometry for SHF_COMPRESSED sections, the header's otherwise.
    pub fn section_geometry(&self, idx: usize) -> (u64, u64) {
        if let Some(m) = self.decompressed
            && let Some(&(bytes, align)) = m.get(&(idx as u32))
        {
            return (bytes.len() as u64, align.max(1));
        }
        let shdr = &self.sections[idx];
        (shdr.sh_size, shdr.sh_addralign.max(1))
    }

    /// Contents of a SHT_GROUP section: [flags, member section indices...].
    pub fn group_content(&self, idx: usize) -> Result<&'static [u32]> {
        let shdr = &self.sections[idx];
        let count = (shdr.sh_size / 4) as usize;
        aligned_slice::<u32>(self.data, shdr.sh_offset, count, "section group")
            .with_context(|| format!("{}: bad section group", self.name))
    }

    /// Relocations targeting section `idx`, if any. Precomputed at parse, so
    /// this is a plain slice index (and already aligned for 2-aligned members).
    pub fn relas_for(&self, idx: usize) -> Result<&'static [Rela]> {
        Ok(self.relas.get(idx).copied().unwrap_or(&[]))
    }
}

/// Decompress one section's raw file contents. Modern form: an Elf64_Chdr
/// (ch_type/ch_reserved/ch_size/ch_addralign) followed by a zlib or zstd
/// stream. Legacy .zdebug_* form: "ZLIB" + big-endian u64 size + zlib stream.
fn decompress_section(
    raw: &[u8],
    shdr: &Shdr,
    legacy_zdebug: bool,
) -> Result<(&'static [u8], u64)> {
    let (ch_type, size, align, stream) = if shdr.sh_flags & SHF_COMPRESSED != 0 {
        if raw.len() < 24 {
            bail!("truncated compression header");
        }
        let ch_type = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let ch_size = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let ch_addralign = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        (ch_type, ch_size, ch_addralign, &raw[24..])
    } else {
        debug_assert!(legacy_zdebug);
        if raw.len() < 12 || &raw[0..4] != b"ZLIB" {
            bail!("legacy .zdebug section without ZLIB header");
        }
        let size = u64::from_be_bytes(raw[4..12].try_into().unwrap());
        (ELFCOMPRESS_ZLIB, size, shdr.sh_addralign, &raw[12..])
    };
    if size > 1 << 32 {
        bail!("implausible decompressed size {size}");
    }
    let bytes = match ch_type {
        ELFCOMPRESS_ZLIB => {
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(stream, size as usize)
                .map_err(|e| anyhow::anyhow!("zlib: {e}"))?
        }
        ELFCOMPRESS_ZSTD => {
            use std::io::Read;
            let mut dec = ruzstd::decoding::StreamingDecoder::new(stream)
                .map_err(|e| anyhow::anyhow!("zstd: {e}"))?;
            let mut out = Vec::with_capacity(size as usize);
            dec.read_to_end(&mut out)
                .map_err(|e| anyhow::anyhow!("zstd: {e}"))?;
            out
        }
        other => bail!("unknown compression type {other}"),
    };
    if bytes.len() as u64 != size {
        bail!(
            "decompressed size {} does not match header's {size}",
            bytes.len()
        );
    }
    Ok((Vec::leak(bytes), align))
}

fn section_data(
    data: &'static [u8],
    sections: &'static [Shdr],
    idx: usize,
    name: &str,
) -> Result<&'static [u8]> {
    if idx >= sections.len() {
        bail!("{name}: section index {idx} out of range");
    }
    let shdr = &sections[idx];
    if shdr.sh_type == SHT_NOBITS {
        return Ok(&[]);
    }
    let start = shdr.sh_offset as usize;
    let end = start
        .checked_add(shdr.sh_size as usize)
        .filter(|&e| e <= data.len())
        .with_context(|| format!("{name}: section {idx} data out of bounds"))?;
    Ok(&data[start..end])
}

#[inline]
fn c_str_static(strtab: &'static [u8], offset: u32) -> &'static [u8] {
    c_str(strtab, offset)
}

/// Global-symbol facts needed by the extraction fixpoint, produced by a
/// cheap unaligned scan without fully parsing (or realigning) the member.
#[derive(Clone, Copy)]
pub enum LazySym {
    StrongUndef(&'static [u8]),
    /// Weak undefineds do not drive extraction, but retaining their row keeps
    /// the summary exactly parallel to the full global-symbol table. The
    /// extraction prehash can then be reused verbatim by full parsing.
    WeakUndef(&'static [u8]),
    /// Non-common definition (weak or strong).
    Def(&'static [u8]),
    /// Real (non-weak, non-common) definition — upgrades commons.
    StrongDef(&'static [u8]),
    Common(&'static [u8]),
}

/// GCC's slim-LTO proxy ELF symbol table contains only `__gnu_lto_slim`.
/// The real linker-visible symbols live in `.gnu.lto_.symtab.*`, encoded as
/// two NUL-terminated strings (name and COMDAT key) followed by kind,
/// visibility, size, and slot fields. Decode the subset archive extraction
/// needs. Returning `None` is deliberate: an unfamiliar future encoding must
/// make early LTO extraction fail closed rather than discard a live member.
fn scan_gcc_lto_symbols(data: &'static [u8]) -> Option<(&'static [LazySym], &'static [GsymMeta])> {
    const RECORD_TAIL: usize = 1 + 1 + 8 + 4;
    const DEF: u8 = 0;
    const WEAK_DEF: u8 = 1;
    const UNDEF: u8 = 2;
    const WEAK_UNDEF: u8 = 3;
    const COMMON: u8 = 4;

    let next = |pos: &mut usize| -> Option<(&'static [u8], u8)> {
        let rest = data.get(*pos..)?;
        let name_len = rest.iter().position(|&byte| byte == 0)?;
        let name = &rest[..name_len];
        *pos = pos.checked_add(name_len + 1)?;
        let rest = data.get(*pos..)?;
        let comdat_len = rest.iter().position(|&byte| byte == 0)?;
        *pos = pos.checked_add(comdat_len + 1)?;
        let tail = data.get(*pos..pos.checked_add(RECORD_TAIL)?)?;
        let kind = tail[0];
        if kind > COMMON {
            return None;
        }
        *pos += RECORD_TAIL;
        Some((name, kind))
    };

    // Validate and count first so the metadata can use the same arena-backed,
    // exactly-sized representation as ordinary object summaries.
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < data.len() {
        next(&mut pos)?;
        count += 1;
    }
    let meta = arena_slice_zeroed::<GsymMeta>(count);
    let syms = arena_slice_uninit::<LazySym>(count);
    pos = 0;
    for (row, slot) in meta.iter_mut().zip(syms.iter_mut()) {
        let (name, kind) = next(&mut pos)?;
        let h = name_bytes_hash(name);
        let c = name_confirm(name);
        *row = GsymMeta {
            len: name.len() as u32,
            _pad: 0,
            h,
            c,
        };
        slot.write(match kind {
            DEF => LazySym::StrongDef(name),
            WEAK_DEF => LazySym::Def(name),
            UNDEF => LazySym::StrongUndef(name),
            WEAK_UNDEF => LazySym::WeakUndef(name),
            COMMON => LazySym::Common(name),
            _ => unreachable!(),
        });
    }
    // SAFETY: the validation pass counted exactly `count` records, and the
    // second pass initialized one slot for every metadata row.
    let syms = unsafe { std::slice::from_raw_parts(syms.as_ptr().cast::<LazySym>(), syms.len()) };
    Some((syms, meta))
}

/// An input file: eagerly parsed object, an archive member that stays a
/// cheap symbol summary until the reachability fixpoint extracts it, or a
/// shared object contributing runtime-bound definitions.
pub enum LoadedFile {
    Eager(&'static ObjectFile),
    Lazy {
        name: &'static str,
        data: &'static [u8],
        syms: &'static [LazySym],
        meta: &'static [GsymMeta],
    },
    Dso(bald_dynamic::SharedObject),
}

/// Unaligned symbol summary scan of a relocatable object. Only reads the
/// fields the extraction fixpoint needs; full validation happens later in
/// ObjectFile::parse for members that actually join the link.
pub fn scan_lazy_symbols(name: &str, data: &'static [u8]) -> Result<Vec<LazySym>> {
    Ok(scan_member(name, data)?.0)
}

/// Archive-member probe: returns the extraction-fixpoint symbol summary,
/// row-aligned parser-native metadata, and whether the member is LTO input
/// (bitcode, or ELF carrying `.gnu.lto_*` sections), plus whether an LTO
/// summary was understood,
/// discovered in one walk over the section headers. ELF LTO members retain
/// GCC's real IR summary so archive reachability can be decided before the
/// plugin is asked to compile them. Raw LLVM bitcode and unknown future LTO
/// encodings return an unknown summary so the caller can fail closed.
pub fn scan_member(
    name: &str,
    data: &'static [u8],
) -> Result<(Vec<LazySym>, &'static [GsymMeta], bool, bool)> {
    let (syms, meta, lto, summary_known) = scan_member_retained(name, data)?;
    Ok((syms.to_vec(), meta, lto, summary_known))
}

/// Internal archive-member probe whose immutable summary already has the
/// process lifetime required by `MemberUnit` and `LtoUnit`.
fn scan_member_retained(
    name: &str,
    data: &'static [u8],
) -> Result<(&'static [LazySym], &'static [GsymMeta], bool, bool)> {
    validate_elf64_section_table(name, data)?;
    scan_member_impl(name, data, true)
}

/// Scan the proxy ELF symbols of a fat LTO object that the plugin declined,
/// rather than its IR symbols. These rows must remain parallel to the ELF
/// symbol table because full parsing can reuse them.
fn scan_elf_member(
    name: &str,
    data: &'static [u8],
) -> Result<(&'static [LazySym], &'static [GsymMeta], bool, bool)> {
    validate_elf64_section_table(name, data)?;
    scan_member_impl(name, data, false)
}

/// Validate the fixed-width ELF64 section-table contract outside the parser's
/// profile-hot control-flow graph. The committed profile remains applicable
/// to valid files while every object, including a lazy archive member, passes
/// through this common gate before a 64-byte `Shdr` cast or bytewise walk.
#[inline(never)]
fn validate_elf64_section_table(name: &str, data: &[u8]) -> Result<()> {
    if data.len() >= std::mem::size_of::<Ehdr>()
        && data[..4] == ELF_MAGIC
        && data[4] == ELFCLASS64
        && data[5] == ELFDATA2LSB
    {
        let shoff = u64::from_le_bytes(data[0x28..0x30].try_into().unwrap());
        let shentsize = u16::from_le_bytes(data[0x3a..0x3c].try_into().unwrap());
        if !valid_section_header_entsize(shoff, shentsize) {
            bail!(
                "{name}: invalid ELF64 section header entry size {shentsize} (expected {})",
                std::mem::size_of::<Shdr>()
            );
        }
    }
    Ok(())
}

fn scan_member_impl(
    name: &str,
    data: &'static [u8],
    prefer_lto_symbols: bool,
) -> Result<(&'static [LazySym], &'static [GsymMeta], bool, bool)> {
    // The summary reads the same tables the parser does, so a 32-bit member
    // is widened here too — and the widened bytes are what a later full
    // parse of the same member sees, since it goes through the same door.
    let data = if elf32::is_elf32(data) {
        elf32::widen(name, data)?
    } else {
        data
    };
    let rd_u16 = |off: usize| -> Result<u16> {
        data.get(off..off + 2)
            .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
            .with_context(|| format!("{name}: truncated"))
    };
    // `let ... else` rather than `with_context`: the receiver is an Option, so
    // there is no source error to preserve, and anyhow's Context conversion
    // carries success-path code that this closure pays several times per
    // archive member. The message is unchanged.
    let rd_u64 = |off: usize| -> Result<u64> {
        let Some(b) = data.get(off..off + 8) else {
            bail!("{name}: truncated");
        };
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    };

    if is_bitcode(data) {
        return Ok((&[], &[], true, false));
    }
    if data.len() < 64 || data[..4] != ELF_MAGIC {
        bail!("{name}: not an ELF object");
    }
    let shoff = rd_u64(0x28)? as usize;
    // e_shnum == 0 means the real count is in section 0's sh_size (the
    // >64k-section extension) — same rule the full parse applies; without
    // it a giant member would summarize as having no symbols and surface
    // as a misleading "undefined symbol" instead of the real diagnostic.
    let mut shnum = rd_u16(0x3c)? as usize;
    if shnum == 0 && shoff != 0 {
        // checked: a garbage e_shoff near usize::MAX must fail like any
        // truncated read, not wrap around (debug builds panic on the
        // overflow; release would alias a bogus low offset).
        let ext = shoff
            .checked_add(0x20)
            .ok_or_else(|| anyhow::anyhow!("{name}: e_shoff overflows"))?;
        shnum = rd_u64(ext)? as usize;
    }
    let shstrndx = rd_u16(0x3e)? as usize;

    // Bound the section-header table once so each 64-byte header can be read
    // as a fixed-size array without per-field bounds checks (see the symbol
    // loop below for the same idea).
    let Some(sh_bytes) = shnum
        .checked_mul(64)
        .and_then(|n| shoff.checked_add(n))
        .and_then(|end| data.get(shoff..end))
    else {
        bail!("{name}: section headers out of bounds");
    };
    let shdr = |i: usize| -> &[u8; 64] { sh_bytes[i * 64..i * 64 + 64].try_into().unwrap() };

    // Section-name string table, for the `.gnu.lto_*` probe. Best-effort: a
    // missing or broken table just means "not LTO", as in `is_lto_bytes`.
    let shstr: &[u8] = if shstrndx < shnum {
        let ssh = shdr(shstrndx);
        let off = u64::from_le_bytes(ssh[24..32].try_into().unwrap()) as usize;
        let size = u64::from_le_bytes(ssh[32..40].try_into().unwrap()) as usize;
        off.checked_add(size)
            .and_then(|end| data.get(off..end))
            .unwrap_or(&[])
    } else {
        &[]
    };

    // One walk over the headers: spot `.gnu.lto_*` sections (LTO input) and
    // find the symbol table. The summary is still collected for an LTO
    // object — a fat LTO member the plugin declines joins the extraction
    // fixpoint like any other member.
    let mut lto = false;
    let mut lto_symtab = None;
    let mut symtab_shndx = None;
    for i in 0..shnum {
        let sh = shdr(i);
        let name_off = u32::from_le_bytes([sh[0], sh[1], sh[2], sh[3]]) as usize;
        if let Some(rest) = shstr.get(name_off..) {
            if !lto && rest.starts_with(b".gnu.lto_") {
                lto = true;
            }
            if prefer_lto_symbols
                && lto_symtab.is_none()
                && (rest.starts_with(b".gnu.lto_.symtab\0")
                    || rest.starts_with(b".gnu.lto_.symtab."))
            {
                let off = u64::from_le_bytes(sh[24..32].try_into().unwrap()) as usize;
                let size = u64::from_le_bytes(sh[32..40].try_into().unwrap()) as usize;
                lto_symtab = off.checked_add(size).and_then(|end| data.get(off..end));
            }
        }
        if symtab_shndx.is_none() && u32::from_le_bytes([sh[4], sh[5], sh[6], sh[7]]) == SHT_SYMTAB
        {
            symtab_shndx = Some(i);
        }
    }

    if lto
        && prefer_lto_symbols
        && let Some(summary) = lto_symtab.and_then(scan_gcc_lto_symbols)
    {
        return Ok((summary.0, summary.1, true, true));
    }

    let mut syms: &'static [LazySym] = &[];
    let mut meta: &'static [GsymMeta] = &[];
    if let Some(i) = symtab_shndx {
        let sh = shdr(i);
        let sym_off = u64::from_le_bytes(sh[24..32].try_into().unwrap()) as usize;
        let sym_count = (u64::from_le_bytes(sh[32..40].try_into().unwrap()) / 24) as usize;
        let first_global = u32::from_le_bytes(sh[44..48].try_into().unwrap()) as usize;
        // The whole symbol table must fit in the member, or a malformed
        // sh_size would drive `reserve` (below) into a multi-terabyte
        // allocation that aborts the process instead of erroring.
        if sym_count
            .checked_mul(24)
            .and_then(|n| sym_off.checked_add(n))
            .is_none_or(|end| end > data.len())
        {
            bail!("{name}: symbol table out of bounds");
        }
        let strtab_idx = u32::from_le_bytes([sh[40], sh[41], sh[42], sh[43]]) as usize;
        if strtab_idx >= shnum {
            bail!("{name}: symbol table string-table index out of range");
        }
        let ssh = shdr(strtab_idx);
        let str_off = u64::from_le_bytes(ssh[24..32].try_into().unwrap()) as usize;
        let str_size = u64::from_le_bytes(ssh[32..40].try_into().unwrap()) as usize;
        let strtab = str_off
            .checked_add(str_size)
            .and_then(|end| data.get(str_off..end))
            .with_context(|| format!("{name}: bad strtab"))?;

        // The symbol table is now known to lie within `data`, so slice it once
        // and read fields out of fixed-size arrays. `chunks_exact(24)` yields
        // exactly-24-byte slices; the `&[u8; 24]` cast turns every field access
        // below into a compile-time-checked array index, eliding the per-field
        // slice bounds checks the byte-at-offset reads incurred. This loop runs
        // over the globals of every archive member, so the saving compounds.
        let symtab = &data[sym_off..sym_off + sym_count * 24];
        let nglobals = sym_count.saturating_sub(first_global);
        let sym_slots = arena_slice_uninit::<LazySym>(nglobals);
        let globals = arena_slice_zeroed::<GsymMeta>(nglobals);
        for (gi, e) in symtab.chunks_exact(24).skip(first_global).enumerate() {
            let e: &[u8; 24] = e.try_into().unwrap();
            let st_name = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
            let st_info = e[4];
            let st_shndx = u16::from_le_bytes([e[6], e[7]]);
            // Find the NUL and build both hashes in the summary's first walk.
            // Resolution and any later full parse consume these exact bits.
            let (nm, h, c) = c_str_hash2(strtab, st_name);
            globals[gi] = GsymMeta {
                len: nm.len() as u32,
                _pad: 0,
                h,
                c,
            };
            let binding = st_info >> 4;
            let summary = if st_shndx == SHN_UNDEF {
                if binding == STB_WEAK {
                    LazySym::WeakUndef(nm)
                } else {
                    LazySym::StrongUndef(nm)
                }
            } else if st_shndx == SHN_COMMON {
                LazySym::Common(nm)
            } else if binding == STB_WEAK {
                LazySym::Def(nm)
            } else {
                LazySym::StrongDef(nm)
            };
            sym_slots[gi].write(summary);
        }
        // SAFETY: `chunks_exact(24)` has `sym_count` entries, skipping the
        // clamped `first_global` leaves exactly `nglobals`, and the loop
        // initialized the correspondingly indexed slot on every iteration.
        syms = unsafe {
            std::slice::from_raw_parts(sym_slots.as_ptr().cast::<LazySym>(), sym_slots.len())
        };
        meta = globals;
    }
    Ok((syms, meta, lto, !lto || !prefer_lto_symbols))
}

/// An input unit produced by path expansion. Expansion is the pass that has
/// every input's bytes hot in cache (it just read them), so it also does the
/// per-unit work up front: regular objects are fully parsed, archive members
/// are summarized for the extraction fixpoint, shared objects are parsed —
/// all inside the same parallel loop. Only LTO candidates stay raw, because
/// a linker plugin (not us) must consume their bits.
pub enum RawInput {
    /// A regular relocatable object (or --whole-archive member), fully
    /// parsed. Arena-boxed so the enum stays pointer-sized through the
    /// expansion collects — moving a ~200-byte ObjectFile by value through
    /// every collect/flatten showed up as a few percent of the link's
    /// instructions, and a heap Box would pay a malloc/free pair per file.
    Object(&'static ObjectFile),
    /// Possible LTO input: raw bitcode, or an ELF object carrying
    /// `.gnu.lto_*` sections. Left unparsed for the plugin claim pass.
    Lto(&'static LtoUnit),
    /// An archive member with its extraction-fixpoint symbol summary.
    Member(&'static MemberUnit),
    Dso(bald_dynamic::SharedObject),
}

/// Expanded inputs plus the object-like byte volume observed while flattening
/// archive groups. Routing can consume this without walking the flat vector a
/// second time.
pub struct ExpandedInputs {
    pub units: Vec<RawInput>,
    pub object_bytes: u64,
}

/// Payload of `RawInput::Lto`, arena-boxed so the enum stays two words —
/// these units travel through per-path collects and a flatten, and a fat
/// variant makes every move copy the largest variant's size.
pub struct LtoUnit {
    pub name: &'static str,
    pub data: &'static [u8],
    /// Linker-visible IR symbol summary for archive reachability. GCC embeds
    /// one in ELF LTO objects; raw LLVM bitcode has none, so `None` makes the
    /// optional early selection route fail closed and preserves the plugin's
    /// previous all-input behavior.
    pub syms: Option<&'static [LazySym]>,
    pub meta: &'static [GsymMeta],
    /// An archive member outside --whole-archive, which — if no plugin
    /// claims it — joins the extraction fixpoint like any member.
    pub lazy: bool,
}

/// Payload of `RawInput::Member`, arena-boxed for the same reason.
pub struct MemberUnit {
    pub name: &'static str,
    pub data: &'static [u8],
    pub syms: &'static [LazySym],
    pub meta: &'static [GsymMeta],
}

impl RawInput {
    /// Object-like units (candidates for LTO claiming) expose their bytes.
    pub fn object_bytes(&self) -> Option<(&str, &'static [u8])> {
        match self {
            RawInput::Object(obj) => Some((obj.name, obj.data)),
            RawInput::Lto(u) => Some((u.name, u.data)),
            RawInput::Member(u) => Some((u.name, u.data)),
            RawInput::Dso(_) => None,
        }
    }
}

/// Expand `-l` names and archives into a flat list of raw input units,
/// preserving command-line order. Splitting this from the parse lets the
/// driver interpose an LTO claim pass between expansion and parsing.
pub fn expand_inputs(
    inputs: &[Input],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> Result<Vec<RawInput>> {
    expand_inputs_mode(inputs, lib_dirs, static_mode, false, false).map(|expanded| expanded.units)
}

/// Expand inputs and retain their object-like byte volume for routing.
pub fn expand_inputs_with_stats(
    inputs: &[Input],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> Result<ExpandedInputs> {
    expand_inputs_mode(inputs, lib_dirs, static_mode, false, true)
}

/// Expansion variant for links whose sampled inputs are predominantly
/// larger than the arena-read cutoff. It trades the optimistic probe for one
/// size lookup and supplies that size to mmap, avoiding both the probe read
/// and memmap2's otherwise-internal fstat.
pub fn expand_inputs_known_lengths(
    inputs: &[Input],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> Result<Vec<RawInput>> {
    expand_inputs_mode(inputs, lib_dirs, static_mode, true, false).map(|expanded| expanded.units)
}

/// Known-length expansion variant that also retains routing statistics.
pub fn expand_inputs_known_lengths_with_stats(
    inputs: &[Input],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> Result<ExpandedInputs> {
    expand_inputs_mode(inputs, lib_dirs, static_mode, true, true)
}

#[derive(Clone, Copy)]
struct ExpansionPath {
    path: &'static str,
    dso_name: Option<&'static str>,
    as_needed: bool,
    whole_archive: bool,
    binary: bool,
    lazy: bool,
}

struct ExpansionContext<'a> {
    lib_dirs: &'a [PathBuf],
    static_mode: bool,
    prefer_known_len: bool,
}

fn expand_inputs_mode(
    inputs: &[Input],
    lib_dirs: &[PathBuf],
    static_mode: bool,
    prefer_known_len: bool,
    collect_stats: bool,
) -> Result<ExpandedInputs> {
    let paths: Vec<ExpansionPath> = inputs
        .iter()
        .map(|input| {
            // A -l resolves static-only under the global -static or a positional
            // -Bstatic region; a directly-named file is taken as given
            // (borrowed — no clone, no revalidation). Resolved library paths
            // (a handful per link) are leaked for the same 'static lifetime.
            let (p, dso_name): (&'static str, Option<&'static str>) = match &input.kind {
                InputKind::File(p) => (p, None),
                InputKind::Lib(name) => {
                    let resolved = find_library(
                        name,
                        lib_dirs,
                        static_mode || input.link_static,
                    )?;
                    // -lfoo and -l:filename name a searched library rather
                    // than directly naming the path found below a -L entry.
                    // If it is a DSO without DT_SONAME, GNU records
                    // libfoo.so / filename in DT_NEEDED, not that resolved
                    // path. Static archives never consume this identity.
                    let identity = name.strip_prefix(':').map_or_else(
                        || {
                            resolved
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                                .unwrap_or_else(|| resolved.to_string_lossy().into_owned())
                        },
                        str::to_string,
                    );
                    (leak_path(resolved), Some(String::leak(identity)))
                }
                // Frameworks are a Mach-O concept; reaching here means the
                // link was routed to the ELF backend, which cannot use one.
                InputKind::Framework(name) => {
                    anyhow::bail!("-framework {name} is a Mach-O option, but this is an ELF link")
                }
            };
            Ok(ExpansionPath {
                path: p,
                dso_name,
                as_needed: input.as_needed,
                whole_archive: input.whole_archive,
                binary: input.binary,
                // --whole-archive over --start-lib: an object the link line
                // says to take unconditionally is not a candidate.
                lazy: input.lazy && !input.whole_archive,
            })
        })
        .collect::<Result<_>>()?;
    let context = ExpansionContext {
        lib_dirs,
        static_mode,
        prefer_known_len,
    };

    // Collect into `Vec<Result<..>>`, NOT `Result<Vec<..>>`: the fallible
    // collect drops rayon to the unindexed path, which funnels every
    // `RawGroup` through per-thread buffers and tree merges — measured as
    // ~4k Vec growths and ~1M instructions on a 2000-object link. The
    // indexed collect writes each slot exactly once; errors surface in the
    // serial flatten below.
    let groups: Vec<Result<RawGroup>> = paths
        .par_iter()
        .map(|&input| {
            if input.binary {
                return binary_input(input.path);
            }
            if input.lazy {
                return lazy_object_input(input.path, prefer_known_len);
            }
            expand_path(input, &context, 0)
        })
        .collect();
    let cap = groups
        .iter()
        .map(|g| g.as_ref().map_or(0, RawGroup::len))
        .sum();
    let object_bytes = if collect_stats {
        groups.iter().fold(0u64, |bytes, group| {
            bytes.saturating_add(group.as_ref().map_or(0, RawGroup::object_bytes))
        })
    } else {
        0
    };
    let mut out = Vec::with_capacity(cap);
    for g in groups {
        g?.push_into(&mut out);
    }
    Ok(ExpandedInputs {
        units: out,
        object_bytes,
    })
}

/// Result of expanding one path: almost always a single unit (an object), so
/// the common case carries it inline instead of heap-allocating a Vec per
/// input file. Archives and linker scripts return the general form.
enum RawGroup {
    One(RawInput, u64),
    Many(Vec<RawInput>, u64),
}

impl RawGroup {
    fn len(&self) -> usize {
        match self {
            RawGroup::One(_, _) => 1,
            RawGroup::Many(v, _) => v.len(),
        }
    }

    fn push_into(self, out: &mut Vec<RawInput>) {
        match self {
            RawGroup::One(r, _) => out.push(r),
            RawGroup::Many(v, _) => out.extend(v),
        }
    }

    fn object_bytes(&self) -> u64 {
        match self {
            RawGroup::One(_, bytes) | RawGroup::Many(_, bytes) => *bytes,
        }
    }
}

/// Convert expanded units into loaded files. Expansion already did the heavy
/// per-unit work (parse / summarize / DSO parse), so the common case is a
/// cheap serial repack. Only unclaimed LTO candidates still need real work —
/// a rare case, handled in parallel when present.
pub fn materialize_raw(raw: Vec<RawInput>) -> Result<Vec<LoadedFile>> {
    if raw.iter().any(|u| matches!(u, RawInput::Lto(_))) {
        return raw.into_par_iter().map(materialize_one).collect();
    }
    // Reserve up front: collecting into `Result<Vec<_>>` discards the size
    // hint, and `LoadedFile` is wide enough that the doubling re-copies show
    // up on the profile.
    let mut out = Vec::with_capacity(raw.len());
    for u in raw {
        out.push(materialize_one(u)?);
    }
    Ok(out)
}

fn materialize_one(raw: RawInput) -> Result<LoadedFile> {
    match raw {
        RawInput::Object(obj) => Ok(LoadedFile::Eager(obj)),
        // An LTO candidate no plugin claimed. A command-line unit parses like
        // a named object (fat LTO objects link via their machine code; raw
        // bitcode gets `parse_object`'s clear diagnostic). A lazy member
        // joins the extraction fixpoint (bitcode members get the summary
        // scanner's diagnostic).
        RawInput::Lto(u) => {
            let (name, data) = (u.name, u.data);
            if u.lazy {
                if is_bitcode(data) {
                    bail!(
                        "{name}: LLVM bitcode (LTO) archive member, but no linker plugin \
                         claimed it. Pass -plugin <LLVMgold.so|liblto_plugin.so>, or \
                         recompile without -flto / with -ffat-lto-objects"
                    );
                }
                // A declined fat LTO member still links via its machine code.
                let (syms, meta, _, _) = scan_elf_member(name, data)?;
                Ok(LoadedFile::Lazy {
                    name,
                    data,
                    syms,
                    meta,
                })
            } else {
                Ok(LoadedFile::Eager(parse_object(name, data)?))
            }
        }
        RawInput::Member(u) => Ok(LoadedFile::Lazy {
            name: u.name,
            data: u.data,
            syms: u.syms,
            meta: u.meta,
        }),
        RawInput::Dso(dso) => Ok(LoadedFile::Dso(dso)),
    }
}

/// Resolve -l names against the search path, mmap every input, expand
/// archives into their members, and parse everything in parallel.
pub fn load_all(
    inputs: &[Input],
    lib_dirs: &[PathBuf],
    static_mode: bool,
) -> Result<Vec<LoadedFile>> {
    materialize_raw(expand_inputs(inputs, lib_dirs, static_mode)?)
}

/// Fully parse an object, realigning archive-member bytes when the ar
/// format's 2-byte alignment breaks our zero-copy Pod casts.
/// Parse an object during expansion, where a linker plugin may claim LTO
/// input: `None` means the file carries `.gnu.lto_*` sections and stays raw
/// for the claim pass. One walk decides both — the separate `is_lto_bytes`
/// pre-probe re-read every section header and name.
pub fn parse_object_or_lto(
    name: &'static str,
    data: &'static [u8],
    cache_key: Option<cache::Key>,
) -> Result<Option<&'static mut ObjectFile>> {
    if is_bitcode(data) {
        return Ok(None);
    }
    validate_elf64_section_table(name, data)?;
    ObjectFile::parse_impl(name, data, true, false, cache_key, None)
        .with_context(|| format!("failed to parse {name}"))
}

pub fn parse_object(name: &'static str, data: &'static [u8]) -> Result<&'static mut ObjectFile> {
    // Bitcode reaching here means LTO didn't consume it: no plugin was found,
    // or the plugin declined it. Report that clearly rather than failing the
    // ELF parse with a cryptic magic-mismatch error.
    if is_bitcode(data) {
        bail!(
            "{name}: LLVM bitcode (LTO) object, but no linker plugin claimed it. \
             Pass -plugin <LLVMgold.so|liblto_plugin.so>, or recompile without \
             -flto / with -ffat-lto-objects"
        );
    }
    // No whole-member copy for 2-aligned archive members: parse borrows the
    // bulk section content in place and aligns only the small structural
    // tables (headers/symbols/relocations) via `aligned_slice`.
    ObjectFile::parse(name, data).with_context(|| format!("failed to parse {name}"))
}

/// Parse the slim LTO object emitted by GCC's plugin for a relocatable link.
/// It is safe only as input to Bald's `-r` writer, which preserves its IR
/// sections for a later final LTO link instead of treating them as machine
/// code.
pub fn parse_relocatable_lto_object(
    name: &'static str,
    data: &'static [u8],
) -> Result<&'static mut ObjectFile> {
    validate_elf64_section_table(name, data)?;
    ObjectFile::parse_impl(name, data, false, true, None, None)?
        .with_context(|| format!("failed to parse relocatable LTO output {name}"))
}

fn parse_object_prehashed(
    name: &'static str,
    data: &'static [u8],
    globals: &'static [GsymMeta],
) -> Result<&'static mut ObjectFile> {
    // Bitcode reaching here means LTO didn't consume it: no plugin was found,
    // or the plugin declined it. Report that clearly rather than failing the
    // ELF parse with a cryptic magic-mismatch error.
    if is_bitcode(data) {
        bail!(
            "{name}: LLVM bitcode (LTO) object, but no linker plugin claimed it. \
             Pass -plugin <LLVMgold.so|liblto_plugin.so>, or recompile without \
             -flto / with -ffat-lto-objects"
        );
    }
    validate_elf64_section_table(name, data)?;
    // No whole-member copy for 2-aligned archive members: parse borrows the
    // bulk section content in place and aligns only the small structural
    // tables (headers/symbols/relocations) via `aligned_slice`.
    ObjectFile::parse_impl(name, data, false, false, None, Some(globals))?
        .with_context(|| format!("failed to parse {name}"))
}

/// Materialize the live subset chosen by the extraction fixpoint: eager
/// files pass through, extracted lazy members get their full parse (in
/// parallel), unextracted members are dropped, and shared objects split off
/// into their own list (they contribute symbols, not contents).
/// Parse slots for the extraction fixpoint's pipeline.
///
/// The drain is a serial worklist — on a Rust link it runs at ~2.2 of 16
/// cores for several ms — and the very next thing the link does is parse the
/// members it just marked live, which is pure parallel work depending only on
/// each member's bytes. `select_live` fills these slots as it marks, so the
/// parse happens INSIDE the drain's idle window instead of after it.
///
/// Slots are indexed by file, so the resulting order is exactly what the
/// sequential pass produced; parsing is a pure function of the member's
/// bytes, so the contents are identical too.
struct PreSlot {
    object: std::sync::OnceLock<Result<&'static ObjectFile>>,
    globals: std::sync::OnceLock<&'static [GsymMeta]>,
}

pub struct PreParsed(Vec<PreSlot>);

impl PreParsed {
    pub fn new(n: usize) -> Self {
        PreParsed(
            (0..n)
                .map(|_| PreSlot {
                    object: std::sync::OnceLock::new(),
                    globals: std::sync::OnceLock::new(),
                })
                .collect(),
        )
    }
    /// Retain the extraction pass's parser-native metadata for a lazy member.
    /// Rows are exactly parallel to that member's global symbol table.
    pub fn remember_globals(&self, idx: usize, globals: &'static [GsymMeta]) {
        let _ = self.0[idx].globals.set(globals);
    }
    /// Parse member `idx` into its slot. Called from the drain's scope.
    pub fn fill(
        &self,
        idx: usize,
        name: &'static str,
        data: &'static [u8],
    ) -> Option<&'static ObjectFile> {
        let parsed = match self.0[idx].globals.get().copied() {
            Some(globals) => parse_object_prehashed(name, data, globals),
            // Defensive: extraction records metadata before it can spawn.
            None => parse_object(name, data),
        };
        let _ = self.0[idx].object.set(parsed.map(|o| &*o));
        match self.0[idx].object.get()? {
            Ok(obj) => Some(*obj),
            Err(_) => None,
        }
    }
    fn take(&self, idx: usize) -> Option<Result<&'static ObjectFile>> {
        self.0[idx].object.get().map(|r| match r {
            Ok(o) => Ok(*o),
            // anyhow::Error is not Clone; re-raise with the same message.
            Err(e) => Err(anyhow::anyhow!("{e:#}")),
        })
    }
    fn globals(&self, idx: usize) -> Option<&'static [GsymMeta]> {
        self.0[idx].globals.get().copied()
    }
}

/// Parsed inputs split by kind while retaining their positions in the
/// expanded input table.
pub struct MaterializedInputs {
    pub files: Vec<FileRef>,
    pub dsos: Vec<bald_dynamic::SharedObject>,
    pub file_indices: Vec<usize>,
    pub dso_indices: Vec<usize>,
}

pub fn materialize(
    loaded: Vec<LoadedFile>,
    live: &[bool],
) -> Result<(Vec<FileRef>, Vec<bald_dynamic::SharedObject>)> {
    materialize_pre(loaded, live, None)
}

pub fn materialize_pre(
    loaded: Vec<LoadedFile>,
    live: &[bool],
    pre: Option<&PreParsed>,
) -> Result<(Vec<FileRef>, Vec<bald_dynamic::SharedObject>)> {
    let MaterializedInputs { files, dsos, .. } =
        materialize_pre_indexed(loaded, live, pre)?;
    Ok((files, dsos))
}

/// `materialize_pre` plus the original loaded-file index of every returned
/// object and DSO. The extraction pipeline uses object indices to attach
/// per-member analyses prepared beside parsing; dynamic layout uses both
/// vectors to preserve positional `--as-needed` decisions after the two input
/// kinds have been split apart.
pub fn materialize_pre_indexed(
    loaded: Vec<LoadedFile>,
    live: &[bool],
    pre: Option<&PreParsed>,
) -> Result<MaterializedInputs> {
    let mut dsos = Vec::new();
    let mut dso_indices = Vec::new();
    // `LoadedFile` is ~100 bytes; letting this grow by doubling re-copies
    // the whole table log(n) times.
    let mut objs = Vec::with_capacity(loaded.len());
    for (i, (f, &keep)) in loaded.into_iter().zip(live).enumerate() {
        if !keep {
            continue;
        }
        match f {
            LoadedFile::Dso(dso) => {
                dso_indices.push(i);
                dsos.push(dso);
            }
            other => objs.push((i, other)),
        }
    }
    // Only extracted lazy members still need parsing; an all-eager list (the
    // common object-only link) skips the parallel pass and its barrier.
    // The dense table holds borrows of the arena-resident objects — nothing
    // is moved or copied out of the arena.
    let indexed: Vec<(usize, FileRef)> = if objs
        .iter()
        .any(|(_, f)| matches!(f, LoadedFile::Lazy { .. }))
    {
        par_collect_ok(objs.into_par_iter().map(|(i, f)| {
            let obj = match f {
                LoadedFile::Eager(obj) => Ok(obj),
                // Served from the drain's pipeline when it got there first; the
                // fallback keeps this correct if the pipeline is off or a slot
                // was never filled.
                LoadedFile::Lazy { name, data, .. } => match pre.and_then(|p| p.take(i)) {
                    Some(r) => r,
                    None => match pre.and_then(|p| p.globals(i)) {
                        Some(globals) => parse_object_prehashed(name, data, globals),
                        // Small archive links keep the original materialize path.
                        None => parse_object(name, data),
                    }
                    .map(|o| &*o),
                },
                LoadedFile::Dso(_) => unreachable!(),
            }?;
            Ok((i, obj))
        }))?
    } else {
        objs.into_iter()
            .map(|(i, f)| match f {
                LoadedFile::Eager(obj) => (i, obj),
                _ => unreachable!(),
            })
            .collect()
    };
    let mut objects = Vec::with_capacity(indexed.len());
    let mut indices = Vec::with_capacity(indexed.len());
    for (idx, obj) in indexed {
        indices.push(idx);
        objects.push(obj);
    }
    Ok(MaterializedInputs {
        files: objects,
        dsos,
        file_indices: indices,
        dso_indices,
    })
}

/// Materialize the selected subset of a non-LTO raw input table directly.
///
/// Large sparse archives should not first expand every pointer-sized
/// `RawInput::Member` into a wide `LoadedFile` only to discard almost all of
/// them after extraction. The raw summaries are already sufficient for the
/// fixpoint; this consumes its live mask and parses just the selected rows,
/// retaining original indices for the parse/merge/GC pipelines.
pub fn materialize_selected_raw(
    raw: Vec<RawInput>,
    live: &[bool],
    pre: Option<&PreParsed>,
) -> Result<MaterializedInputs> {
    let selected = live.iter().filter(|&&keep| keep).count();
    let mut dsos = Vec::new();
    let mut dso_indices = Vec::new();
    let mut objs = Vec::with_capacity(selected);
    for (i, (unit, &keep)) in raw.into_iter().zip(live).enumerate() {
        if !keep {
            continue;
        }
        match unit {
            RawInput::Dso(dso) => {
                dso_indices.push(i);
                dsos.push(dso);
            }
            other => objs.push((i, other)),
        }
    }
    let indexed: Vec<(usize, FileRef)> = par_collect_ok(objs.into_par_iter().map(|(i, unit)| {
        let obj = match unit {
            RawInput::Object(obj) => Ok(obj),
            RawInput::Member(member) => match pre.and_then(|p| p.take(i)) {
                Some(result) => result,
                None => {
                    parse_object_prehashed(member.name, member.data, member.meta).map(|obj| &*obj)
                }
            },
            // The driver only selects this path after proving no LTO unit
            // remains, but keep the failure explicit if that invariant is
            // ever weakened.
            RawInput::Lto(_) => bail!("internal error: LTO unit in raw materialization"),
            RawInput::Dso(_) => unreachable!(),
        }?;
        Ok((i, obj))
    }))?;
    let mut objects = Vec::with_capacity(indexed.len());
    let mut indices = Vec::with_capacity(indexed.len());
    for (idx, obj) in indexed {
        indices.push(idx);
        objects.push(obj);
    }
    Ok(MaterializedInputs {
        files: objects,
        dsos,
        file_indices: indices,
        dso_indices,
    })
}

/// Leak an owned path as a `'static` display/name string. Only for the few
/// per-link resolved paths (libraries, linker-script entries); named objects
/// borrow argv directly.
fn leak_path(p: PathBuf) -> &'static str {
    match p.into_os_string().into_string() {
        Ok(s) => String::leak(s),
        Err(os) => String::leak(os.to_string_lossy().into_owned()),
    }
}

/// One object between `--start-lib` and `--end-lib`: an archive member in
/// everything but where it lives.
///
/// The object joins the link only if it defines something the link still
/// needs, which is what an archive member does — and is why rustc's lld
/// invocations bracket rlib objects this way instead of building archives.
/// Nothing downstream has to know: the extraction fixpoint already speaks in
/// members.
fn lazy_object_input(path: &'static str, prefer_known_len: bool) -> Result<RawGroup> {
    let (data, _) = mmap_input_meta_mode(Path::new(path), prefer_known_len)?;
    let (syms, meta, lto, summary_known) = scan_member_retained(path, data)?;
    let unit = if lto {
        RawInput::Lto(arena_box(LtoUnit {
            name: path,
            data,
            syms: summary_known.then_some(syms),
            meta,
            lazy: true,
        }))
    } else {
        RawInput::Member(arena_box(MemberUnit {
            name: path,
            data,
            syms,
            meta,
        }))
    };
    Ok(RawGroup::One(unit, data.len() as u64))
}

/// One `-b binary` input: the file's bytes, wrapped in an object.
fn binary_input(path: &'static str) -> Result<RawGroup> {
    let data = mmap_input(Path::new(path))?;
    let obj = binary_object(path, data);
    Ok(RawGroup::One(
        RawInput::Object(parse_object(path, obj)?),
        obj.len() as u64,
    ))
}

/// The object `-b binary` makes of a data file.
///
/// A build that wants a blob in its image — a firmware payload, a font, a
/// canned page of HTML — hands the file to the linker and reads it through
/// `_binary_<name>_start`. What ld does is wrap it in a relocatable object,
/// so that is what this does too, and everything downstream (resolution,
/// placement, the symbol table) sees an ordinary input.
///
/// `e_machine` is left at zero: the bytes have no architecture, and saying
/// so keeps the file usable in a cross link, where claiming the host's
/// would be a mismatch.
fn binary_object(path: &str, data: &[u8]) -> &'static [u8] {
    // ld's name mangling: the path as written, with everything that is not
    // alphanumeric turned into an underscore.
    let stem: String = path
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let names = [
        format!("_binary_{stem}_start"),
        format!("_binary_{stem}_end"),
        format!("_binary_{stem}_size"),
    ];

    let mut strtab = vec![0u8];
    let mut name_offs = Vec::new();
    for n in &names {
        name_offs.push(strtab.len() as u32);
        strtab.extend_from_slice(n.as_bytes());
        strtab.push(0);
    }
    let mut shstrtab = vec![0u8];
    let mut sh_name = |text: &str| -> u32 {
        let off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(text.as_bytes());
        shstrtab.push(0);
        off
    };
    let (n_data, n_symtab, n_strtab, n_shstrtab) = (
        sh_name(".data"),
        sh_name(".symtab"),
        sh_name(".strtab"),
        sh_name(".shstrtab"),
    );

    let size = data.len() as u64;
    // start and end bracket the content; size is the length itself, an
    // absolute symbol — which is why reading it takes the ADDRESS of
    // `_binary_..._size`, not its contents.
    let syms = [
        Sym {
            st_name: 0,
            st_info: 0,
            st_other: 0,
            st_shndx: 0,
            st_value: 0,
            st_size: 0,
        },
        Sym {
            st_name: name_offs[0],
            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
            st_other: 0,
            st_shndx: 1,
            st_value: 0,
            st_size: 0,
        },
        Sym {
            st_name: name_offs[1],
            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
            st_other: 0,
            st_shndx: 1,
            st_value: size,
            st_size: 0,
        },
        Sym {
            st_name: name_offs[2],
            st_info: (STB_GLOBAL << 4) | STT_NOTYPE,
            st_other: 0,
            st_shndx: SHN_ABS,
            st_value: size,
            st_size: 0,
        },
    ];

    let ehdr_size = std::mem::size_of::<Ehdr>() as u64;
    let shdr_size = std::mem::size_of::<Shdr>() as u64;
    let align8 = |v: u64| (v + 7) & !7;
    let data_off = ehdr_size;
    let symtab_off = align8(data_off + size);
    let symtab_size = (syms.len() * std::mem::size_of::<Sym>()) as u64;
    let strtab_off = symtab_off + symtab_size;
    let shstrtab_off = strtab_off + strtab.len() as u64;
    let shoff = align8(shstrtab_off + shstrtab.len() as u64);

    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(b"\x7fELF");
    ident[4] = 2; // ELFCLASS64
    ident[5] = 1; // ELFDATA2LSB
    ident[6] = EV_CURRENT;
    let ehdr = Ehdr {
        e_ident: ident,
        e_type: ET_REL,
        e_machine: 0,
        e_version: 1,
        e_entry: 0,
        e_phoff: 0,
        e_shoff: shoff,
        e_flags: 0,
        e_ehsize: ehdr_size as u16,
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: shdr_size as u16,
        e_shnum: 5,
        e_shstrndx: 4,
    };
    let empty = Shdr {
        sh_name: 0,
        sh_type: 0,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 0,
        sh_entsize: 0,
    };
    let shdrs = [
        empty,
        Shdr {
            sh_name: n_data,
            sh_type: SHT_PROGBITS,
            sh_flags: SHF_ALLOC | SHF_WRITE,
            sh_offset: data_off,
            sh_size: size,
            sh_addralign: 1,
            ..empty
        },
        Shdr {
            sh_name: n_symtab,
            sh_type: SHT_SYMTAB,
            sh_offset: symtab_off,
            sh_size: symtab_size,
            sh_link: 3,
            sh_info: 1, // one local (the null entry)
            sh_addralign: 8,
            sh_entsize: std::mem::size_of::<Sym>() as u64,
            ..empty
        },
        Shdr {
            sh_name: n_strtab,
            sh_type: SHT_STRTAB,
            sh_offset: strtab_off,
            sh_size: strtab.len() as u64,
            sh_addralign: 1,
            ..empty
        },
        Shdr {
            sh_name: n_shstrtab,
            sh_type: SHT_STRTAB,
            sh_offset: shstrtab_off,
            sh_size: shstrtab.len() as u64,
            sh_addralign: 1,
            ..empty
        },
    ];

    let mut out = vec![0u8; (shoff + shdrs.len() as u64 * shdr_size) as usize];
    out[..ehdr_size as usize].copy_from_slice(bytemuck::bytes_of(&ehdr));
    out[data_off as usize..][..data.len()].copy_from_slice(data);
    out[symtab_off as usize..][..symtab_size as usize]
        .copy_from_slice(bytemuck::cast_slice(&syms));
    out[strtab_off as usize..][..strtab.len()].copy_from_slice(&strtab);
    out[shstrtab_off as usize..][..shstrtab.len()].copy_from_slice(&shstrtab);
    out[shoff as usize..].copy_from_slice(bytemuck::cast_slice(&shdrs));
    Vec::leak(out)
}

fn expand_path(
    input: ExpansionPath,
    context: &ExpansionContext<'_>,
    depth: u32,
) -> Result<RawGroup> {
    let ExpansionPath {
        path,
        dso_name,
        as_needed,
        whole_archive,
        ..
    } = input;
    let lib_dirs = context.lib_dirs;
    let static_mode = context.static_mode;
    let prefer_known_len = context.prefer_known_len;
    if depth > 8 {
        bail!("{path}: linker scripts nested too deeply");
    }
    let (data, mtime_ns) = mmap_input_meta_mode(Path::new(path), prefer_known_len)?;
    match detect_kind(data) {
        // `.gnu.lto_*` objects defer to the plugin claim pass; everything
        // else parses right here, while the just-read bytes are hot. The
        // path IS the display name — no copy, no UTF-8 revalidation — and
        // one fused walk both classifies and parses. Whole regular files
        // carry a cache key (path + mtime); archive members don't — the
        // warm-relink hash cache only covers standalone objects.
        // The key is only worth carrying when the cache exists: the probe it
        // gates hashes the whole symtab + shstrtab per file (both to serve
        // cached tables AND to record fresh ones), which is pure waste under
        // BALD_CACHE=0.
        Kind::Object => match parse_object_or_lto(
            path,
            data,
            cache::enabled().then_some(cache::Key { path, mtime_ns }),
        )? {
            Some(obj) => Ok(RawGroup::One(RawInput::Object(obj), data.len() as u64)),
            None => Ok(RawGroup::One(
                {
                    let (syms, meta, _, summary_known) = scan_member_retained(path, data)?;
                    RawInput::Lto(arena_box(LtoUnit {
                        name: path,
                        data,
                        syms: summary_known.then_some(syms),
                        meta,
                        lazy: false,
                    }))
                },
                data.len() as u64,
            )),
        },
        Kind::Archive | Kind::ThinArchive => {
            let thin = detect_kind(data) == Kind::ThinArchive;
            // Per-member work (summary scan, or full parse under
            // --whole-archive) fans out: a single big archive would otherwise
            // hold one worker while the rest idle.
            let archive::ExpandedArchive {
                members,
                member_bytes,
            } = archive::parse_archive_with_stats(path, data, thin)?;
            let min_len = if !thin
                && !members.is_empty()
                && rayon::current_num_threads() > 32
                && data.len() / members.len() <= archive::TINY_MEMBER_BYTES
            {
                256
            } else {
                32
            };
            let scan_rmeta = std::env::var_os("BALD_SCAN_RMETA").is_some_and(|v| v == "1");
            let rust_rlib = path.ends_with(".rlib");
            members
                .into_par_iter()
                .with_min_len(min_len)
                .map(|m| {
                    if whole_archive {
                        return Ok(match parse_object_or_lto(m.name, m.data, None)? {
                            Some(obj) => RawInput::Object(obj),
                            None => {
                                let (syms, meta, _, summary_known) =
                                    scan_member_retained(m.name, m.data)?;
                                RawInput::Lto(arena_box(LtoUnit {
                                    name: m.name,
                                    data: m.data,
                                    syms: summary_known.then_some(syms),
                                    meta,
                                    lazy: false,
                                }))
                            }
                        });
                    }
                    // rustc puts one metadata-only ELF member named
                    // `lib.rmeta` in every rlib. It has no global symbols and
                    // SHF_EXCLUDE keeps its payload out of the link, so it can
                    // never trigger archive extraction. Mise has 795 of these
                    // (568 MB of payload in total); represent them by the same
                    // empty lazy summary without walking their ELF headers.
                    if rust_rlib && !scan_rmeta && m.name.ends_with("(lib.rmeta)") {
                        return Ok(RawInput::Member(arena_box(MemberUnit {
                            name: m.name,
                            data: m.data,
                            syms: &[],
                            meta: &[],
                        })));
                    }
                    // One header walk yields both the LTO verdict and the
                    // extraction-fixpoint summary.
                    let (syms, meta, lto, summary_known) =
                        scan_member_retained(m.name, m.data)?;
                    if lto {
                        return Ok(RawInput::Lto(arena_box(LtoUnit {
                            name: m.name,
                            data: m.data,
                            syms: summary_known.then_some(syms),
                            meta,
                            lazy: true,
                        })));
                    }
                    Ok(RawInput::Member(arena_box(MemberUnit {
                        name: m.name,
                        data: m.data,
                        syms,
                        meta,
                    })))
                })
                .collect::<Result<_>>()
                .map(|units| RawGroup::Many(units, member_bytes))
        }
        Kind::SharedObject => {
            if static_mode {
                bail!("{path}: cannot link a shared object with -static");
            }
            // A 32-bit library is widened like a 32-bit object: the reader
            // below wants a symbol table and a `.dynamic`, not a width.
            let data = if elf32::is_elf32(data) {
                elf32::widen(path, data)?
            } else {
                data
            };
            Ok(RawGroup::One(
                RawInput::Dso(bald_dynamic::SharedObject::parse(
                    path.to_string(),
                    dso_name.unwrap_or(path),
                    data,
                    as_needed,
                )?),
                0,
            ))
        }
        // Slim LLVM/GCC bitcode: defer, don't reject. It must reach `lto::run`
        // so the linker plugin can claim it and hand back machine code. Only if
        // no plugin claims it does `parse_object` reject it (in materialize).
        Kind::Bitcode => Ok(RawGroup::One(
            RawInput::Lto(arena_box(LtoUnit {
                name: path,
                data,
                syms: None,
                meta: &[],
                lazy: false,
            })),
            data.len() as u64,
        )),
        Kind::Unknown => {
            // glibc ships tiny ld scripts as .a stubs, e.g.
            // libm.a = "GROUP(libm-2.39.a libmvec.a)". Support the
            // GROUP/INPUT file-list subset; anything else is an error.
            let Some(script) = parse_input_script(data) else {
                bail!("{path}: unrecognized file type");
            };
            // A script that lays the image out has to be seen before layout
            // runs, which means the command line has to say so. Reading it
            // here and using only its file list would apply half of it.
            if script.sections.is_some() {
                bail!(
                    "{path}: this linker script has a SECTIONS command; pass it as \
                     `-T {path}` so its layout applies"
                );
            }
            let entries: Vec<ScriptEntry> = script
                .inputs
                .into_iter()
                .map(|i| ScriptEntry {
                    path: i.path,
                    as_needed: i.as_needed,
                })
                .collect();
            let parent = Path::new(path).parent().unwrap_or_else(|| Path::new("."));
            let mut out = Vec::new();
            let mut object_bytes = 0u64;
            for entry in entries {
                let p = if let Some(lib) = entry.path.strip_prefix("-l") {
                    find_library(lib, lib_dirs, static_mode)?
                } else {
                    let direct = PathBuf::from(&entry.path);
                    if direct.is_absolute() {
                        match probe(direct) {
                            Ok(p) => p,
                            Err(p) => p, // fails at open with the right error
                        }
                    } else {
                        // Bare names resolve against the script's directory,
                        // then the library search path (GNU ld semantics).
                        match probe(parent.join(&entry.path)) {
                            Ok(rel) => rel,
                            Err(_) => lib_dirs
                                .iter()
                                .map(|d| d.join(&entry.path))
                                .find_map(|p| probe(p).ok())
                                .unwrap_or(direct),
                        }
                    }
                };
                let group = expand_path(
                    ExpansionPath {
                        path: leak_path(p),
                        dso_name: None,
                        as_needed: as_needed || entry.as_needed,
                        whole_archive,
                        binary: false,
                        lazy: false,
                    },
                    context,
                    depth + 1,
                )?;
                object_bytes = object_bytes.saturating_add(group.object_bytes());
                group.push_into(&mut out);
            }
            Ok(RawGroup::Many(out, object_bytes))
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ScriptEntry {
    path: String,
    as_needed: bool,
}

/// A text input that is not an object, archive or shared object: a linker
/// script. Parsed in full (`bald_script`) so a real script's braces and
/// commands are understood, but only its INPUT/GROUP file list is used from
/// here — a script that also lays out the image has to arrive through `-T`,
/// where layout can see it. Returns None for anything that is not a script,
/// which is what turns a genuinely unrecognized file into a clear error.
fn parse_input_script(data: &[u8]) -> Option<bald_script::Script> {
    // Scripts are text and small; the bound keeps a stray binary out of the
    // parser rather than describing any real script.
    if data.len() > (1 << 20) || !data.is_ascii() {
        return None;
    }
    let script = bald_script::Script::parse(&String::from_utf8_lossy(data)).ok()?;
    let empty = script.inputs.is_empty() && script.sections.is_none() && script.entry.is_none();
    (!empty).then_some(script)
}

/// The INPUT/GROUP file list of a script, with each entry's AS_NEEDED scope.
#[cfg(test)]
fn parse_script_file_list(data: &[u8]) -> Option<Vec<ScriptEntry>> {
    let script = parse_input_script(data)?;
    if script.inputs.is_empty() {
        return None;
    }
    Some(
        script
            .inputs
            .into_iter()
            .map(|i| ScriptEntry {
                path: i.path,
                as_needed: i.as_needed,
            })
            .collect(),
    )
}

#[derive(PartialEq)]
enum Kind {
    Object,
    Archive,
    ThinArchive,
    SharedObject,
    Bitcode,
    Unknown,
}

/// LLVM bitcode: raw magic "BC\xc0\xde" or the 0x0B17C0DE wrapper header.
pub fn is_bitcode(data: &[u8]) -> bool {
    data.starts_with(b"BC\xc0\xde") || data.starts_with(&[0xde, 0xc0, 0x17, 0x0b])
}

fn detect_kind(data: &[u8]) -> Kind {
    if data.starts_with(ARCHIVE_MAGIC) {
        return Kind::Archive;
    }
    if data.starts_with(THIN_MAGIC) {
        return Kind::ThinArchive;
    }
    if is_bitcode(data) {
        return Kind::Bitcode;
    }
    if data.len() >= 18 && data[..4] == ELF_MAGIC {
        let e_type = u16::from_le_bytes([data[16], data[17]]);
        return match e_type {
            ET_REL => Kind::Object,
            ET_DYN => Kind::SharedObject,
            _ => Kind::Unknown,
        };
    }
    Kind::Unknown
}

/// `exists`, with failed probes fed to the null-link ledger: `-l`
/// resolution is a function of which candidate paths exist, so a file
/// APPEARING at an earlier-probed path must defeat the null link.
fn probe(path: PathBuf) -> std::result::Result<PathBuf, PathBuf> {
    if path.exists() {
        Ok(path)
    } else {
        // --verbose: the misses are the interesting half — this is the trace
        // someone reads to find out why a -l did not resolve to the library
        // they meant.
        if VERBOSE.load(std::sync::atomic::Ordering::Relaxed) {
            eprintln!("bald: attempt to open {} failed", path.display());
        }
        cache::note_miss(&path);
        Err(path)
    }
}

fn find_library(name: &str, dirs: &[PathBuf], static_mode: bool) -> Result<PathBuf> {
    // "-l:exact_filename" searches for the literal name.
    if let Some(exact) = name.strip_prefix(':') {
        for dir in dirs {
            if let Ok(path) = probe(dir.join(exact)) {
                return Ok(path);
            }
        }
        bail!("cannot find -l{name}");
    }
    // GNU search order per directory: lib<name>.so then lib<name>.a
    // (reversed under -static, which forbids .so entirely).
    for dir in dirs {
        if !static_mode
            && let Ok(so) = probe(dir.join(format!("lib{name}.so"))) {
                return Ok(so);
            }
        if let Ok(a) = probe(dir.join(format!("lib{name}.a"))) {
            return Ok(a);
        }
    }
    bail!(
        "cannot find -l{name} (searched {} director{})",
        dirs.len(),
        if dirs.len() == 1 { "y" } else { "ies" }
    );
}

#[cfg(test)]
mod hash_tests {
    use super::*;

    // xorshift so the test needs no dev-dependencies; coverage matters more
    // than the quality of the randomness here.
    fn rng(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    /// The combined metadata producer must agree with the two separate
    /// producers (`c_str_hash` for routing, `name_confirm` for keyed identity)
    /// for every name length — probe-time equality
    /// compares values from both, so any divergence is silent misresolution.
    #[test]
    fn combined_metadata_matches_separate_lanes() {
        let mut state = 0x1234_5678_9abc_def0u64;
        // Every length through several NH pair/word/chunk boundaries, the 8KB
        // chunk edge (8185..8200 crosses the recursive fallback), and a deep
        // multi-chunk name.
        let lengths: Vec<usize> = (0..64)
            .chain([100, 255, 1000, 4095, 4096, 4097])
            .chain(8185..8200)
            .chain([16384, 40000])
            .collect();
        for &len in &lengths {
            for pad in [1usize, 9] {
                // strtab = [prefix byte][name][NUL][pad garbage] so reads are
                // exercised both mid-buffer and near the end (pad=1: the NUL
                // is the final byte, forcing the scalar tail).
                let mut strtab = vec![0xA5u8; 1 + len + pad];
                for b in &mut strtab[1..1 + len] {
                    *b = (rng(&mut state) % 255) as u8 + 1; // non-NUL
                }
                strtab[1 + len] = 0;
                let (name, h, c) = c_str_hash2(&strtab, 1);
                let (name1, h1) = c_str_hash(&strtab, 1);
                assert_eq!(name, name1);
                assert_eq!(name.len(), len);
                assert_eq!(h, h1, "routing lane diverged at len {len} pad {pad}");
                assert_eq!(
                    c,
                    name_confirm(name),
                    "confirm lane diverged at len {len} pad {pad}"
                );
                assert_eq!(h, name_bytes_hash(name));
            }
        }
        // Degenerate offsets: empty name, offset at/past the end.
        let strtab = b"\0abc\0";
        assert_eq!(
            c_str_hash2(strtab, 0),
            (&b""[..], c_str_hash(strtab, 0).1, name_confirm(b""))
        );
        assert_eq!(c_str_hash2(strtab, 5).2, name_confirm(b""));
        assert_eq!(c_str_hash2(strtab, 9).2, name_confirm(b""));
        // Unterminated name running to the end of the strtab.
        let strtab = b"xhello";
        let (name, h, c) = c_str_hash2(strtab, 1);
        assert_eq!(name, b"hello");
        assert_eq!(h, c_str_hash(strtab, 1).1);
        assert_eq!(c, name_confirm(b"hello"));
    }

    #[test]
    fn route_collision_keeps_distinct_keyed_identity() {
        // The route deliberately samples [0..8], [36..44], and [72..80].
        // A difference elsewhere must be allowed to collide there while the
        // keyed identity lane still distinguishes the two symbol names.
        let a = [b'x'; 80];
        let mut b = a;
        b[16] = b'y';
        assert_eq!(name_bytes_hash(&a), name_bytes_hash(&b));
        assert_ne!(name_confirm(&a), name_confirm(&b));
    }

    #[test]
    fn input_script_preserves_as_needed_scope() {
        let entries = parse_script_file_list(
            b"OUTPUT_FORMAT(\"elf64-x86-64\") GROUP(\"a path.o\" AS_NEEDED(libx.so liby.so) elf-helper.o)",
        )
        .unwrap();
        let got: Vec<_> = entries
            .iter()
            .map(|entry| (entry.path.as_str(), entry.as_needed))
            .collect();
        assert_eq!(
            got,
            [
                ("a path.o", false),
                ("libx.so", true),
                ("liby.so", true),
                ("elf-helper.o", false),
            ]
        );
    }

    #[test]
    fn input_script_rejects_unbalanced_groups() {
        assert!(parse_script_file_list(b"GROUP(a.o AS_NEEDED(libx.so)").is_none());
        assert!(parse_script_file_list(b"GROUP a.o").is_none());
    }
}
