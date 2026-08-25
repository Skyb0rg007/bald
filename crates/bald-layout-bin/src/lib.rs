//! Layout phase 1: bin input sections into output sections, deduplicate
//! SHF_MERGE fragments, allocate common symbols in .bss, merge program
//! property notes, and reserve the build-id note. Produces the placements
//! every later phase keys on.


pub mod cgsort;

use std::collections::BTreeMap;
use std::hash::Hasher;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail};
use hashbrown::HashTable;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHasher, FxHashSet};

use bald_elf::*;
use bald_input::{FileRef, ObjectFile};
use bald_layout_types::*;
use bald_resolve::{Definition, Resolution};

/// Everything phase 1 decides.
pub struct Bin {
    pub outsecs: OutSecs,
    /// placements[file][shndx]
    pub placements: Vec<&'static mut [Placement]>,
    /// Fragment maps for SHF_MERGE inputs, in `merge_inputs` order. Each
    /// input's otherwise-unused MERGE_SEC placement offset stores its index.
    pub merge: Vec<FragMap>,
    pub merge_inputs: Vec<(u32, u32)>,
    pub merge_writes: Vec<MergeWriteGroup>,
    pub many_merge_frags: bool,
    /// (global idx, offset in .bss) per common symbol.
    pub common_offsets: Vec<(u32, u64)>,
    /// Output section the common symbols were allocated in (`.bss`, or
    /// wherever a script's `*(COMMON)` put them).
    pub common_sec: Option<u32>,
    /// The body of each script output section, to be replayed against the
    /// address layout gives it. A replacing script re-runs these; an INSERT
    /// script keeps the offsets binning already wrote from them.
    pub script_plans: Vec<ScriptSecPlan>,
    /// The provisional replay: where each symbol assignment, data command
    /// and fill landed with the sections at the offsets binning assumed.
    pub script_dots: Vec<(u32, u32, u64)>,
    pub script_data: Vec<(u32, u32, u64, u8)>,
    pub script_fills: Vec<ScriptWrite>,
    /// Output sections built from SHF_LINK_ORDER inputs, and the output
    /// section their sh_link points at: the header says so, as ld's does.
    pub link_order_targets: Vec<(u32, u32)>,
    pub gnu_properties: Vec<(u32, u32)>,
    pub gnu_property_sec: Option<u32>,
    /// Fully merged `.riscv.attributes` payload and its synthetic section.
    pub riscv_attributes: Option<Vec<u8>>,
    pub riscv_attributes_sec: Option<u32>,
    pub build_id_sec: Option<u32>,
    pub package_note_sec: Option<u32>,
    pub memtag_note_sec: Option<u32>,
    pub stack_exec: bool,
    /// Any input section bound for the rebuilt .eh_frame? Lets the dynamic-
    /// shape pass skip the whole-link placement scan when there is none.
    pub has_eh_frame: bool,
}

/// Dedup shard count and selector: fragments partition by content, so the
/// merge layout that falls out is deterministic. Use middle hash bits: the
/// low bits select hashbrown's initial bucket and its SIMD tag uses the top
/// seven. Keeping the shard selector independent preserves both sources of
/// entropy inside each shard.
const SMALL_MERGE_SHARDS: usize = 8;
const SMALL_MERGE_OFFSETS: usize = SMALL_MERGE_SHARDS + 1;
// Large debug links run this phase with twelve workers. Sixteen shards leave
// an imbalanced 12+4 wave; 32 make the last wave half-sized while retaining
// power-of-two hash partitioning. Smaller links avoid the extra scan setup.
const LARGE_MERGE_SHARDS: usize = 32;
const LARGE_MERGE_OFFSETS: usize = LARGE_MERGE_SHARDS + 1;
const LARGE_MERGE_SHARDS_MIN_BYTES: u64 = 8 << 20;
const PARALLEL_BIN_SECTION_CUTOFF: usize = 8192;

#[inline]
fn shard_of<const SHARDS: usize>(h: u64) -> usize {
    (h >> 32) as usize & (SHARDS - 1)
}

/// One scanned fragment: its hash, original index within the section
/// (offset maps are built in original order), and byte range.
#[repr(C, packed)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct FragScan {
    h: u64,
    fi: u32,
    in_off: u32,
    len: u32,
}

const _: [(); 20] = [(); size_of::<FragScan>()];

/// Scan-order staging record. The slice index is the fragment index and the
/// input offset is the prefix sum of `len`, so neither needs to be stored.
#[repr(C, packed)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct FragStage {
    h: u64,
    len: u32,
}

const _: [(); 12] = [(); size_of::<FragStage>()];

/// One distinct fragment in a shard/output-name transient dedup table. The
/// input files stay mapped for the link, so pointer + length represents the
/// fragment without a 16-byte fat slice. The table's Swiss control bytes
/// retain the routing hash; exact bytes confirm the rare tag collision, so
/// the entry itself needs neither the full hash nor an output-name field.
/// This table dominates random reads on debug-heavy links.
#[repr(C)]
struct DedupEntry {
    frag: *const u8,
    len: u32,
    out: u32,
}

const _: [(); 16] = [(); size_of::<DedupEntry>()];

/// Hashbrown asks for an entry hasher only when a table outgrows its fragment
/// census estimate. Keeping that recovery path outlined prevents it from
/// inflating the usual no-growth dedup loop.
#[cold]
#[inline(never)]
fn rehash_dedup_entry(e: &DedupEntry) -> u64 {
    // SAFETY: every entry points into an input mapping that lives for the
    // entire link, and `len` was validated before the entry was inserted.
    let frag = unsafe { std::slice::from_raw_parts(e.frag, e.len as usize) };
    let mut h = FxHasher::default();
    h.write(frag);
    h.finish()
}

/// Equality for the long merge strings that dominate duplicate-heavy debug
/// links. Almost every hash-table candidate is genuinely equal, so compare
/// two full 16-byte lanes per iteration and avoid libc memcmp's call/dispatch
/// and three-way ordering work. The caller retains slice equality for short
/// fragments, where setup costs more than the loop.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn long_merge_fragment_equal(a: *const u8, b: *const u8, len: usize) -> bool {
    debug_assert!(len >= 32);
    #[inline(always)]
    unsafe fn equal_32(a: *const u8, b: *const u8) -> bool {
        use core::arch::x86_64::{
            __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
            _mm_setzero_si128, _mm_xor_si128,
        };
        // SAFETY: the caller supplies two readable 32-byte ranges.
        unsafe {
            let d0 = _mm_xor_si128(
                _mm_loadu_si128(a.cast::<__m128i>()),
                _mm_loadu_si128(b.cast::<__m128i>()),
            );
            let d1 = _mm_xor_si128(
                _mm_loadu_si128(a.add(16).cast::<__m128i>()),
                _mm_loadu_si128(b.add(16).cast::<__m128i>()),
            );
            _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(d0, d1), _mm_setzero_si128())) == 0xffff
        }
    }

    let mut pos = 0usize;
    while pos + 32 <= len {
        // SAFETY: the loop condition proves both 32-byte ranges are in bounds.
        if !unsafe { equal_32(a.add(pos), b.add(pos)) } {
            return false;
        }
        pos += 32;
    }
    if pos != len {
        // Compare an overlapping final block rather than dispatching a short
        // tail. `len >= 32` proves this start is in bounds.
        return unsafe { equal_32(a.add(len - 32), b.add(len - 32)) };
    }
    true
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
unsafe fn long_merge_fragment_equal(a: *const u8, b: *const u8, len: usize) -> bool {
    // SAFETY: the caller supplies two readable `len`-byte ranges.
    unsafe { std::slice::from_raw_parts(a, len) == std::slice::from_raw_parts(b, len) }
}

/// Deduplicate one content-shard slice. Alignment one is overwhelmingly
/// common (`.debug_str` / `.debug_line_str`), so select that variant once per
/// section rather than testing every hash-table candidate and every new
/// fragment. The strict variant retains the mixed-alignment rule for constant
/// pools which share a canonical output section.
#[derive(Clone, Copy)]
struct FragmentSlots {
    ptr: *mut MergeFrag,
    len: usize,
}

#[inline(never)]
fn dedup_fragment_slice<const CHECK_ALIGN: bool>(
    own: &[FragScan],
    data: &[u8],
    table: &mut HashTable<DedupEntry>,
    output: FragmentSlots,
    align: u64,
    local: &mut u64,
    mut writes: Option<&mut Vec<MergeWrite>>,
) {
    let align = if CHECK_ALIGN {
        debug_assert!(align > 1);
        align
    } else {
        debug_assert_eq!(align, 1);
        1
    };
    // A name's write stream spans many input sections. Only combine records
    // produced by this call: those sources are proven to belong to the same
    // validated `data` mapping, whereas two unrelated mappings may happen to
    // be adjacent in the virtual address space.
    let first_write = writes.as_ref().map_or(0, |writes| writes.len());
    for &FragScan { h, fi, in_off, len } in own {
        debug_assert!(in_off as usize + len as usize <= data.len());
        // Fresh scans construct each range while walking `data`; cached scans
        // validate it once at decode.
        let frag =
            unsafe { std::slice::from_raw_parts(data.as_ptr().add(in_off as usize), len as usize) };
        let (out, owned) = match table.entry(
            h,
            |e| {
                e.len == len
                    // Equal bytes are interchangeable only when the existing
                    // placement satisfies this input section's alignment.
                    // The shard base is aligned to the output section's
                    // maximum alignment, so the shard-local test is exact.
                    && (!CHECK_ALIGN || (e.out as u64) & (align - 1) == 0)
                    // SAFETY: the pointer addresses `data`, whose input
                    // mapping lives for the whole link.
                    && unsafe { std::slice::from_raw_parts(e.frag, e.len as usize) == frag }
            },
            rehash_dedup_entry,
        ) {
            hashbrown::hash_table::Entry::Occupied(o) => (o.get().out as u64, false),
            hashbrown::hash_table::Entry::Vacant(vac) => {
                let o = align_up(*local, align);
                *local = o + len as u64;
                vac.insert(DedupEntry {
                    frag: frag.as_ptr(),
                    len,
                    out: o as u32,
                });
                if let Some(writes) = writes.as_mut() {
                    let write = MergeWrite::new(frag.as_ptr(), o as u32, len);
                    let coalesced = writes.len() > first_write
                        && writes.last_mut().is_some_and(|last| {
                            // SAFETY: every record since `first_write` points
                            // into this invocation's `data` slice.
                            unsafe { last.try_coalesce(write) }
                        });
                    if !coalesced {
                        writes.push(write);
                    }
                }
                (o, true)
            }
        };
        debug_assert!((fi as usize) < output.len);
        // SAFETY: `fi < output.len`, and this shard is the only writer of this slot.
        unsafe {
            output.ptr.add(fi as usize).write(MergeFrag {
                in_off,
                out_off: out as u32,
                len,
                owned,
            });
        }
    }
}

/// Giant duplicate-heavy string populations use the same dedup semantics as
/// `dedup_fragment_slice`, but a different equality loop. Keep this as a
/// separate hot-loop clone: adding a per-candidate route to the established
/// loop costs smaller links, and also discards that loop's retained PGO data.
#[inline(never)]
fn dedup_fragment_slice_long<const CHECK_ALIGN: bool>(
    own: &[FragScan],
    data: &[u8],
    table: &mut HashTable<DedupEntry>,
    output: FragmentSlots,
    align: u64,
    local: &mut u64,
    mut writes: Option<&mut Vec<MergeWrite>>,
) {
    let align = if CHECK_ALIGN {
        debug_assert!(align > 1);
        align
    } else {
        debug_assert_eq!(align, 1);
        1
    };
    let first_write = writes.as_ref().map_or(0, |writes| writes.len());
    for &FragScan { h, fi, in_off, len } in own {
        debug_assert!(in_off as usize + len as usize <= data.len());
        // SAFETY: fresh scans construct the range and cached scans validate it.
        let frag =
            unsafe { std::slice::from_raw_parts(data.as_ptr().add(in_off as usize), len as usize) };
        let (out, owned) = match table.entry(
            h,
            |e| {
                e.len == len
                    && (!CHECK_ALIGN || (e.out as u64) & (align - 1) == 0)
                    && if len >= 32 {
                        // SAFETY: both fragment ranges were validated and the
                        // equal-length checks above prove both spans.
                        unsafe { long_merge_fragment_equal(e.frag, frag.as_ptr(), len as usize) }
                    } else {
                        // SAFETY: the pointer addresses an input mapping that
                        // lives for the whole link.
                        unsafe { std::slice::from_raw_parts(e.frag, e.len as usize) == frag }
                    }
            },
            rehash_dedup_entry,
        ) {
            hashbrown::hash_table::Entry::Occupied(o) => (o.get().out as u64, false),
            hashbrown::hash_table::Entry::Vacant(vac) => {
                let o = align_up(*local, align);
                *local = o + len as u64;
                vac.insert(DedupEntry {
                    frag: frag.as_ptr(),
                    len,
                    out: o as u32,
                });
                if let Some(writes) = writes.as_mut() {
                    let write = MergeWrite::new(frag.as_ptr(), o as u32, len);
                    let coalesced = writes.len() > first_write
                        && writes.last_mut().is_some_and(|last| {
                            // SAFETY: every record since `first_write` points
                            // into this invocation's `data` slice.
                            unsafe { last.try_coalesce(write) }
                        });
                    if !coalesced {
                        writes.push(write);
                    }
                }
                (o, true)
            }
        };
        debug_assert!((fi as usize) < output.len);
        // SAFETY: `fi < output.len`, and this shard is the only writer of this slot.
        unsafe {
            output.ptr.add(fi as usize).write(MergeFrag {
                in_off,
                out_off: out as u32,
                len,
                owned,
            });
        }
    }
}

/// One merge section's scan result: fragments counting-sorted by shard
/// (stable), plus the shard boundary offsets.
type ScanSec<const OFFSETS: usize> = (&'static [FragScan], &'static [u32; OFFSETS]);

struct ScannedSections<const OFFSETS: usize> {
    sections: Vec<(ScanSec<OFFSETS>, bool)>,
    /// First byte-identical section with the same output name and fragment
    /// grammar. A representative points to itself.
    representatives: Vec<u32>,
}

struct DedupScans<const OFFSETS: usize> {
    sections: Vec<ScanSec<OFFSETS>>,
    representatives: Vec<u32>,
}

enum ScannedSectionsAny {
    Small(ScannedSections<SMALL_MERGE_OFFSETS>),
    Large(ScannedSections<LARGE_MERGE_OFFSETS>),
}

type LargeScan = (ScanSec<LARGE_MERGE_OFFSETS>, bool);

/// Large-shard fragment scans completed beside archive-member parsing. The
/// global dedup still runs later in command-line order; only the pure
/// per-section boundary/hash/counting-sort pass moves into the extraction
/// window while each member's bytes are already hot.
pub struct MergePipeline {
    slots: Vec<std::sync::OnceLock<Vec<(u32, LargeScan)>>>,
    strip_debug: bool,
    has_scans: AtomicBool,
}

impl MergePipeline {
    pub fn new(n: usize, strip_debug: bool) -> Self {
        Self {
            slots: (0..n).map(|_| std::sync::OnceLock::new()).collect(),
            strip_debug,
            has_scans: AtomicBool::new(false),
        }
    }

    pub fn fill(&self, idx: usize, obj: &'static ObjectFile) {
        let scans = (|| -> Result<Vec<(u32, LargeScan)>> {
            let mut out = Vec::new();
            for (shndx, shdr) in obj.sections.iter().enumerate() {
                if shdr.sh_flags & SHF_MERGE == 0 || name_irrelevant_type(shdr.sh_type) {
                    continue;
                }
                let name = obj.section_name(shdr);
                if !is_placed(shdr, name, self.strip_debug) {
                    continue;
                }
                let data = obj.section_bytes(shndx)?;
                if !is_mergeable(shdr, data, !obj.relas_for(shndx)?.is_empty()) {
                    continue;
                }
                out.push((
                    shndx as u32,
                    scan_merge_section_obj::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
                        obj,
                        shndx as u32,
                    )?,
                ));
            }
            Ok(out)
        })();
        // This work is speculative: a malformed section in a discarded
        // COMDAT must not turn into an early link error. Drop this member's
        // prepared scans on failure and let the ordinary active-section pass
        // reproduce the original error timing and scope.
        let scans = scans.unwrap_or_default();
        let has_scans = !scans.is_empty();
        if self.slots[idx].set(scans).is_ok() && has_scans {
            self.has_scans.store(true, Ordering::Relaxed);
        }
    }

    pub fn has_scans(&self) -> bool {
        self.has_scans.load(Ordering::Relaxed)
    }

    fn get(&self, idx: usize, shndx: u32) -> Option<LargeScan> {
        self.slots[idx]
            .get()?
            .iter()
            .find(|(s, _)| *s == shndx)
            .map(|(_, x)| *x)
    }
}

/// Stable counting sort of one section's fragments into content-shard groups.
///
/// The scan-order staging table retains only each fragment's hash and length.
/// Its offset is the running length and its slice index is `FragScan::fi`.
fn bucket_by_shard<const SHARDS: usize, const OFFSETS: usize>(
    v: &[FragStage],
    counts: [u32; SHARDS],
) -> ScanSec<OFFSETS> {
    debug_assert_eq!(OFFSETS, SHARDS + 1);
    let mut offsets = [0u32; OFFSETS];
    for sh in 0..SHARDS {
        offsets[sh + 1] = offsets[sh] + counts[sh];
    }
    // The scatter below writes in shard order, so letting it make the first
    // touch on virgin pages faults them in random order (measured 4.8% slower
    // on a debug Rust link, with +5.6k minor faults). Prefault one byte per
    // 4 KiB allocation span sequentially, but do not memset all 20 bytes of
    // every record merely to overwrite them below. At most one unaligned
    // trailing page remains for the scatter to touch. Volatile keeps these
    // deliberately dead byte stores from being removed before the scatter.
    let sorted = bald_input::arena_slice_sparse_prefault::<FragScan>(v.len());
    let mut cursor = offsets;
    let mut in_off = 0u32;
    for (fi, &FragStage { h, len }) in v.iter().enumerate() {
        let sh = shard_of::<SHARDS>(h);
        let pos = cursor[sh] as usize;
        debug_assert!(pos < sorted.len());
        // SAFETY: `counts` was accumulated from exactly the entries in `v`.
        // `offsets` partitions `0..v.len()` by those counts, and each shard's
        // cursor advances once for every entry assigned to that shard.
        unsafe {
            sorted
                .as_mut_ptr()
                .add(pos)
                .write(std::mem::MaybeUninit::new(FragScan {
                    h,
                    fi: fi as u32,
                    in_off,
                    len,
                }));
        }
        cursor[sh] += 1;
        in_off += len;
    }
    // SAFETY: the counting scatter above initializes every slot exactly once.
    let sorted =
        unsafe { std::slice::from_raw_parts(sorted.as_ptr().cast::<FragScan>(), sorted.len()) };
    (sorted, &*bald_input::arena_box(offsets))
}

/// Phase 1 of SHF_MERGE dedup (parallel): split each mergeable section into
/// fragments (NUL-terminated strings or fixed-size records), hash each, and
/// counting-sort the section's fragments by shard — stable, so within a
/// shard the original order (and hence first-occurrence dedup order) is
/// preserved. This is the heavy half — SIMD NUL search plus hashing over
/// ~12MB of .debug_str on a ripgrep link — and reads only `files` and the
/// merge-input list, so the parallel binning path runs it CONCURRENTLY with
/// the serial chunk fold.
/// Serve one merge section's scan from the warm-relink cache: walk the
/// file's blob for a record with this section index, and check the shard
/// count still matches. The tables are Pod slices into the cache mmap.
fn cached_merge_scan<const OFFSETS: usize>(
    obj: &ObjectFile,
    shndx: u32,
) -> Option<ScanSec<OFFSETS>> {
    let blob = bald_input::cache::mergescan(obj.name)?;
    let section_len = obj.section_bytes(shndx as usize).ok()?.len() as u64;
    if blob.len() < 8 {
        return None;
    }
    let rd = |o: usize| -> Option<usize> {
        Some(u32::from_le_bytes(blob.get(o..o + 4)?.try_into().ok()?) as usize)
    };
    let nsecs = u32::from_le_bytes(blob[0..4].try_into().ok()?) as usize;
    // One bald binary can select either monomorphized shard width based on
    // the whole link's merge-byte volume. A cache recorded before an input
    // change may therefore carry the other width; reject it instead of
    // interpreting its first fragment bytes as additional offsets.
    if rd(4)? != OFFSETS * size_of::<u32>() {
        return None;
    }
    let mut off = 8usize;
    let owidth = OFFSETS * size_of::<u32>();
    for _ in 0..nsecs {
        let sx = rd(off)?;
        let nfrags = rd(off + 4)?;
        let obytes = (off + 8, off + 8 + owidth);
        let fstart = obytes.1.next_multiple_of(8);
        let fbytes = (
            fstart,
            fstart.checked_add(nfrags.checked_mul(size_of::<FragScan>())?)?,
        );
        if fbytes.1 > blob.len() {
            return None;
        }
        if sx == shndx as usize {
            let offsets: &'static [u32] = bytemuck::cast_slice(&blob[obytes.0..obytes.1]);
            let offsets: &'static [u32; OFFSETS] = offsets.try_into().ok()?;
            let frags: &'static [FragScan] = bytemuck::cast_slice(&blob[fbytes.0..fbytes.1]);
            // Internal consistency: shard offsets partition the fragment
            // table, every byte range lies within its input section, and `fi`
            // is a permutation of 0..len. These uphold the unchecked reads and
            // parallel raw writes in dedup_frags.
            if offsets[0] != 0
                || *offsets.last()? as usize != frags.len()
                || offsets.windows(2).any(|w| w[0] > w[1])
            {
                return None;
            }
            let mut seen = vec![0u64; frags.len().div_ceil(64)];
            for e in frags {
                let fi = e.fi as usize;
                if fi >= frags.len() || e.in_off as u64 + e.len as u64 > section_len {
                    return None;
                }
                let bit = 1u64 << (fi & 63);
                let word = &mut seen[fi >> 6];
                if *word & bit != 0 {
                    return None;
                }
                *word |= bit;
            }
            return Some((frags, offsets));
        }
        off = fbytes.1;
    }
    None
}

// rustc-hash 2.1's 64-bit byte hash. The merge scanner used to find a NUL
// with memchr and then make a second pass through the same string here. Keep
// the exact hash (and therefore output order) while folding its 16-byte bulk
// rounds into the boundary scan. The test below pins this copy to FxHasher so
// a dependency update cannot silently make the small and large scan paths
// disagree about equal strings.
#[cfg(target_pointer_width = "64")]
const FX_MERGE_K: u64 = 0xf135_7aea_2e62_a9c5;
#[cfg(target_pointer_width = "64")]
const FX_MERGE_SEED1: u64 = 0x243f_6a88_85a3_08d3;
#[cfg(target_pointer_width = "64")]
const FX_MERGE_SEED2: u64 = 0x1319_8a2e_0370_7344;
#[cfg(target_pointer_width = "64")]
const FX_MERGE_ZERO_GUARD: u64 = 0xa409_3822_299f_31d0;

#[cfg(target_pointer_width = "64")]
#[inline]
fn merge_hash_mix(x: u64, y: u64) -> u64 {
    let full = (x as u128).wrapping_mul(y as u128);
    (full as u64) ^ (full >> 64) as u64
}

#[cfg(all(target_pointer_width = "64", target_arch = "x86_64"))]
#[inline]
fn load_merge_hash_scan_16(data: *const u8) -> (u64, u64, usize) {
    use core::arch::x86_64::{
        __m128i, _mm_cmpeq_epi8, _mm_cvtsi128_si64, _mm_loadu_si128, _mm_movemask_epi8,
        _mm_setzero_si128, _mm_unpackhi_epi64,
    };

    // SAFETY: the caller proves that 16 bytes are available. SSE2 is part of
    // the x86-64 baseline, so this needs no runtime feature dispatch.
    unsafe {
        let block = _mm_loadu_si128(data.cast::<__m128i>());
        let hi = _mm_unpackhi_epi64(block, block);
        let mask = _mm_movemask_epi8(_mm_cmpeq_epi8(block, _mm_setzero_si128())) as u32;
        (
            u64::from_le(_mm_cvtsi128_si64(block) as u64),
            u64::from_le(_mm_cvtsi128_si64(hi) as u64),
            if mask == 0 {
                16
            } else {
                mask.trailing_zeros() as usize
            },
        )
    }
}

#[cfg(all(target_pointer_width = "64", not(target_arch = "x86_64")))]
#[inline]
fn load_merge_hash_scan_16(data: *const u8) -> (u64, u64, usize) {
    // SAFETY: the caller proves that 16 bytes are available.
    unsafe {
        let x = u64::from_le(data.cast::<u64>().read_unaligned());
        let y = u64::from_le(data.add(8).cast::<u64>().read_unaligned());
        let zx = x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080;
        let zy = y.wrapping_sub(0x0101_0101_0101_0101) & !y & 0x8080_8080_8080_8080;
        let zero = if zx != 0 {
            zx.trailing_zeros() as usize / 8
        } else if zy != 0 {
            8 + zy.trailing_zeros() as usize / 8
        } else {
            16
        };
        (x, y, zero)
    }
}

#[cfg(target_pointer_width = "64")]
#[inline]
fn finish_merge_string_hash(data: &[u8], len: usize, mut s0: u64, mut s1: u64) -> u64 {
    if len <= 16 {
        s0 = FX_MERGE_SEED1;
        s1 = FX_MERGE_SEED2;
        if len >= 8 {
            // SAFETY: both unaligned words lie within `data[..len]`.
            unsafe {
                let p = data.as_ptr();
                s0 ^= u64::from_le(p.cast::<u64>().read_unaligned());
                s1 ^= u64::from_le(p.add(len - 8).cast::<u64>().read_unaligned());
            }
        } else if len >= 4 {
            // SAFETY: both unaligned words lie within `data[..len]`.
            unsafe {
                let p = data.as_ptr();
                s0 ^= u32::from_le(p.cast::<u32>().read_unaligned()) as u64;
                s1 ^= u32::from_le(p.add(len - 4).cast::<u32>().read_unaligned()) as u64;
            }
        } else {
            let lo = data[0];
            let mid = data[len / 2];
            let hi = data[len - 1];
            s0 ^= lo as u64;
            s1 ^= ((hi as u64) << 8) | mid as u64;
        }
    } else {
        // rustc-hash finishes a long input with its last 16 bytes, partially
        // overlapping the last bulk block when necessary.
        // SAFETY: len > 16 and scan_merge_string_hash proved len <= data.len().
        unsafe {
            let p = data.as_ptr().add(len - 16);
            s0 ^= u64::from_le(p.cast::<u64>().read_unaligned());
            s1 ^= u64::from_le(p.add(8).cast::<u64>().read_unaligned());
        }
    }
    let hash_bytes = merge_hash_mix(s0, s1) ^ len as u64;
    hash_bytes.wrapping_mul(FX_MERGE_K).rotate_left(26)
}

/// Length (including the first NUL) and FxHash of that exact string.
#[cfg(target_pointer_width = "64")]
#[inline]
fn scan_merge_string_hash(data: &[u8]) -> (usize, u64) {
    let mut s0 = FX_MERGE_SEED1;
    let mut s1 = FX_MERGE_SEED2;
    let mut pos = 0usize;

    // Two rustc-hash rounds at a time. With no NUL they are independent:
    // round two consumes the old s1 while round one consumes the old s0.
    while pos + 32 <= data.len() {
        // SAFETY: the loop guard bounds both 16-byte loads.
        let ((w0, w1, z0), (w2, w3, z1)) = unsafe {
            let p = data.as_ptr().add(pos);
            (
                load_merge_hash_scan_16(p),
                load_merge_hash_scan_16(p.add(16)),
            )
        };
        if z0 != 16 || z1 != 16 {
            let rel = if z0 != 16 {
                z0
            } else {
                // The first 16 bytes are a complete bulk block.
                let t = merge_hash_mix(s0 ^ w0, FX_MERGE_ZERO_GUARD ^ w1);
                s0 = s1;
                s1 = t;
                16 + z1
            };
            let len = pos + rel + 1;
            return (len, finish_merge_string_hash(data, len, s0, s1));
        }
        let t0 = merge_hash_mix(s0 ^ w0, FX_MERGE_ZERO_GUARD ^ w1);
        let t1 = merge_hash_mix(s1 ^ w2, FX_MERGE_ZERO_GUARD ^ w3);
        s0 = t0;
        s1 = t1;
        pos += 32;
    }

    while pos + 16 <= data.len() {
        // SAFETY: the loop guard bounds the 16-byte load.
        let (x, y, zero) = unsafe { load_merge_hash_scan_16(data.as_ptr().add(pos)) };
        if zero != 16 {
            let len = pos + zero + 1;
            return (len, finish_merge_string_hash(data, len, s0, s1));
        }
        let t = merge_hash_mix(s0 ^ x, FX_MERGE_ZERO_GUARD ^ y);
        s0 = s1;
        s1 = t;
        pos += 16;
    }

    let rel = data[pos..]
        .iter()
        .position(|&b| b == 0)
        .expect("validated SHF_STRINGS section must end in NUL");
    let len = pos + rel + 1;
    (len, finish_merge_string_hash(data, len, s0, s1))
}

#[cfg(not(target_pointer_width = "64"))]
#[inline]
fn scan_merge_string_hash(data: &[u8]) -> (usize, u64) {
    // Byte-at-a-time, as the 64-bit path's own tail scan already is: this
    // fallback exists for non-64-bit targets, and carrying a dependency for
    // it alone is not worth it.
    let len = data
        .iter()
        .position(|&b| b == 0)
        .expect("validated SHF_STRINGS section must end in NUL")
        + 1;
    let mut h = FxHasher::default();
    h.write(&data[..len]);
    (len, h.finish())
}

#[inline]
fn scan_merge_section_obj<const SHARDS: usize, const OFFSETS: usize>(
    obj: &'static ObjectFile,
    shndx: u32,
) -> Result<(ScanSec<OFFSETS>, bool)> {
    // Warm path: the fragment boundaries, hashes (FxHasher — unkeyed,
    // deterministic), and shard sort are pure functions of the section
    // bytes, all pinned by the file's validated cache entry.
    if let Some(sec) = cached_merge_scan::<OFFSETS>(obj, shndx) {
        return Ok((sec, true));
    }
    let shdr = &obj.sections[shndx as usize];
    let data = obj.section_bytes(shndx as usize)?;
    if data.len() > u32::MAX as usize {
        bail!("{}: merge section is larger than 4 GiB", obj.name);
    }
    let hash = |b: &[u8]| {
        let mut h = FxHasher::default();
        h.write(b);
        h.finish()
    };
    // Arena-backed, counted up front (a SIMD NUL count for strings,
    // arithmetic otherwise): no Vec per merge section.
    if shdr.sh_flags & SHF_STRINGS != 0 {
        // is_mergeable validated the trailing NUL. Tiny sections (every
        // object's `.comment`) use a plain byte loop: setting up the fused
        // word scanner costs more than the whole section. Larger ones
        // (`.debug_str`, rodata string pools) find each terminator while
        // computing its FxHash, avoiding separate memchr and hash passes.
        // Unlike the persistent shard-sorted table below, this scan-order
        // staging buffer dies after bucketing. Growing a Vec avoids a full
        // NUL-count pass and lets the allocator recycle the storage on this
        // worker. One slot per 32 input bytes is deliberately generous for
        // debug strings; the bump allocator extends the rare underestimate
        // in place.
        let mut v = Vec::with_capacity((data.len() / 32).max(4));
        let mut counts = [0u32; SHARDS];
        let mut start = 0usize;
        if data.len() < 128 {
            for (pos, &b) in data.iter().enumerate() {
                if b == 0 {
                    let h = hash(&data[start..=pos]);
                    v.push(FragStage {
                        h,
                        len: (pos + 1 - start) as u32,
                    });
                    counts[shard_of::<SHARDS>(h)] += 1;
                    start = pos + 1;
                }
            }
        } else {
            while start < data.len() {
                let (len, h) = scan_merge_string_hash(&data[start..]);
                v.push(FragStage { h, len: len as u32 });
                counts[shard_of::<SHARDS>(h)] += 1;
                start += len;
            }
        }
        let sec = bucket_by_shard::<SHARDS, OFFSETS>(&v, counts);
        Ok((sec, false))
    } else {
        let entsize = (shdr.sh_entsize as usize).max(1);
        let count = data.len() / entsize;
        let v = bald_input::arena_slice_zeroed::<FragStage>(count);
        let mut counts = [0u32; SHARDS];
        for (i, slot) in v.iter_mut().enumerate() {
            let pos = i * entsize;
            let h = hash(&data[pos..pos + entsize]);
            *slot = FragStage {
                h,
                len: entsize as u32,
            };
            counts[shard_of::<SHARDS>(h)] += 1;
        }
        let sec = bucket_by_shard::<SHARDS, OFFSETS>(v, counts);
        Ok((sec, false))
    }
}

/// Scan every SHF_MERGE input section into fragments.
///
/// Cache recording is NOT done here. It used to be: one
/// `record_mergescan` per section, each taking the record-index mutex AND
/// the records mutex, from every worker at once. On the mold self-link
/// that is 9391 sections x 2 contended locks, and it cost 2-5 ms of the
/// link — invisible to every profile taken with BALD_CACHE=0, and paid in
/// full by the default configuration. The scan now returns whether each
/// section came from the cache, and the caller records the whole batch
/// under one pair of locks.
fn scan_merge_sections<const SHARDS: usize, const OFFSETS: usize>(
    files: &[FileRef],
    merge_inputs: &[(u32, u32)],
) -> Result<ScannedSections<OFFSETS>> {
    struct WholeKey {
        h: u64,
        name: &'static [u8],
        strings: u64,
        entsize: u64,
        align: u64,
        data: &'static [u8],
    }
    struct WholeEntry {
        h: u64,
        si: u32,
    }

    // Most compiler-generated merge sections are exact whole-section
    // duplicates (`.comment` is the extreme case). When the entire candidate
    // corpus is small, hash it once and retain only the first exact occurrence
    // for fragment scanning and dedup. The byte budget is the guardrail: a
    // debug link with tens of MiB of mostly-unique strings must not acquire a
    // second whole-content pass. Hash equality is only routing; bytes and
    // fragment grammar are checked before an alias is accepted.
    const WHOLE_DEDUP_MIN_SECTIONS: usize = 2048;
    const WHOLE_DEDUP_BYTE_BUDGET: u64 = 1 << 20;
    let stats = std::env::var_os("BALD_BIN_STATS").is_some();
    let enough_sections = merge_inputs.len() >= WHOLE_DEDUP_MIN_SECTIONS;
    let total_bytes: u64 = if enough_sections || stats {
        merge_inputs
            .iter()
            .map(|&(f, s)| files[f as usize].sections[s as usize].sh_size)
            .sum()
    } else {
        0
    };
    let whole_enabled = enough_sections && total_bytes <= WHOLE_DEDUP_BYTE_BUDGET;
    if !whole_enabled {
        if stats {
            eprintln!(
                "merge.whole_dedup: 0/{} sections aliased ({:.1} MB, enabled=false)",
                merge_inputs.len(),
                total_bytes as f64 / 1e6,
            );
        }
        let sections =
            bald_input::par_collect_ok(merge_inputs.par_iter().map(|&(file_idx, shndx)| {
                scan_merge_section_obj::<SHARDS, OFFSETS>(files[file_idx as usize], shndx)
            }))?;
        return Ok(ScannedSections {
            sections,
            representatives: (0..merge_inputs.len() as u32).collect(),
        });
    }

    let (representatives, unique) = {
        let keys: Vec<WholeKey> = bald_input::par_collect_ok(merge_inputs.par_iter().map(
            |&(file_idx, shndx)| -> Result<WholeKey> {
                let obj = &files[file_idx as usize];
                let shdr = &obj.sections[shndx as usize];
                let data = obj.section_bytes(shndx as usize)?;
                let mut h = FxHasher::default();
                h.write(data);
                Ok(WholeKey {
                    h: h.finish(),
                    name: output_name(obj.section_name(shdr)),
                    strings: shdr.sh_flags & SHF_STRINGS,
                    entsize: shdr.sh_entsize,
                    align: shdr.sh_addralign.max(1),
                    data,
                })
            },
        ))?;
        let mut whole: HashTable<WholeEntry> = HashTable::new();
        let mut representatives = Vec::with_capacity(keys.len());
        let mut unique = Vec::new();
        for (si, key) in keys.iter().enumerate() {
            let rep = match whole.entry(
                key.h,
                |e| {
                    let old = &keys[e.si as usize];
                    old.h == key.h
                        && old.strings == key.strings
                        && old.entsize == key.entsize
                        // A whole-section alias bypasses fragment dedup, so
                        // its representative must carry the same alignment.
                        // Otherwise a loose first cst16 can under-align a
                        // stricter identical section before the fragment
                        // compatibility check gets a chance to split it.
                        && old.align == key.align
                        && (std::ptr::eq(old.name, key.name) || old.name == key.name)
                        && old.data == key.data
                },
                |e| e.h,
            ) {
                hashbrown::hash_table::Entry::Occupied(e) => e.get().si,
                hashbrown::hash_table::Entry::Vacant(e) => {
                    let si = si as u32;
                    e.insert(WholeEntry { h: key.h, si });
                    unique.push(si);
                    si
                }
            };
            representatives.push(rep);
        }
        (representatives, unique)
    };
    if stats {
        let duplicates = representatives
            .iter()
            .enumerate()
            .filter(|&(si, &rep)| si != rep as usize)
            .count();
        eprintln!(
            "merge.whole_dedup: {duplicates}/{} sections aliased ({:.1} MB, enabled={whole_enabled})",
            merge_inputs.len(),
            total_bytes as f64 / 1e6,
        );
    }

    let unique_scans: Vec<(ScanSec<OFFSETS>, bool)> =
        bald_input::par_collect_ok(unique.par_iter().map(|&si| {
            let (file_idx, shndx) = merge_inputs[si as usize];
            scan_merge_section_obj::<SHARDS, OFFSETS>(files[file_idx as usize], shndx)
        }))?;
    let mut rep_scans: Vec<Option<(ScanSec<OFFSETS>, bool)>> = vec![None; merge_inputs.len()];
    for (&si, scan) in unique.iter().zip(unique_scans) {
        rep_scans[si as usize] = Some(scan);
    }
    let sections = representatives
        .iter()
        .enumerate()
        .map(|(si, &rep)| {
            if si != rep as usize {
                let (file_idx, shndx) = merge_inputs[si];
                if let Some(sec) = cached_merge_scan::<OFFSETS>(files[file_idx as usize], shndx) {
                    return (sec, true);
                }
            }
            rep_scans[rep as usize].expect("representative scan")
        })
        .collect();
    Ok(ScannedSections {
        sections,
        representatives,
    })
}

fn scan_merge_sections_large_pipelined(
    files: &[FileRef],
    merge_inputs: &[(u32, u32)],
    loaded_indices: &[usize],
    pipeline: &MergePipeline,
) -> Result<ScannedSections<LARGE_MERGE_OFFSETS>> {
    // Preserve the existing whole-section shortcut for its deliberately
    // narrow small-byte regime. Large debug links exceed this budget and use
    // the per-member scans below.
    let total_bytes: u64 = merge_inputs
        .iter()
        .map(|&(f, s)| files[f as usize].sections[s as usize].sh_size)
        .sum();
    if merge_inputs.len() >= 2048 && total_bytes <= (1 << 20) {
        return scan_merge_sections::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(files, merge_inputs);
    }
    if std::env::var_os("BALD_BIN_STATS").is_some() {
        eprintln!(
            "merge.whole_dedup: 0/{} sections aliased ({:.1} MB, enabled=false)",
            merge_inputs.len(),
            total_bytes as f64 / 1e6,
        );
    }
    let sections = bald_input::par_collect_ok(merge_inputs.par_iter().map(
        |&(file_idx, shndx)| -> Result<LargeScan> {
            if let Some(&loaded_idx) = loaded_indices.get(file_idx as usize)
                && let Some(scan) = pipeline.get(loaded_idx, shndx)
            {
                return Ok(scan);
            }
            scan_merge_section_obj::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
                files[file_idx as usize],
                shndx,
            )
        },
    ))?;
    Ok(ScannedSections {
        sections,
        representatives: (0..merge_inputs.len() as u32).collect(),
    })
}

#[inline]
fn use_large_merge_shards(files: &[FileRef], merge_inputs: &[(u32, u32)]) -> bool {
    merge_inputs
        .iter()
        .map(|&(fi, shndx)| files[fi as usize].sections[shndx as usize].sh_size)
        .sum::<u64>()
        >= LARGE_MERGE_SHARDS_MIN_BYTES
}

fn scan_merge_sections_dispatch(
    files: &[FileRef],
    merge_inputs: &[(u32, u32)],
) -> Result<ScannedSectionsAny> {
    if use_large_merge_shards(files, merge_inputs) {
        scan_merge_sections::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(files, merge_inputs)
            .map(ScannedSectionsAny::Large)
    } else {
        scan_merge_sections::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(files, merge_inputs)
            .map(ScannedSectionsAny::Small)
    }
}

fn scan_merge_sections_dispatch_pipelined(
    files: &[FileRef],
    merge_inputs: &[(u32, u32)],
    loaded_indices: &[usize],
    pipeline: &MergePipeline,
) -> Result<ScannedSectionsAny> {
    if use_large_merge_shards(files, merge_inputs) {
        scan_merge_sections_large_pipelined(files, merge_inputs, loaded_indices, pipeline)
            .map(ScannedSectionsAny::Large)
    } else {
        scan_merge_sections::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(files, merge_inputs)
            .map(ScannedSectionsAny::Small)
    }
}

/// Is this a section whose contents we deduplicate at fragment granularity?
/// Anything unusual falls back to plain copying — never wrong, just larger.
fn is_mergeable(shdr: &Shdr, data: &[u8], has_relocs: bool) -> bool {
    let f = shdr.sh_flags;
    // Non-alloc mergeable sections count too: `.debug_str` / `.debug_line_str`
    // (and `.comment`) are SHF_MERGE|SHF_STRINGS but unallocated, and carry
    // heavy cross-object string duplication — deduping them roughly halves the
    // debug-string output. The fragment machinery is offset-based (a non-alloc
    // output section has base address 0, so `map_addr` yields the in-section
    // offset a `DW_FORM_strp` relocation needs), so it works unchanged here.
    if f & SHF_MERGE == 0 || f & (SHF_WRITE | SHF_TLS) != 0 {
        return false;
    }
    // A mergeable section may legitimately carry relocations: GCC puts
    // function-pointer constant pools in SHF_MERGE `.rodata.cst8` (e.g. the
    // std::function invoker/manager thunks), where each 8-byte entry is filled
    // by an R_X86_64_64 against .text. Content-merging such a section is wrong
    // (two entries with identical zero bytes but different relocations would
    // collapse) and our merge path drops its relocations outright. Real linkers
    // decline to merge these; treat them as ordinary sections instead.
    if has_relocs {
        return false;
    }
    let entsize = shdr.sh_entsize;
    if entsize == 0 || data.is_empty() {
        return false;
    }
    // The fragment layout below uses power-of-two alignment arithmetic.
    // Malformed sections fall back to the ordinary path, which reports the
    // existing alignment error instead of entering the merge fast path.
    if !shdr.sh_addralign.max(1).is_power_of_two() {
        return false;
    }
    if f & SHF_STRINGS != 0 {
        entsize == 1 && data.last() == Some(&0)
    } else {
        (data.len() as u64).is_multiple_of(entsize)
    }
}

/// Map an input section name to its output section name (mold-style binning).
/// --incremental: the padded slot a section of `size` bytes occupies, so a
/// size-drifting edit can be patched in place. QUANTIZED on purpose: the
/// rule is a pure function of size, so the patcher recomputes it — and a
/// patch is only sound while `slot(new) == slot(old)` (the whole layout
/// after the section is a function of the slot, not the size). Coarse
/// rounding (50% + 32 bytes of headroom, 64-aligned) makes typical
/// function-body edits land in the same bucket; crossing a bucket is an
/// honest full relink. Deterministic: repeated incremental links are
/// byte-identical.
pub fn incremental_slot(size: u64) -> u64 {
    bald_input::incremental_slot_of(size)
}

/// Which sections get incremental slack: executable PROGBITS whose OUTPUT
/// name is .text (i.e. .text and .text.*). The name rule is load-bearing:
/// it excludes .init/.fini (concatenated code fragments that FALL THROUGH
/// across objects — padding them breaks every program), .plt-like inputs,
/// and everything iterated between __start/__stop or init_array bounds
/// (padding those injects null entries the runtime would walk or call).
fn incremental_pad_eligible(sh_type: u32, sh_flags: u64, out_name: &[u8]) -> bool {
    sh_type == SHT_PROGBITS && sh_flags & SHF_EXECINSTR != 0 && out_name.starts_with(b".text")
}

/// Where a section goes, given the file it came from.
///
/// Only `.ctors`/`.dtors` need to know: they fold into `.init_array` and
/// `.fini_array`, which is what makes a legacy constructor run at all — the
/// C runtime only walks the arrays. The crt files are the exception, as they
/// are in ld's own script: their `.ctors` holds the terminators of the old
/// list, and folding those in would put a 0 and a -1 among the function
/// pointers.
#[inline(always)]
fn section_prefix(name: &[u8], prefix: &[u8]) -> bool {
    name == prefix
        || (name.len() > prefix.len()
            && name.starts_with(prefix)
            && name[prefix.len()] == b'.')
}

fn output_name_from(obj_name: &str, name: &'static [u8]) -> &'static [u8] {
    // Almost every section starts with '.', so route the two legacy names on
    // their distinguishing second byte instead of comparing both prefixes on
    // every ordinary input section.
    let legacy = match name.get(1) {
        Some(b'c') => section_prefix(name, b".ctors"),
        Some(b'd') => section_prefix(name, b".dtors"),
        _ => false,
    };
    if legacy && !is_crt_list_file(obj_name) {
        return if name[1] == b'c' {
            b".init_array"
        } else {
            b".fini_array"
        };
    }
    output_name(name)
}

/// crtbegin/crtend, whose `.ctors`/`.dtors` are list terminators rather than
/// constructor pointers (ld's default script excludes exactly these).
fn is_crt_list_file(obj_name: &str) -> bool {
    let base = obj_name.rsplit('/').next().unwrap_or(obj_name);
    let base = base.rsplit('(').next().unwrap_or(base);
    base.starts_with("crtbegin") || base.starts_with("crtend")
}

/// The section names GNU ld's built-in linker script places by name, taken
/// from `ld --verbose`. Everything else is an ORPHAN — a section the script
/// never mentions, which ld places by guessing from its flags.
///
/// This exists for bare `--unique`, whose whole definition is "every orphan
/// input section gets an output section of its own". Without a script of its
/// own a link still has ld's, and this is it.
fn named_by_default_script(name: &[u8]) -> bool {
    // Names the script matches exactly, or with a `.suffix` after them.
    const PREFIXES: &[&[u8]] = &[
        b".bss",
        b".comment",
        b".ctors",
        b".data",
        b".data1",
        b".data.rel.ro",
        b".debug",
        b".dtors",
        b".dynamic",
        b".dynbss",
        b".dynlbss",
        b".dynstr",
        b".dynsym",
        b".eh_frame",
        b".eh_frame_entry",
        b".eh_frame_hdr",
        b".exception_ranges",
        b".fini",
        b".fini_array",
        b".gcc_except_table",
        b".gnu.attributes",
        b".gnu.build.attributes",
        b".gnu_debuglink",
        b".gnu_extab",
        b".gnu.hash",
        b".gnu.linkonce",
        b".gnu.lto_",
        b".gnu.version",
        b".gnu.version_d",
        b".gnu.version_r",
        b".gnu.warning",
        b".got",
        b".got.plt",
        b".hash",
        b".init",
        b".init_array",
        b".interp",
        b".jcr",
        b".lbss",
        b".ldata",
        b".line",
        b".lrodata",
        b".note",
        b".plt",
        b".preinit_array",
        b".rela",
        b".relr.dyn",
        b".rodata",
        b".rodata1",
        b".sframe",
        b".shstrtab",
        b".sframe",
        b".stab",
        b".stabstr",
        b".strtab",
        b".symtab",
        b".tbss",
        b".tdata",
        b".text",
    ];
    PREFIXES.iter().any(|p| {
        name == *p || (name.len() > p.len() && name.starts_with(p) && name[p.len()] == b'.')
    }) || name.starts_with(b".debug_")
        || name.starts_with(b".gnu.linkonce.")
        || name.starts_with(b".gnu.lto_")
}

fn output_name(name: &'static [u8]) -> &'static [u8] {
    // Dispatch on the first byte after '.', then preserve the old order
    // within each bucket. In particular `.data.rel.ro` must precede `.data`
    // because both prefixes match `.data.rel.ro.*`.
    let canonical: Option<&'static [u8]> = match name.get(1) {
        Some(b't') => {
            if section_prefix(name, b".text") {
                Some(b".text")
            } else if section_prefix(name, b".tbss") {
                Some(b".tbss")
            } else if section_prefix(name, b".tdata") {
                Some(b".tdata")
            } else {
                None
            }
        }
        Some(b'd') => {
            if section_prefix(name, b".data.rel.ro") {
                Some(b".data.rel.ro")
            } else if section_prefix(name, b".data") {
                Some(b".data")
            } else {
                None
            }
        }
        Some(b'r') if section_prefix(name, b".rodata") => Some(b".rodata"),
        Some(b'b') if section_prefix(name, b".bss") => Some(b".bss"),
        Some(b'i') if section_prefix(name, b".init_array") => Some(b".init_array"),
        Some(b'f') if section_prefix(name, b".fini_array") => Some(b".fini_array"),
        Some(b'g') if section_prefix(name, b".gcc_except_table") => Some(b".gcc_except_table"),
        Some(b'l') => {
            if section_prefix(name, b".ldata") {
                Some(b".ldata")
            } else if section_prefix(name, b".lrodata") {
                Some(b".lrodata")
            } else if section_prefix(name, b".lbss") {
                Some(b".lbss")
            } else {
                None
            }
        }
        _ => None,
    };
    if let Some(name) = canonical {
        return name;
    }
    // `.gnu.linkonce.t.foo` is a vague-linkage definition from before section
    // groups, and the letter after the prefix says what kind it is. ld's
    // default script collects each into the ordinary section for its kind,
    // and a `.gnu.linkonce.t.*` left standing on its own would be a separate
    // one-function output section per definition.
    if let Some(rest) = name.strip_prefix(b".gnu.linkonce.".as_slice())
        && let Some(kind) = rest.split(|&b| b == b'.').next()
    {
        return match kind {
            b"t" => b".text",
            b"r" => b".rodata",
            b"d" | b"s" => b".data",
            b"b" | b"sb" => b".bss",
            b"l" => b".ldata",
            b"lr" => b".lrodata",
            b"lb" => b".lbss",
            b"wi" => b".debug_info",
            _ => name,
        };
    }
    name
}

/// The init/fini priority encoded in an input section name: `.init_array.101`
/// -> 101 (leading zeros are fine). The unsuffixed `.init_array` is default
/// priority, which runs after everything numbered — u32::MAX sorts it last.
fn init_priority(in_name: &[u8], out_name: &[u8]) -> u32 {
    // `.ctors.NNNNN` counts the other way: the number is 65535 minus the
    // priority, because the old list ran backwards. ld's
    // SORT_BY_INIT_PRIORITY knows the same exception.
    if let Some(rest) = in_name
        .strip_prefix(b".ctors.".as_slice())
        .or_else(|| in_name.strip_prefix(b".dtors.".as_slice()))
    {
        return std::str::from_utf8(rest)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .map_or(u32::MAX, |n| 65535u32.saturating_sub(n));
    }
    if in_name.len() > out_name.len() + 1 && in_name[out_name.len()] == b'.' {
        std::str::from_utf8(&in_name[out_name.len() + 1..])
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(u32::MAX)
    } else {
        u32::MAX
    }
}

/// Should this input section be placed in the output? Allocatable sections
/// join the loadable image; non-alloc sections (.debug_*, .comment) are
/// copied into the file after it — debuggers read them by file offset.
#[inline]
fn is_linker_ir_section(name: &[u8]) -> bool {
    name.starts_with(b".gnu.lto_") || name == b".llvmbc" || name == b".llvmcmd"
}

/// `.gnu.warning.SYM` sections seen so far: (symbol, the section header
/// carrying the message).
///
/// A global because the walks that see these sections run in parallel, one
/// per file, and this is the only thing any of them wants to say to the rest
/// of the link — threading a channel for a message glibc emits a handful of
/// times would cost every ordinary link something.
static LINK_WARNINGS: std::sync::Mutex<Vec<(&'static [u8], Shdr)>> =
    std::sync::Mutex::new(Vec::new());

fn note_link_warning(sym: &[u8], shdr: &Shdr) {
    // The name lives in the mmapped object, which outlives the link.
    let sym: &'static [u8] = unsafe { std::mem::transmute::<&[u8], &'static [u8]>(sym) };
    LINK_WARNINGS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push((sym, *shdr));
}

/// Every `.gnu.warning.SYM` the link passed over: (symbol, message text).
/// The message is read from the object that carried it, which is why the
/// header is kept rather than the bytes.
pub fn link_warnings(files: &[FileRef]) -> Vec<(&'static [u8], String)> {
    let seen = std::mem::take(&mut *LINK_WARNINGS.lock().unwrap_or_else(|p| p.into_inner()));
    seen.into_iter()
        .filter_map(|(sym, shdr)| {
            // The section is small and belongs to one of these objects; find
            // the one whose mapping covers it.
            let text = files.iter().find_map(|obj| {
                let start = shdr.sh_offset as usize;
                let end = start.checked_add(shdr.sh_size as usize)?;
                obj.data.get(start..end).filter(|_| {
                    obj.sections
                        .iter()
                        .any(|s| s.sh_offset == shdr.sh_offset && s.sh_size == shdr.sh_size)
                })
            })?;
            Some((sym, String::from_utf8_lossy(text).into_owned()))
        })
        .collect()
}

#[inline]
fn is_placed(shdr: &Shdr, name: &[u8], strip_debug: bool) -> bool {
    // All three callers reject name-irrelevant types before fetching `name`.
    debug_assert!(!name_irrelevant_type(shdr.sh_type));
    if shdr.sh_flags & SHF_ALLOC != 0 {
        return true;
    }
    // Non-alloc: marker and intermediate-representation sections carry
    // linker-input metadata, not output content. `.llvmbc`/`.llvmcmd` are
    // LLVM's embedded bitcode and command line (rustc emits them into every
    // rlib for potential LTO); a final link drops them, as lld/mold/wild do —
    // otherwise they bloat the output by megabytes (e.g. ~7 MiB on ripgrep).
    if name == b".note.GNU-stack" || is_linker_ir_section(name) {
        return false;
    }
    // SHF_EXCLUDE says so in as many words: not in the final link. (A
    // relocatable output keeps them — see the -r walk, which is where such
    // a section still has a reader.)
    if shdr.sh_flags & SHF_EXCLUDE != 0 {
        return false;
    }
    // `.gnu.warning.SYM` is a message for the linker to deliver, not
    // content: ld prints it when something references SYM and drops the
    // section. Recorded on the way past, where the name is already decoded
    // and the section is already being skipped.
    if let Some(sym) = name.strip_prefix(b".gnu.warning.".as_slice()) {
        note_link_warning(sym, shdr);
        return false;
    }
    if strip_debug && (name.starts_with(b".debug_") || name.starts_with(b".zdebug_")) {
        return false;
    }
    true
}

/// These sections are consumed structurally (or ignored), never placed by
/// their own name. Keep this guard ahead of `section_name`: relocation names
/// duplicate long target names and are intentionally lazy in the parser.
#[inline]
fn name_irrelevant_type(sh_type: u32) -> bool {
    matches!(
        sh_type,
        // SHT_SYMTAB_SHNDX belongs to the symbol table it extends: an object
        // with more than ~65k sections carries one, and copying it forward as
        // content left a stale table sitting in front of the one the writer
        // regenerates — which Bald's own reader then picked up and rejected.
        SHT_NULL
            | SHT_SYMTAB
            | SHT_STRTAB
            | SHT_RELA
            // SHT_REL: bald's architectures all use RELA, so the only REL
            // tables in their objects belong to something else — LLVM's
            // call-graph profile names its symbols with one. Copying it
            // forward left a relocation section in a final link with an
            // sh_link of zero, which nm refuses to read at all.
            | SHT_REL
            | SHT_GROUP
            | SHT_SYMTAB_SHNDX
            | SHT_LLVM_ADDRSIG
    )
}

/// Per-section binning verdict from the parallel classification pass.
#[derive(Clone, Copy)]
enum SecClass {
    Dropped,
    Merge,
    EhFrame,
    Property,
    /// `.riscv.attributes`: consumed into one synthetic merged section.
    RiscvAttrs,
    /// Placed in the file-local chunk `chunk` at `rel` bytes past its base.
    /// `rel` is u32 — one FILE's sections of one output name summing past
    /// 4GiB is rejected at pack time with a clear error — which keeps the
    /// per-section entry at 8 bytes instead of 16 (~300k sections on a
    /// mold-scale link; every fresh table page is a fault on the
    /// THP-less machines this linker targets).
    Normal {
        chunk: u32,
        rel: u32,
    },
}

/// One file's contribution to one output section: every same-named placed
/// section of the file, laid out relative to a base the serial fold aligns
/// to `align` (the members' max, so member-level `align_up`s stay exact).
#[derive(Clone, Copy)]
struct Chunk {
    name: &'static [u8],
    /// The script input spec that claimed these sections; ORPHAN_RANK when
    /// no script did. Chunks split on it so one output section's
    /// contributions can be replayed in the script's order.
    rank: u32,
    /// sh_flags of the file's first contributor (creation flags for get_sec).
    first_flags: u64,
    /// OR of SHF_WRITE|SHF_EXECINSTR over all contributors.
    wx: u64,
    sh_type: u32,
    size: u64,
    align: u64,
}

/// Fixed-capacity chunk list: files contribute to a handful of output names,
/// so an inline array covers virtually every object without a heap Vec per
/// file; the occasional exotic file spills to a Vec.
/// The inline slots are `MaybeUninit`: only `..n` is ever read, and stamping
/// an EMPTY template into all 8 slots (~450 bytes) at construction — plus
/// copying it again when the parent `FileBin` moves into the arena — showed
/// up as a per-file memcpy on the profile.
#[expect(
    clippy::large_enum_variant,
    reason = "inline storage avoids a measured heap allocation and copy for nearly every input file"
)]
enum Chunks {
    Inline([std::mem::MaybeUninit<Chunk>; Chunks::INLINE], usize),
    Spilled(Vec<Chunk>),
}

impl Chunks {
    const INLINE: usize = 8;

    fn new() -> Self {
        Chunks::Inline([const { std::mem::MaybeUninit::uninit() }; Self::INLINE], 0)
    }

    fn as_slice(&self) -> &[Chunk] {
        match self {
            // SAFETY: `push` initialized every slot below `n`.
            Chunks::Inline(arr, n) => unsafe {
                std::slice::from_raw_parts(arr.as_ptr().cast::<Chunk>(), *n)
            },
            Chunks::Spilled(v) => v,
        }
    }

    fn as_mut_slice(&mut self) -> &mut [Chunk] {
        match self {
            // SAFETY: `push` initialized every slot below `n`.
            Chunks::Inline(arr, n) => unsafe {
                std::slice::from_raw_parts_mut(arr.as_mut_ptr().cast::<Chunk>(), *n)
            },
            Chunks::Spilled(v) => v,
        }
    }

    fn push(&mut self, c: Chunk) -> usize {
        match self {
            Chunks::Inline(arr, n) => {
                if *n < Self::INLINE {
                    arr[*n].write(c);
                    *n += 1;
                    return *n - 1;
                }
                // SAFETY: all `INLINE` slots are initialized (`n` is full).
                let full = unsafe { std::slice::from_raw_parts(arr.as_ptr().cast::<Chunk>(), *n) };
                let mut v = Vec::with_capacity(Self::INLINE * 2);
                v.extend_from_slice(full);
                v.push(c);
                let idx = v.len() - 1;
                *self = Chunks::Spilled(v);
                idx
            }
            Chunks::Spilled(v) => {
                v.push(c);
                v.len() - 1
            }
        }
    }
}

/// Pre-computed per-file classification (pass A of parallel binning),
/// produced OUTSIDE layout so it can overlap symbol resolution: classify
/// reads only the parsed sections, the comdat masks, and --strip-debug —
/// nothing resolution computes. Valid for exactly one bin_sections call
/// with empty deletions and the same discard masks (gc-sections and riscv
/// relaxation both invalidate it; callers pass None there).
pub struct PreClass {
    per_file: Vec<PreFile>,
}

/// One file's name-heavy classification. `active` is the compact stream of
/// (section index, class) records which survived the classification pre-pass.
/// No dense table is needed: every consumer walks only this stream.
#[derive(Clone, Copy)]
struct PreFile {
    active: ActiveSet,
    stack_exec: bool,
    /// Distinct (output name, script spec rank) pairs of this file, in
    /// first-use order; `PreSec::Place` entries index it. Without a script
    /// every rank is ORPHAN_RANK and this is just the names.
    names: &'static [(&'static [u8], u32)],
    /// Init/fini-array contributors. GC pins these sections by name, so a
    /// list built before the mark remains valid afterwards.
    priority_secs: &'static [u32],
    /// SHF_LINK_ORDER sections (see `FileBin::link_order_secs`).
    link_order_secs: &'static [u32],
}

/// What main managed to precompute concurrently with resolution, for the
/// first layout pass. Non-gc links get the whole BinCore (discard masks
/// are final before resolve); gc-sections links get the name-heavy
/// classification pre-pass (gc rewrites the masks after resolve, so
/// packing must see the final ones), plus — computed concurrently with
/// the gc mark itself — the content-only merge-fragment prescan. The sweep
/// retains SHF_MERGE containers; the serial tail later filters their
/// fragments using the completed ordinary-section liveness graph.
pub enum PreLayout {
    Core(BinCore),
    Pre(PreClass, Option<Prescanned>),
}

/// The SHF_MERGE fragment scan, runnable ahead of binning (opaque: the
/// fragment tables are keyed to the merge-input order both sides derive
/// identically from the classification pre-pass).
pub struct Prescanned {
    merge_inputs: Vec<(u32, u32)>,
    dedup: PreDedup,
}

/// Scan AND dedup merge fragments from the pre-pass alone — for gc links
/// this runs CONCURRENTLY with the gc mark. Its scan and initial dedup depend
/// only on input contents; the completed mark is applied to those fragment
/// maps later.
pub fn prescan_merge(files: &[FileRef], pre: &PreClass) -> Result<Prescanned> {
    let mut merge_inputs: Vec<(u32, u32)> = Vec::new();
    for (fi, pfile) in pre.per_file.iter().enumerate() {
        for (shndx, class) in pfile.active.iter() {
            if matches!(class, PreSec::Merge) {
                merge_inputs.push((fi as u32, shndx as u32));
            }
        }
    }
    // The gc path's merge work is the same scan+dedup bin_core does, but it
    // was unmarked, so on a gc link (every Rust link) the phase was invisible.
    let dbg = std::env::var_os("BALD_BIN_STATS").is_some();
    let t = std::time::Instant::now();
    let scanned = scan_merge_sections_dispatch(files, &merge_inputs)?;
    let st = t.elapsed();
    let t2 = std::time::Instant::now();
    let dedup = record_and_dedup(files, &merge_inputs, scanned);
    if dbg {
        let bytes: u64 = merge_inputs
            .iter()
            .map(|&(f, sh)| files[f as usize].sections[sh as usize].sh_size)
            .sum();
        eprintln!(
            "prescan.scan: {:.3} ms  prescan.dedup: {:.3} ms  ({} sections, {:.1} MB)",
            st.as_secs_f64() * 1e3,
            t2.elapsed().as_secs_f64() * 1e3,
            merge_inputs.len(),
            bytes as f64 / 1e6
        );
    }
    Ok(Prescanned {
        merge_inputs,
        dedup,
    })
}

/// `prescan_merge` using fragment scans prepared beside archive parsing when
/// available. The global, order-sensitive dedup remains exactly where it was.
pub fn prescan_merge_pipelined(
    files: &[FileRef],
    pre: &PreClass,
    loaded_indices: &[usize],
    pipeline: &MergePipeline,
) -> Result<Prescanned> {
    let mut merge_inputs: Vec<(u32, u32)> = Vec::new();
    for (fi, pfile) in pre.per_file.iter().enumerate() {
        for (shndx, class) in pfile.active.iter() {
            if matches!(class, PreSec::Merge) {
                merge_inputs.push((fi as u32, shndx as u32));
            }
        }
    }
    let dbg = std::env::var_os("BALD_BIN_STATS").is_some();
    let t = std::time::Instant::now();
    let scanned =
        scan_merge_sections_dispatch_pipelined(files, &merge_inputs, loaded_indices, pipeline)?;
    let st = t.elapsed();
    let t2 = std::time::Instant::now();
    let dedup = record_and_dedup(files, &merge_inputs, scanned);
    if dbg {
        let bytes: u64 = merge_inputs
            .iter()
            .map(|&(f, sh)| files[f as usize].sections[sh as usize].sh_size)
            .sum();
        eprintln!(
            "prescan.scan: {:.3} ms  prescan.dedup: {:.3} ms  ({} sections, {:.1} MB)",
            st.as_secs_f64() * 1e3,
            t2.elapsed().as_secs_f64() * 1e3,
            merge_inputs.len(),
            bytes as f64 / 1e6
        );
    }
    Ok(Prescanned {
        merge_inputs,
        dedup,
    })
}

/// Hand the pass's scan tables to the warm-relink cache in ONE batch, then
/// drop the per-section cache-hit flags. Every caller of
/// `scan_merge_sections` funnels through here, so the recording is always
/// the batched (single lock pair) form.
fn record_and_strip<const OFFSETS: usize>(
    files: &[FileRef],
    merge_inputs: &[(u32, u32)],
    scanned: ScannedSections<OFFSETS>,
) -> DedupScans<OFFSETS> {
    bald_input::cache::record_mergescan_batch(
        merge_inputs.iter().zip(scanned.sections.iter()).map(
            |(&(file_idx, shndx), &(sec, hit))| {
                (
                    files[file_idx as usize].name,
                    bald_input::cache::MergeScanSec {
                        shndx,
                        nfrags: sec.0.len() as u32,
                        offsets: bytemuck::cast_slice(&sec.1[..]),
                        frags: bytemuck::cast_slice(sec.0),
                    },
                    hit,
                )
            },
        ),
    );
    DedupScans {
        sections: scanned.sections.into_iter().map(|(sec, _)| sec).collect(),
        representatives: scanned.representatives,
    }
}

fn record_and_dedup(
    files: &[FileRef],
    merge_inputs: &[(u32, u32)],
    scanned: ScannedSectionsAny,
) -> PreDedup {
    match scanned {
        ScannedSectionsAny::Small(scanned) => {
            let scans = record_and_strip(files, merge_inputs, scanned);
            PreDedup::Small(dedup_frags::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(
                files,
                merge_inputs,
                scans,
            ))
        }
        ScannedSectionsAny::Large(scanned) => {
            let scans = record_and_strip(files, merge_inputs, scanned);
            PreDedup::Large(dedup_frags::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
                files,
                merge_inputs,
                scans,
            ))
        }
    }
}

/// Everything about SHF_MERGE dedup that depends only on section CONTENT:
/// the fragment scan results, and the sharded first-occurrence dedup with
/// offsets local to (canonical output name, shard). Resolution-independent
/// and gc-invariant, so it runs inside resolve's window (non-gc links) or
/// the gc mark (gc links); binning's serial tail only interns the output
/// sections and rebases the shard-local offsets. Keying the dedup groups
/// by canonical output NAME is exactly the old by-output-section keying:
/// `get_sec` interns purely by name, so name and outsec partition the
/// fragments identically — offsets come out bit-identical.
struct PreDedupN<const OFFSETS: usize> {
    scanned: Vec<ScanSec<OFFSETS>>,
    /// Canonical output names in first-occurrence (command-line) order —
    /// the same order the tail's get_sec calls intern them.
    names: Vec<&'static [u8]>,
    /// First-seen (sh_flags, sh_type) per name — what get_sec creation saw.
    name_meta: Vec<(u64, u32)>,
    /// Max input alignment per name.
    name_align: Vec<u64>,
    /// Name index per merge input.
    sec_ni: Vec<u32>,
    representatives: Vec<u32>,
    /// Only whole-section representatives own a fragment table. Exact
    /// duplicates share that table after it has been rebased.
    frag_tables: Vec<Option<&'static mut [MergeFrag]>>,
    shards: Vec<ShardDedup>,
    many_merge_frags: bool,
    /// Use the two-level u16/u32 fragment radix for the giant duplicate-heavy
    /// route selected by `long_compare`; ordinary maps keep the faster-to-build
    /// flat u32 representation.
    compact_merge_radix: bool,
}

struct ShardDedup {
    /// Deduped bytes per canonical output name.
    sizes: Vec<u64>,
    /// Unique fragments in monotonically increasing shard-local output
    /// order, split by canonical output name. Kept only for large links.
    writes: Option<Vec<Vec<MergeWrite>>>,
}

enum PreDedup {
    Small(PreDedupN<SMALL_MERGE_OFFSETS>),
    Large(PreDedupN<LARGE_MERGE_OFFSETS>),
}

/// Phase 2 of SHF_MERGE dedup, minus anything that needs the outsec table:
/// group merge inputs by canonical output name, then dedup fragments
/// sharded by hash — each shard walks its pre-bucketed slice of every
/// section in global (section, fragment) order and assigns SHARD-LOCAL
/// offsets in first-occurrence order, so ownership and layout are
/// functions of the input alone, not of scheduling. (A serial dedup here
/// measured ~8M instructions on a 300-object -g C++ link — .debug_str
/// duplicates the same mangled names in every object.)
fn dedup_frags<const SHARDS: usize, const OFFSETS: usize>(
    files: &[FileRef],
    merge_inputs: &[(u32, u32)],
    scans: DedupScans<OFFSETS>,
) -> PreDedupN<OFFSETS> {
    debug_assert_eq!(OFFSETS, SHARDS + 1);
    let DedupScans {
        sections: scanned,
        representatives,
    } = scans;
    let nsec = merge_inputs.len();
    let mut names: Vec<&'static [u8]> = Vec::new();
    let mut name_meta: Vec<(u64, u32)> = Vec::new();
    let mut name_align: Vec<u64> = Vec::new();
    let mut sec_ni: Vec<u32> = Vec::with_capacity(nsec);
    let mut sec_align: Vec<u64> = Vec::with_capacity(nsec);
    for &(file_idx, shndx) in merge_inputs {
        let obj = &files[file_idx as usize];
        let shdr = &obj.sections[shndx as usize];
        // output_name yields canonical constants for almost every merge
        // section, so the pointer fast path resolves repeats; the content
        // compare keeps two spellings of one name in one group (the dedup
        // below MUST group exactly as get_sec's by-content map will).
        let oname = output_name(obj.section_name(shdr));
        let ni = match names
            .iter()
            .position(|n| std::ptr::eq(*n, oname) || *n == oname)
        {
            Some(i) => i,
            None => {
                names.push(oname);
                name_meta.push((shdr.sh_flags, shdr.sh_type));
                name_align.push(1);
                names.len() - 1
            }
        };
        let align = shdr.sh_addralign.max(1);
        name_align[ni] = name_align[ni].max(align);
        sec_ni.push(ni as u32);
        sec_align.push(align);
    }
    // The fragment tables don't depend on interning order — allocate them in
    // parallel; content shards fill them below. The old zero-fill of ~1MB of
    // MergeFrag slots was most of the old serial phase's time.
    let mut frag_tables: Vec<Option<&'static mut [std::mem::MaybeUninit<MergeFrag>]>> = (0..nsec)
        .into_par_iter()
        .map(|si| {
            if representatives[si] as usize != si {
                return None;
            }
            // The shard writers below scatter by content hash. Prefault the
            // destination sequentially without filling values that every
            // fragment write will replace.
            Some(bald_input::arena_slice_sparse_prefault::<MergeFrag>(
                scanned[si].0.len(),
            ))
        })
        .collect();
    let nnames = names.len();
    // Each shard writes only its own fragments' `MergeFrag` slots —
    // disjoint by construction — via the raw-pointer view below.
    struct FragTables(Vec<(*mut MergeFrag, usize)>);
    // SAFETY: shards write disjoint slots (a fragment belongs to exactly
    // one shard); the rayon barrier orders the writes before any read.
    unsafe impl Sync for FragTables {}
    impl FragTables {
        // Accessor rather than direct field indexing: precise closure
        // capture would otherwise borrow the inner Vec, sidestepping the
        // wrapper's Sync.
        fn slot(&self, si: usize) -> (*mut MergeFrag, usize) {
            self.0[si]
        }
    }
    let tables_ptr = FragTables(
        frag_tables
            .iter_mut()
            .map(|s| {
                s.as_mut().map_or((std::ptr::null_mut(), 0), |s| {
                    (s.as_mut_ptr().cast::<MergeFrag>(), s.len())
                })
            })
            .collect(),
    );
    let mut representative_frags_by_name = vec![0usize; nnames];
    for (si, scan) in scanned.iter().enumerate() {
        if representatives[si] as usize == si {
            representative_frags_by_name[sec_ni[si] as usize] += scan.0.len();
        }
    }
    let representative_frags: usize = representative_frags_by_name.iter().sum();
    const LONG_COMPARE_MIN_FRAGS: usize = 8 << 20;
    // Debug-heavy links are usually about 20-30% distinct fragments. A second
    // shape also exists: long Rust names can be mostly unique (Mise: 71%),
    // and starting those tables at 30% forces hashbrown to re-read the name
    // bytes while growing. Average fragment length separates the shapes in
    // the expanded corpus (unique-heavy > 110 B; duplicate-heavy < 80 B), so
    // reserve 75% only beyond a conservative 96-byte boundary. Both forms
    // select close to the bucket count they would eventually grow to, without
    // the old worst-case reservation for every fragment.
    let many_merge_frags = representative_frags >= 65_536;
    let unique_heavy = representative_frags >= 65_536 && {
        let representative_bytes: u64 = merge_inputs
            .iter()
            .enumerate()
            .filter(|&(si, _)| representatives[si] as usize == si)
            .map(|(_, &(file_idx, shndx))| {
                files[file_idx as usize].sections[shndx as usize].sh_size
            })
            .sum();
        representative_bytes >= representative_frags as u64 * 96
    };
    // At this scale, duplicate-heavy equality confirmations dominate the
    // dedup pass and are long enough for the two-lane comparator to amortize
    // its setup. Keep the established libc equality loop for the much more
    // common smaller or mostly-unique shapes.
    #[cfg(target_arch = "x86_64")]
    let long_compare = representative_frags >= LONG_COMPARE_MIN_FRAGS && !unique_heavy;
    #[cfg(not(target_arch = "x86_64"))]
    let long_compare = false;
    let compact_merge_radix = long_compare;
    let initial_table_capacity: Vec<usize> = representative_frags_by_name
        .iter()
        .map(|&n| {
            if unique_heavy {
                n.saturating_mul(3) / (4 * SHARDS)
            } else {
                n.saturating_mul(3) / (10 * SHARDS)
            }
        })
        .collect();
    // Every content shard walks the same merge-input list. Resolve each
    // section's immutable byte view once here instead of making as many as
    // SHARDS calls through `section_bytes` for a section whose fragments are
    // distributed across every shard. Phase 1 already validated every merge
    // input and the mappings live for the whole link.
    let merge_data: Vec<&'static [u8]> = merge_inputs
        .iter()
        .map(|&(file_idx, shndx)| {
            files[file_idx as usize]
                .section_bytes(shndx as usize)
                .expect("validated in phase 1")
        })
        .collect();
    let shards: Vec<ShardDedup> = (0..SHARDS)
        .into_par_iter()
        .map(|sh| {
            // Deduplication is independent per canonical output name. Keeping
            // that partition as separate dictionaries removes both the name
            // and the full routing hash from every random-read entry.
            let mut tables: Vec<HashTable<DedupEntry>> = initial_table_capacity
                .iter()
                .map(|&n| HashTable::with_capacity(n))
                .collect();
            let mut local = vec![0u64; nnames];
            let mut writes = many_merge_frags.then(|| {
                initial_table_capacity
                    .iter()
                    .map(|&n| Vec::with_capacity(n))
                    .collect::<Vec<_>>()
            });
            for (si, &(scan, offsets)) in scanned.iter().enumerate() {
                if representatives[si] as usize != si {
                    continue;
                }
                let own = &scan[offsets[sh] as usize..offsets[sh + 1] as usize];
                if own.is_empty() {
                    continue;
                }
                let (ptr, n) = tables_ptr.slot(si);
                let fragments = FragmentSlots { ptr, len: n };
                let ni = sec_ni[si];
                let align = sec_align[si];
                let data = merge_data[si];
                let table = &mut tables[ni as usize];
                let local = &mut local[ni as usize];
                let output = writes.as_mut().map(|w| &mut w[ni as usize]);
                if long_compare && align == 1 {
                    dedup_fragment_slice_long::<false>(
                        own, data, table, fragments, align, local, output,
                    );
                } else if long_compare {
                    dedup_fragment_slice_long::<true>(
                        own, data, table, fragments, align, local, output,
                    );
                } else if align == 1 {
                    dedup_fragment_slice::<false>(
                        own, data, table, fragments, align, local, output,
                    );
                } else {
                    dedup_fragment_slice::<true>(
                        own, data, table, fragments, align, local, output,
                    );
                }
            }
            ShardDedup {
                sizes: local,
                writes,
            }
        })
        .collect();
    let frag_tables: Vec<Option<&'static mut [MergeFrag]>> = frag_tables
        .into_iter()
        .map(|table| {
            table.map(|table| {
                // SAFETY: each representative scan contains every fragment
                // index exactly once, the shard ranges partition that scan,
                // and the completed parallel collect above is a write barrier.
                unsafe {
                    std::slice::from_raw_parts_mut(
                        table.as_mut_ptr().cast::<MergeFrag>(),
                        table.len(),
                    )
                }
            })
        })
        .collect();
    PreDedupN {
        scanned,
        names,
        name_meta,
        name_align,
        sec_ni,
        representatives,
        frag_tables,
        shards,
        many_merge_frags,
        compact_merge_radix,
    }
}

/// What layout will do with a section, decided by the name-heavy half of
/// classification (name decode, output_name mapping, mergeability probe).
/// Everything here depends only on the parsed section and the COMDAT
/// masks — which are final BEFORE resolution — never on gc-sections'
/// later discards, so the pre-pass overlaps resolve even for gc links;
/// only the cheap chunk PACKING (`pack_file`) waits for the final masks.
#[derive(Clone, Copy)]
pub enum PreSec {
    Merge,
    Property,
    RiscvAttrs,
    EhFrame,
    /// Placed under the output name at this index in the file's name
    /// table. The packed active stream carries the first 251 indices
    /// directly; its overflow code makes packing recompute `output_name`
    /// for later distinct names instead of limiting valid inputs.
    Place(u8),
}

impl PreSec {
    const PACKED_PLACE_MAX: u8 = 250;
    const PACKED_PLACE_OVERFLOW: u8 = 251;
    const PACKED_MERGE: u8 = 252;
    const PACKED_PROPERTY: u8 = 253;
    const PACKED_RISCV_ATTRS: u8 = 254;
    const PACKED_EH_FRAME: u8 = 255;

    #[inline]
    fn packed(self) -> u8 {
        match self {
            PreSec::Place(ni) if ni <= Self::PACKED_PLACE_MAX => ni,
            PreSec::Place(_) => Self::PACKED_PLACE_OVERFLOW,
            PreSec::Merge => Self::PACKED_MERGE,
            PreSec::Property => Self::PACKED_PROPERTY,
            PreSec::RiscvAttrs => Self::PACKED_RISCV_ATTRS,
            PreSec::EhFrame => Self::PACKED_EH_FRAME,
        }
    }

    #[inline]
    fn unpacked(code: u8) -> Self {
        match code {
            Self::PACKED_PLACE_OVERFLOW => PreSec::Place(PLACE_OVERFLOW),
            Self::PACKED_MERGE => PreSec::Merge,
            Self::PACKED_PROPERTY => PreSec::Property,
            Self::PACKED_RISCV_ATTRS => PreSec::RiscvAttrs,
            Self::PACKED_EH_FRAME => PreSec::EhFrame,
            ni => PreSec::Place(ni),
        }
    }
}

/// Compact preclassification stream. Normal ELF files use one 32-bit word
/// per placeable section: 24 bits of section index and eight bits of class.
/// The wide form preserves support for extreme files with 16M+ sections.
#[derive(Clone, Copy)]
enum ActiveSet {
    Packed(&'static [u32]),
    Wide(&'static [u64]),
}

impl ActiveSet {
    #[inline]
    fn iter(&self) -> ActiveIter<'_> {
        match self {
            ActiveSet::Packed(words) => ActiveIter::Packed(words.iter()),
            ActiveSet::Wide(words) => ActiveIter::Wide(words.iter()),
        }
    }
}

enum ActiveIter<'a> {
    Packed(std::slice::Iter<'a, u32>),
    Wide(std::slice::Iter<'a, u64>),
}

impl Iterator for ActiveIter<'_> {
    type Item = (usize, PreSec);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let word = match self {
            ActiveIter::Packed(words) => *words.next()? as u64,
            ActiveIter::Wide(words) => *words.next()?,
        };
        Some(((word >> 8) as usize, PreSec::unpacked(word as u8)))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            ActiveIter::Packed(words) => words.size_hint(),
            ActiveIter::Wide(words) => words.size_hint(),
        }
    }
}

impl ExactSizeIterator for ActiveIter<'_> {}

/// In-memory `Place` payload used to request an output-name recomputation.
pub const PLACE_OVERFLOW: u8 = u8::MAX;

/// Run the name-heavy classification pre-pass ahead of time (parallel per
/// file). Returns None below the parallel-binning cutoff — the serial walk
/// re-derives everything anyway.
pub fn classify_all(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    strip_debug: bool,
    script: Option<&bald_script::Sections>,
) -> Result<Option<PreClass>> {
    let total_sections: usize = files.iter().map(|o| o.sections.len()).sum();
    let forced = std::env::var("BALD_BIN_PATH").ok();
    if total_sections < PARALLEL_BIN_SECTION_CUTOFF && forced.as_deref() != Some("parallel") {
        return Ok(None);
    }
    let per_file = bald_input::par_collect_ok(
        files
            .par_iter()
            .enumerate()
            .map(|(fi, obj)| prepass_file(obj, discarded[fi].as_deref(), strip_debug, script)),
    )?;
    Ok(Some(PreClass { per_file }))
}

/// The name-heavy half of classify: decide each section's PreSec. Reads
/// only the parsed object, the COMDAT mask, and --strip-debug.
fn prepass_file(
    obj: &ObjectFile,
    comdat_mask: Option<&[bool]>,
    strip_debug: bool,
    script: Option<&bald_script::Sections>,
) -> Result<PreFile> {
    const PACKED_SECTION_LIMIT: usize = 1 << 24;
    let mut packed_buf = (obj.sections.len() <= PACKED_SECTION_LIMIT)
        .then(|| bald_input::arena_slice_uninit::<u32>(obj.sections.len()));
    let mut wide_buf = packed_buf
        .is_none()
        .then(|| bald_input::arena_slice_uninit::<u64>(obj.sections.len()));
    let mut active_n = 0usize;
    let mut stack_exec = false;
    let mut priority_secs: Vec<u32> = Vec::new();
    let mut link_order_secs: Vec<u32> = Vec::new();
    // Distinct output names of this file, in first-use order; Place
    // entries index it. A file rarely has more than a dozen.
    let mut onames: Vec<(&'static [u8], u32)> = Vec::new();
    for (shndx, shdr) in obj.sections.iter().enumerate() {
        // These types are never placed, and their names are deliberately
        // left lazy by the parser. Test the structural verdict before asking
        // for a name; `.rela.*` alone mirrors ~12 MB of mangled names on W8.
        if name_irrelevant_type(shdr.sh_type) {
            continue;
        }
        if comdat_mask.is_some_and(|m| m[shndx]) {
            // Preserve the old ordering's executable-stack side effect even
            // for the pathological case where the marker is a COMDAT loser.
            // The flags gate makes real COMDAT data skip even this O(1)
            // cached-name lookup.
            if shdr.sh_flags & SHF_EXECINSTR != 0 && obj.section_name(shdr) == b".note.GNU-stack" {
                stack_exec = true;
            }
            continue;
        }
        let in_name = match obj.section_name(shdr) {
            n if n.starts_with(b".zdebug_")
                && obj
                    .decompressed
                    .is_some_and(|m| m.contains_key(&(shndx as u32))) =>
            {
                let renamed = [b".debug_", &n[b".zdebug_".len()..]].concat();
                Box::leak(renamed.into_boxed_slice()) as &'static [u8]
            }
            n => n,
        };
        if !is_placed(shdr, in_name, strip_debug) {
            if in_name == b".note.GNU-stack" && shdr.sh_flags & SHF_EXECINSTR != 0 {
                stack_exec = true;
            }
            continue;
        }
        // Where a script sends this section, asked once. `/DISCARD/`
        // outranks every special case below it, and a section a spec claims
        // is placed whole rather than merge-deduplicated (see the serial
        // walk for why).
        let placed = match script {
            Some(sc) => sc.place(obj.name, in_name, shdr.sh_flags),
            None => None,
        };
        if placed == Some(bald_script::Place::Discard) {
            continue;
        }
        let claimed = matches!(placed, Some(bald_script::Place::Into { .. }));
        let class = if !claimed
            && shdr.sh_flags & SHF_MERGE != 0
            && is_mergeable(
                shdr,
                obj.section_bytes(shndx)?,
                !obj.relas_for(shndx)?.is_empty(),
            ) {
            PreSec::Merge
        } else if in_name == b".note.gnu.property" {
            PreSec::Property
        } else if in_name == b".riscv.attributes" {
            PreSec::RiscvAttrs
        } else if in_name == b".eh_frame"
            || (in_name.starts_with(b".eh_frame") && in_name.get(9) == Some(&b'.'))
        {
            PreSec::EhFrame
        } else {
            let (oname, rank) = match placed {
                Some(bald_script::Place::Into { name, rank, .. }) => (name, rank),
                _ => (output_name_from(obj.name, in_name), ORPHAN_RANK),
            };
            // Under a script the priority sort does not run: the script's
            // own SORT_BY_INIT_PRIORITY is what orders these.
            if script.is_none() && (oname == b".init_array" || oname == b".fini_array") {
                priority_secs.push(shndx as u32);
            }
            if shdr.sh_flags & SHF_LINK_ORDER != 0 {
                link_order_secs.push(shndx as u32);
            }
            let ni = match onames
                .iter()
                .position(|n| (std::ptr::eq(n.0, oname) || n.0 == oname) && n.1 == rank)
            {
                Some(i) => i,
                None => {
                    onames.push((oname, rank));
                    onames.len() - 1
                }
            };
            PreSec::Place(if ni >= PLACE_OVERFLOW as usize {
                PLACE_OVERFLOW
            } else {
                ni as u8
            })
        };
        let code = class.packed();
        if let Some(buf) = &mut packed_buf {
            buf[active_n].write(((shndx as u32) << 8) | code as u32);
        } else {
            wide_buf.as_mut().unwrap()[active_n].write(((shndx as u64) << 8) | code as u64);
        }
        active_n += 1;
    }
    let names: &'static [(&'static [u8], u32)] = {
        let m = bald_input::arena_slice(onames.len(), (b"" as &'static [u8], ORPHAN_RANK));
        m.copy_from_slice(&onames);
        &*m
    };
    let link_order_secs: &'static [u32] = {
        let m = bald_input::arena_slice_zeroed(link_order_secs.len());
        m.copy_from_slice(&link_order_secs);
        m
    };
    let priority_secs: &'static [u32] = {
        let m = bald_input::arena_slice_zeroed(priority_secs.len());
        m.copy_from_slice(&priority_secs);
        &*m
    };
    // SAFETY: exactly `active_n` consecutive slots were initialised above;
    // the arena owns the allocation for the duration of the link.
    let active = if let Some(buf) = packed_buf {
        ActiveSet::Packed(unsafe {
            std::slice::from_raw_parts(buf.as_ptr().cast::<u32>(), active_n)
        })
    } else {
        let buf = wide_buf.unwrap();
        ActiveSet::Wide(unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u64>(), active_n) })
    };
    Ok(PreFile {
        active,
        stack_exec,
        names,
        priority_secs,
        link_order_secs,
    })
}

/// The cheap half of classify: pack a file's placed sections into chunks
/// from its pre-pass, consulting the CURRENT discard mask (which by now
/// may include gc-sections' additions — a superset of what the pre-pass
/// saw, so re-dropping here is exactly classify-after-gc). No name is
/// decoded: chunk keys compare by output_name's interned pointers.
#[allow(clippy::too_many_arguments)]
fn pack_file(
    file_idx: usize,
    obj: &ObjectFile,
    script: Option<&bald_script::Sections>,
    active: ActiveSet,
    names: &[(&'static [u8], u32)],
    stack_exec: bool,
    priority_secs: &'static [u32],
    link_order_secs: &'static [u32],
    comdat_mask: Option<&[bool]>,
    deletions: &Deletions,
    incremental: bool,
) -> Result<&'static mut FileBin> {
    let classes = bald_input::arena_slice(obj.sections.len(), SecClass::Dropped);
    let fb = bald_input::arena_box(FileBin {
        classes: &[],
        active_secs: Some(active),
        chunks: Chunks::new(),
        stack_exec,
        merge_secs: &[],
        special_secs: &[],
        priority_secs,
        link_order_secs,
        has_eh_frame: false,
    });
    let merge_buf = bald_input::arena_slice_zeroed::<u32>(obj.sections.len());
    let mut merge_n = 0usize;
    let special_buf = bald_input::arena_slice_zeroed::<u32>(obj.sections.len());
    let mut special_n = 0usize;
    for (shndx, p) in active.iter() {
        if comdat_mask.is_some_and(|m| m[shndx]) {
            continue; // gc-sections addition; classes[shndx] stays Dropped
        }
        match p {
            PreSec::Merge => {
                classes[shndx] = SecClass::Merge;
                merge_buf[merge_n] = shndx as u32;
                merge_n += 1;
            }
            PreSec::Property => {
                classes[shndx] = SecClass::Property;
                special_buf[special_n] = shndx as u32;
                special_n += 1;
            }
            PreSec::RiscvAttrs => {
                classes[shndx] = SecClass::RiscvAttrs;
                special_buf[special_n] = shndx as u32;
                special_n += 1;
            }
            PreSec::EhFrame => {
                classes[shndx] = SecClass::EhFrame;
                fb.has_eh_frame = true;
            }
            PreSec::Place(ni) => {
                let (name, rank) = if ni == PLACE_OVERFLOW {
                    // Past the packed index range: recompute what
                    // classification decided, script and all.
                    let in_name = obj.section_name(&obj.sections[shndx]);
                    match script
                        .and_then(|sc| sc.place(obj.name, in_name, obj.sections[shndx].sh_flags))
                    {
                        Some(bald_script::Place::Into { name, rank, .. }) => (name, rank),
                        _ => (output_name_from(obj.name, in_name), ORPHAN_RANK),
                    }
                } else {
                    names[ni as usize]
                };
                let shdr = &obj.sections[shndx];
                let (sec_size, align) = obj.section_geometry(shndx);
                let sec_size = sec_size - deletions.total(file_idx as u32, shndx as u32);
                if !align.is_power_of_two() {
                    bail!(
                        "{}: section alignment {} is not a power of two",
                        obj.name,
                        align
                    );
                }
                let ci =
                    match fb.chunks.as_slice().iter().position(|c| {
                        (std::ptr::eq(c.name, name) || c.name == name) && c.rank == rank
                    }) {
                        Some(ci) => ci,
                        None => fb.chunks.push(Chunk {
                            name,
                            rank,
                            first_flags: shdr.sh_flags,
                            wx: 0,
                            sh_type: shdr.sh_type,
                            size: 0,
                            align: 1,
                        }),
                    };
                let c = &mut fb.chunks.as_mut_slice()[ci];
                c.wx |= shdr.sh_flags & (SHF_WRITE | SHF_EXECINSTR);
                if c.sh_type == SHT_NOBITS && shdr.sh_type != SHT_NOBITS {
                    c.sh_type = shdr.sh_type;
                }
                c.align = c.align.max(align);
                c.size = align_up(c.size, align);
                anyhow::ensure!(
                    c.size <= u32::MAX as u64,
                    "{}: sections named {} exceed 4GiB in one object",
                    obj.name,
                    String::from_utf8_lossy(c.name)
                );
                classes[shndx] = SecClass::Normal {
                    chunk: ci as u32,
                    rel: c.size as u32,
                };
                c.size +=
                    if incremental && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, name) {
                        incremental_slot(sec_size)
                    } else {
                        sec_size
                    };
            }
        }
    }
    fb.classes = classes;
    fb.merge_secs = &merge_buf[..merge_n];
    fb.special_secs = &special_buf[..special_n];
    Ok(fb)
}

struct FileBin {
    classes: &'static [SecClass],
    /// Compact classification stream from `PreClass`. When present, the
    /// placement scatter can leave the pre-filled Dropped entries alone and
    /// visit only sections which classification said could be placed.
    active_secs: Option<ActiveSet>,
    chunks: Chunks,
    stack_exec: bool,
    /// Section indices classified Merge / Property / RiscvAttrs, so the
    /// serial fold visits them directly instead of re-scanning every class
    /// of every file (a full pass over all sections in the link).
    merge_secs: &'static [u32],
    special_secs: &'static [u32],
    /// Init/fini-array contributors compacted during classification.
    priority_secs: &'static [u32],
    /// Sections with SHF_LINK_ORDER: their output order has to follow the
    /// order of the sections they point at, so layout needs to know which
    /// they are.
    link_order_secs: &'static [u32],
    has_eh_frame: bool,
}

/// Classify one file's sections and pack its placed sections into per-output-
/// name chunks. Pure per-file work — runs in parallel across files.
#[allow(clippy::too_many_arguments)]
fn classify_file(
    file_idx: usize,
    obj: &ObjectFile,
    comdat_mask: Option<&[bool]>,
    strip_debug: bool,
    deletions: &Deletions,
    incremental: bool,
    script: Option<&bald_script::Sections>,
) -> Result<&'static mut FileBin> {
    let classes = bald_input::arena_slice(obj.sections.len(), SecClass::Dropped);
    // The FileBin is built IN the arena from the start: its inline chunk
    // array makes it ~500 bytes, and building it on the stack then moving it
    // into `arena_box` at the end was a per-file memcpy on the profile.
    // `classes` stays a local mutable slice during the loop (the field would
    // alias it) and is attached at the end.
    let fb = bald_input::arena_box(FileBin {
        classes: &[],
        active_secs: None,
        chunks: Chunks::new(),
        stack_exec: false,
        merge_secs: &[],
        special_secs: &[],
        priority_secs: &[],
        link_order_secs: &[],
        has_eh_frame: false,
    });
    // Arena-backed at full section capacity (a few dozen bytes of slack per
    // file) instead of heap Vecs: these are 0–2 entries for almost every
    // file, and the empty-Vec first-push malloc plus the eventual free was a
    // measurable per-file cost. The slices live as long as the link, like
    // every other arena table.
    let merge_buf = bald_input::arena_slice_zeroed::<u32>(obj.sections.len());
    let mut merge_n = 0usize;
    let special_buf = bald_input::arena_slice_zeroed::<u32>(obj.sections.len());
    let mut special_n = 0usize;
    let mut priority_secs: Vec<u32> = Vec::new();
    let mut link_order_secs: Vec<u32> = Vec::new();
    for (shndx, shdr) in obj.sections.iter().enumerate() {
        if name_irrelevant_type(shdr.sh_type) {
            continue;
        }
        if comdat_mask.is_some_and(|m| m[shndx]) {
            if shdr.sh_flags & SHF_EXECINSTR != 0 && obj.section_name(shdr) == b".note.GNU-stack" {
                fb.stack_exec = true;
            }
            continue;
        }
        let in_name = match obj.section_name(shdr) {
            n if n.starts_with(b".zdebug_")
                && obj
                    .decompressed
                    .is_some_and(|m| m.contains_key(&(shndx as u32))) =>
            {
                let renamed = [b".debug_", &n[b".zdebug_".len()..]].concat();
                Box::leak(renamed.into_boxed_slice()) as &'static [u8]
            }
            n => n,
        };
        if !is_placed(shdr, in_name, strip_debug) {
            if in_name == b".note.GNU-stack" && shdr.sh_flags & SHF_EXECINSTR != 0 {
                fb.stack_exec = true;
            }
            classes[shndx] = SecClass::Dropped;
            continue;
        }
        // Where a script sends this section (see `prepass_file`).
        let placed = match script {
            Some(sc) => sc.place(obj.name, in_name, shdr.sh_flags),
            None => None,
        };
        if placed == Some(bald_script::Place::Discard) {
            classes[shndx] = SecClass::Dropped;
            continue;
        }
        let claimed = matches!(placed, Some(bald_script::Place::Into { .. }));
        if !claimed
            && shdr.sh_flags & SHF_MERGE != 0
            && is_mergeable(
                shdr,
                obj.section_bytes(shndx)?,
                !obj.relas_for(shndx)?.is_empty(),
            )
        {
            classes[shndx] = SecClass::Merge;
            merge_buf[merge_n] = shndx as u32;
            merge_n += 1;
            continue;
        }
        if in_name == b".note.gnu.property" {
            classes[shndx] = SecClass::Property;
            special_buf[special_n] = shndx as u32;
            special_n += 1;
            continue;
        }
        if in_name == b".riscv.attributes" {
            classes[shndx] = SecClass::RiscvAttrs;
            special_buf[special_n] = shndx as u32;
            special_n += 1;
            continue;
        }
        if in_name == b".eh_frame"
            || (in_name.starts_with(b".eh_frame") && in_name.get(9) == Some(&b'.'))
        {
            classes[shndx] = SecClass::EhFrame;
            fb.has_eh_frame = true;
            continue;
        }
        let (name, rank) = match placed {
            Some(bald_script::Place::Into { name, rank, .. }) => (name, rank),
            _ => (output_name_from(obj.name, in_name), ORPHAN_RANK),
        };
        if script.is_none() && (name == b".init_array" || name == b".fini_array") {
            priority_secs.push(shndx as u32);
        }
        if shdr.sh_flags & SHF_LINK_ORDER != 0 {
            link_order_secs.push(shndx as u32);
        }
        let (sec_size, align) = obj.section_geometry(shndx);
        let sec_size = sec_size - deletions.total(file_idx as u32, shndx as u32);
        if !align.is_power_of_two() {
            bail!(
                "{}: section alignment {} is not a power of two",
                obj.name,
                align
            );
        }
        // Files contribute to a handful of output names; a linear scan beats
        // a hash map at this size.
        // Pointer identity first: `output_name` returns interned constants,
        // so repeat names in a file compare in two instructions.
        let ci = match fb
            .chunks
            .as_slice()
            .iter()
            .position(|c| (std::ptr::eq(c.name, name) || c.name == name) && c.rank == rank)
        {
            Some(ci) => ci,
            None => fb.chunks.push(Chunk {
                name,
                rank,
                first_flags: shdr.sh_flags,
                wx: 0,
                sh_type: shdr.sh_type,
                size: 0,
                align: 1,
            }),
        };
        let c = &mut fb.chunks.as_mut_slice()[ci];
        c.wx |= shdr.sh_flags & (SHF_WRITE | SHF_EXECINSTR);
        if c.sh_type == SHT_NOBITS && shdr.sh_type != SHT_NOBITS {
            c.sh_type = shdr.sh_type;
        }
        c.align = c.align.max(align);
        c.size = align_up(c.size, align);
        anyhow::ensure!(
            c.size <= u32::MAX as u64,
            "{}: sections named {} exceed 4GiB in one object",
            obj.name,
            String::from_utf8_lossy(c.name)
        );
        classes[shndx] = SecClass::Normal {
            chunk: ci as u32,
            rel: c.size as u32,
        };
        c.size += if incremental && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, c.name) {
            incremental_slot(sec_size)
        } else {
            sec_size
        };
    }
    // Arena-boxed: FileBin carries an inline chunk array, and letting the
    // fallible parallel collect shuffle ~half-KB values through its merge
    // buffers measured as megabytes of memcpy.
    fb.classes = classes;
    fb.merge_secs = &merge_buf[..merge_n];
    fb.special_secs = &special_buf[..special_n];
    let priority_buf = bald_input::arena_slice_zeroed(priority_secs.len());
    priority_buf.copy_from_slice(&priority_secs);
    fb.priority_secs = priority_buf;
    let link_order_buf = bald_input::arena_slice_zeroed(link_order_secs.len());
    link_order_buf.copy_from_slice(&link_order_secs);
    fb.link_order_secs = link_order_buf;
    Ok(fb)
}

/// One input section's contribution to a script-placed output section. The
/// walk records these in input order; `apply_script_order` groups them by
/// the spec that claimed them.
#[derive(Clone, Copy)]
struct Contrib {
    out_sec: u32,
    /// Which input spec of the script claimed it; ORPHAN_RANK for a section
    /// the script never named that landed here by its ordinary output name.
    rank: u32,
    /// Input section name — the sort key under SORT_BY_NAME.
    name: &'static [u8],
    file: u32,
    shndx: u32,
    align: u64,
    /// Bytes the output cursor advances (the section's size, plus any
    /// --incremental growth slot).
    advance: u64,
}

/// A section no input spec claimed sorts after every spec that did.
const ORPHAN_RANK: u32 = u32::MAX;

/// The constructor priority in a name like `.init_array.00101` — the sort
/// key `SORT_BY_INIT_PRIORITY` asks for. An unsuffixed name has the default
/// priority, which runs last.
fn init_priority_of(name: &[u8]) -> u32 {
    match name.iter().rposition(|&b| b == b'.') {
        Some(dot) => std::str::from_utf8(&name[dot + 1..])
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(u32::MAX),
        None => u32::MAX,
    }
}

/// Binning paused before its serial tail: everything `bin_finish` needs.
/// Split so the caller can run the relocation scan CONCURRENTLY with the
/// tail — the scan reads only placement `out_sec` values and a snapshot of
/// these output sections' flags, while the tail mutates offsets/sizes and
/// appends sections (see bald-layout's build).
pub struct BinCore {
    pub outsecs: OutSecs,
    pub placements: Vec<&'static mut [Placement]>,
    /// The body of each script output section, ready to replay against the
    /// address layout gives it. Empty without a script.
    script_plans: Vec<ScriptSecPlan>,
    merge_inputs: Vec<(u32, u32)>,
    property_inputs: Vec<(u32, u32)>,
    riscv_attribute_inputs: Vec<(u32, u32)>,
    priority_inputs: Vec<(u32, u32)>,
    /// SHF_LINK_ORDER inputs, as (file, section). Empty for almost every
    /// link; when it is not, layout has ordering to honor.
    pub link_order_inputs: Vec<(u32, u32)>,
    stack_exec: bool,
    has_eh_frame: bool,
    prescanned: Option<PreDedup>,
}

pub fn bin_sections(
    files: &[FileRef],
    resolution: &Resolution,
    discarded: &[Option<Vec<bool>>],
    opts: &Options,
    deletions: &Deletions,
    pre: Option<PreClass>,
    merge_roots: Option<&[MergeRoot]>,
) -> Result<Bin> {
    let core = bin_core(files, discarded, opts, deletions, pre, None)?;
    bin_finish(files, resolution, opts, deletions, core, merge_roots)
}

/// Passes A–C of binning (classify, fold, scatter) plus the concurrent
/// merge-section prescan — everything before the serial tail.
/// Direct-mapped slots for the fold's (name pointer, len) -> outsec cache.
/// A null key never matches a real name pointer, so zero-init is "empty".
const SEC_CACHE_BITS: u32 = 6;
const SEC_CACHE_SLOTS: usize = 1 << SEC_CACHE_BITS;

pub fn bin_core(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    opts: &Options,
    deletions: &Deletions,
    pre: Option<PreClass>,
    prescanned_in: Option<Prescanned>,
) -> Result<BinCore> {
    let strip_debug = opts.strip_debug;
    let execstack = opts.execstack;
    let relocatable = opts.relocatable;
    let script = opts.script;

    let mut outsecs = OutSecs::default();
    let mut placements: Vec<&'static mut [Placement]>;
    let mut merge_inputs: Vec<(u32, u32)> = Vec::new();
    let mut property_inputs: Vec<(u32, u32)> = Vec::new();
    let mut riscv_attribute_inputs: Vec<(u32, u32)> = Vec::new();
    let mut priority_inputs: Vec<(u32, u32)> = Vec::new();
    let mut link_order_inputs: Vec<(u32, u32)> = Vec::new();
    let stack_exec;
    // Parallel binning pays for itself once there is enough classification
    // work; below the cutoff the single serial walk is cheaper than three
    // rayon passes. The threshold counts SECTIONS, not files: a 300-file C++
    // link built with -ffunction-sections carries ~60 sections per file with
    // ~130-byte mangled section names, and classifying it serially measured
    // ~7M instructions (20% of that link) on one core — the same per-file
    // count as a plain-C link a tenth the classify cost. -r always takes the
    // serial walk (it needs per-group add_unique placement).
    let total_sections: usize = files.iter().map(|o| o.sections.len()).sum();
    // BALD_BIN_PATH=serial|parallel overrides the cutoff. The two paths must
    // produce the same image byte for byte — that is the invariant the
    // parallel one is allowed to exist under — and a knob is how a test can
    // link the same inputs both ways and diff them.
    let forced = std::env::var("BALD_BIN_PATH").ok();
    let parallel = match forced.as_deref() {
        Some("serial") => false,
        Some("parallel") => true,
        _ => total_sections >= PARALLEL_BIN_SECTION_CUTOFF,
    };
    // --unique gives matching sections an output section each, which the
    // chunked parallel walk (one chunk per output name) cannot express; the
    // serial walk can, and a link asking for this is not asking for speed.
    if !relocatable && parallel && opts.unique.is_none() {
        // --- Parallel binning. Pass A classifies every file independently,
        // packing placed sections into per-file, per-output-name chunks with
        // relative offsets. Pass B is a cheap serial fold in command-line
        // order — intern each chunk's name, merge flags, align the chunk base
        // — so output-section numbering and every offset are identical to a
        // fully serial walk. Pass C scatters the final placements per file.
        let dbg = std::env::var_os("BALD_BIN_STATS").is_some();
        let mut t0 = std::time::Instant::now();
        let mut mark = |what: &str| {
            if dbg {
                let now = std::time::Instant::now();
                eprintln!("bin.{what}: {:.3} ms", (now - t0).as_secs_f64() * 1e3);
                t0 = now;
            }
        };
        // A pre-computed classification (overlapped with resolve in main)
        // is only valid for the un-relaxed, un-gc'd first layout pass —
        // callers pass None otherwise.
        let file_bins: Vec<&'static mut FileBin> = match pre {
            // Pre-pass computed earlier (overlapped with resolve); only the
            // cheap chunk packing runs here, against the CURRENT discard
            // masks — which may now include gc-sections' additions.
            Some(p) => {
                bald_input::par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| {
                    let pf = p.per_file[fi];
                    pack_file(
                        fi,
                        obj,
                        script,
                        pf.active,
                        pf.names,
                        pf.stack_exec,
                        pf.priority_secs,
                        pf.link_order_secs,
                        discarded[fi].as_deref(),
                        deletions,
                        opts.incremental,
                    )
                }))?
            }
            None => bald_input::par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| {
                classify_file(
                    fi,
                    obj,
                    discarded[fi].as_deref(),
                    strip_debug,
                    deletions,
                    opts.incremental,
                    script,
                )
            }))?,
        };
        mark("classify");
        stack_exec = execstack.unwrap_or_else(|| file_bins.iter().any(|fb| fb.stack_exec));

        // Merge inputs are known as soon as classification is (deterministic
        // file order), so the heavy merge-section scan can run CONCURRENTLY
        // with the serial chunk fold below — the fold reads none of it, and
        // draining the workers through a serial stretch was measured idle
        // time on every -g link.
        for (fi, fb) in file_bins.iter().enumerate() {
            for &shndx in fb.merge_secs {
                merge_inputs.push((fi as u32, shndx));
            }
            priority_inputs.extend(fb.priority_secs.iter().map(|&shndx| (fi as u32, shndx)));
            link_order_inputs.extend(fb.link_order_secs.iter().map(|&shndx| (fi as u32, shndx)));
        }

        // Serial fold: chunk bases, in file order. Chunk names are the
        // canonical `output_name` constants for almost every section, so a
        // pointer-identity cache resolves repeat names without touching
        // the by_name hash map — with thousands of files, hashing the same
        // dozen names per file was several percent of the link. The cache
        // is a fixed direct-mapped table, NOT a growing list: non-canonical
        // names (`.debug_*`, `.comment`, ...) have a distinct pointer per
        // file that never recurs, and appending each one made the old
        // linear scan quadratic — 15% of a 300-file C++ -g link.
        let mut sec_cache: [(usize, usize, u32); SEC_CACHE_SLOTS] = [(0, 0, 0); SEC_CACHE_SLOTS];
        let mut has_eh_frame = false;
        let mut chunk_places: Vec<&'static [(u32, u64)]> = Vec::with_capacity(files.len());
        let fold = |outsecs: &mut OutSecs,
                    chunk_places: &mut Vec<&'static [(u32, u64)]>,
                    property_inputs: &mut Vec<(u32, u32)>,
                    riscv_attribute_inputs: &mut Vec<(u32, u32)>,
                    has_eh_frame: &mut bool,
                    sec_cache: &mut [(usize, usize, u32); SEC_CACHE_SLOTS]| {
            for (fi, fb) in file_bins.iter().enumerate() {
                let chunks = fb.chunks.as_slice();
                let places = bald_input::arena_slice_zeroed::<(u32, u64)>(chunks.len());
                for (ci, c) in chunks.iter().enumerate() {
                    let key = (c.name.as_ptr() as usize, c.name.len());
                    let slot = key.0.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                        >> (usize::BITS - SEC_CACHE_BITS);
                    let e = &mut sec_cache[slot];
                    let idx = if (e.0, e.1) == key {
                        e.2
                    } else {
                        let idx = outsecs.get_sec(c.name, c.first_flags, c.sh_type);
                        *e = (key.0, key.1, idx);
                        idx
                    };
                    let osec = &mut outsecs[idx as usize];
                    osec.flags |= c.wx;
                    if osec.sh_type == SHT_NOBITS && c.sh_type != SHT_NOBITS {
                        osec.sh_type = c.sh_type;
                    }
                    osec.align = osec.align.max(c.align);
                    osec.size = align_up(osec.size, c.align);
                    places[ci] = (idx, osec.size);
                    osec.size += c.size;
                }
                chunk_places.push(places);
                *has_eh_frame |= fb.has_eh_frame;
                // Side-band inputs, still gathered in deterministic file
                // order (merge inputs were collected before the fold).
                for &shndx in fb.special_secs {
                    let shndx = shndx as usize;
                    match fb.classes[shndx] {
                        SecClass::Property => property_inputs.push((fi as u32, shndx as u32)),
                        SecClass::RiscvAttrs => {
                            riscv_attribute_inputs.push((fi as u32, shndx as u32));
                        }
                        _ => {}
                    }
                }
            }
        };
        if let Some(ps) = &prescanned_in {
            // Computed concurrently with the gc mark; both sides derive the
            // merge-input list identically from the classification pre-pass.
            // Fragment filtering happens only after this identity check.
            debug_assert_eq!(ps.merge_inputs, merge_inputs);
        }
        if dbg {
            let mut sz: Vec<u64> = merge_inputs
                .iter()
                .map(|&(f, sh)| files[f as usize].sections[sh as usize].sh_size)
                .collect();
            sz.sort_unstable_by(|a, b| b.cmp(a));
            let tot: u64 = sz.iter().sum();
            let top: u64 = sz.iter().take(16).sum();
            eprintln!(
                "bin.merge_inputs: {} sections, {:.1} MB total, top16 {:.1} MB ({:.0}%), largest {:.2} MB",
                sz.len(),
                tot as f64 / 1e6,
                top as f64 / 1e6,
                100.0 * top as f64 / tot.max(1) as f64,
                sz.first().copied().unwrap_or(0) as f64 / 1e6
            );
        }
        let prescanned: Option<PreDedup>;
        if let Some(ps) = prescanned_in {
            fold(
                &mut outsecs,
                &mut chunk_places,
                &mut property_inputs,
                &mut riscv_attribute_inputs,
                &mut has_eh_frame,
                &mut sec_cache,
            );
            prescanned = Some(ps.dedup);
        } else {
            // The two arms and the dedup that follows are timed separately:
            // one `fold` mark over all three hid which of them was the 2.3 ms.
            let (ft, r) = rayon::join(
                || {
                    let t = std::time::Instant::now();
                    fold(
                        &mut outsecs,
                        &mut chunk_places,
                        &mut property_inputs,
                        &mut riscv_attribute_inputs,
                        &mut has_eh_frame,
                        &mut sec_cache,
                    );
                    t.elapsed()
                },
                || {
                    let t = std::time::Instant::now();
                    let r = scan_merge_sections_dispatch(files, &merge_inputs);
                    (r, t.elapsed())
                },
            );
            let (r, st) = r;
            let dt = std::time::Instant::now();
            // Dedup here too: bin_core runs inside resolve's window on
            // non-gc links, so the whole content half of the merge phase
            // stays off layout's critical path.
            prescanned = Some(record_and_dedup(files, &merge_inputs, r?));
            if dbg {
                eprintln!(
                    "bin.fold_serial: {:.3} ms  bin.merge_scan: {:.3} ms  bin.dedup_frags: {:.3} ms",
                    ft.as_secs_f64() * 1e3,
                    st.as_secs_f64() * 1e3,
                    dt.elapsed().as_secs_f64() * 1e3
                );
            }
        }

        mark("fold");
        // Pass C: final placements per file (parallel scatter).
        placements = files
            .par_iter()
            .enumerate()
            .map(|(fi, _)| {
                let fb = &file_bins[fi];
                let places = &chunk_places[fi];
                let out = bald_input::arena_slice(
                    fb.classes.len(),
                    Placement {
                        out_sec: DROPPED,
                        offset: 0,
                    },
                );
                let placement = |_shndx: usize, class: SecClass| match class {
                    SecClass::Dropped | SecClass::Property => Placement {
                        out_sec: DROPPED,
                        offset: 0,
                    },
                    SecClass::Merge => Placement {
                        out_sec: MERGE_SEC,
                        offset: 0,
                    },
                    SecClass::EhFrame => Placement {
                        out_sec: EH_FRAME_SEC,
                        offset: 0,
                    },
                    SecClass::RiscvAttrs => Placement {
                        out_sec: DROPPED,
                        offset: 0,
                    },
                    SecClass::Normal { chunk, rel } => {
                        let (idx, base) = places[chunk as usize];
                        Placement {
                            out_sec: idx,
                            offset: base + rel as u64,
                        }
                    }
                };
                if let Some(active) = fb.active_secs {
                    for (shndx, _) in active.iter() {
                        out[shndx] = placement(shndx, fb.classes[shndx]);
                    }
                } else {
                    for (shndx, &class) in fb.classes.iter().enumerate() {
                        out[shndx] = placement(shndx, class);
                    }
                }
                out
            })
            .collect();
        mark("scatter");
        // A script needs the contributions of the sections it named, in one
        // list, to replay each output section's body over them. The per-file
        // half is parallel; only the sort and the plan build are serial, and
        // both are proportional to what the script actually claimed.
        let script_plans = match script {
            None => Vec::new(),
            Some(sc) => {
                let named: rustc_hash::FxHashSet<u32> = outsecs
                    .secs
                    .iter()
                    .enumerate()
                    .filter(|(_, o)| sc.output(o.name).is_some())
                    .map(|(i, _)| i as u32)
                    .collect();
                let per_file: Vec<Vec<Contrib>> = files
                    .par_iter()
                    .enumerate()
                    .map(|(fi, obj)| {
                        let fb = &file_bins[fi];
                        let places = &chunk_places[fi];
                        let mut out = Vec::new();
                        let mut visit = |shndx: usize| {
                            let SecClass::Normal { chunk, .. } = fb.classes[shndx] else {
                                return;
                            };
                            let (out_sec, _) = places[chunk as usize];
                            if !named.contains(&out_sec) {
                                return;
                            }
                            let c = &fb.chunks.as_slice()[chunk as usize];
                            let shdr = &obj.sections[shndx];
                            let (sec_size, align) = obj.section_geometry(shndx);
                            let sec_size = sec_size - deletions.total(fi as u32, shndx as u32);
                            let advance = if opts.incremental
                                && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, c.name)
                            {
                                incremental_slot(sec_size)
                            } else {
                                sec_size
                            };
                            out.push(Contrib {
                                out_sec,
                                rank: c.rank,
                                name: obj.section_name(shdr),
                                file: fi as u32,
                                shndx: shndx as u32,
                                align,
                                advance,
                            });
                        };
                        match fb.active_secs {
                            Some(active) => {
                                for (shndx, _) in active.iter() {
                                    visit(shndx);
                                }
                            }
                            None => {
                                for shndx in 0..fb.classes.len() {
                                    visit(shndx);
                                }
                            }
                        }
                        out
                    })
                    .collect();
                // One allocation, one memcpy per file: `flatten().collect()`
                // cannot know the total and regrows a megabyte-scale buffer
                // several times on a link this size.
                let total: usize = per_file.iter().map(|v| v.len()).sum();
                let mut contribs: Vec<Contrib> = Vec::with_capacity(total);
                for v in &per_file {
                    contribs.extend_from_slice(v);
                }
                apply_script_order(sc, &mut outsecs, contribs, opts, files, &link_order_inputs)?
            }
        };
        mark("script_plans");
        return Ok(BinCore {
            outsecs,
            placements,
            script_plans,
            merge_inputs,
            property_inputs,
            riscv_attribute_inputs,
            priority_inputs,
            link_order_inputs,
            stack_exec,
            has_eh_frame,
            prescanned,
        });
    }

    // --- The original serial walk: -r links, script links, and small links.
    let mut contribs: Vec<Contrib> = Vec::new();
    stack_exec = execstack.unwrap_or_else(|| {
        files.iter().any(|obj| {
            obj.sections.iter().any(|s| {
                s.sh_type == SHT_PROGBITS
                    && s.sh_flags & SHF_EXECINSTR != 0
                    && obj.section_name(s) == b".note.GNU-stack"
            })
        })
    });
    placements = Vec::with_capacity(files.len());
    let mut has_eh_frame = false;
    for (file_idx, obj) in files.iter().enumerate() {
        let file_placements = bald_input::arena_slice(
            obj.sections.len(),
            Placement {
                out_sec: DROPPED,
                offset: 0,
            },
        );
        let comdat_mask = discarded[file_idx].as_deref();
        // Under -r, members of surviving COMDAT groups must remain whole
        // sections so the re-emitted SHT_GROUP can reference them; bin them
        // into their own (unmerged) output sections.
        let mut group_member = vec![false; obj.sections.len()];
        if relocatable {
            for (gsec, _) in obj
                .sections
                .iter()
                .enumerate()
                .filter(|(_, shdr)| shdr.sh_type == SHT_GROUP)
            {
                let content = obj.group_content(gsec)?;
                if content.first().is_none_or(|&f| f & GRP_COMDAT == 0) {
                    continue;
                }
                let survives = !content[1..]
                    .iter()
                    .any(|&m| comdat_mask.is_some_and(|msk| msk[m as usize]));
                if survives {
                    for &m in &content[1..] {
                        if (m as usize) < group_member.len() {
                            group_member[m as usize] = true;
                        }
                    }
                }
            }
        }
        for (shndx, shdr) in obj.sections.iter().enumerate() {
            let comdat_dropped = comdat_mask.is_some_and(|m| m[shndx]);
            if name_irrelevant_type(shdr.sh_type) || comdat_dropped {
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            // Legacy -gz=zlib-gnu sections decompress at parse; their output
            // section carries the modern name (.zdebug_info → .debug_info),
            // since the contents are no longer in the ZLIB-header format.
            let in_name = match obj.section_name(shdr) {
                n if n.starts_with(b".zdebug_")
                    && obj
                        .decompressed
                        .is_some_and(|m| m.contains_key(&(shndx as u32))) =>
                {
                    let renamed = [b".debug_", &n[b".zdebug_".len()..]].concat();
                    Box::leak(renamed.into_boxed_slice()) as &'static [u8]
                }
                n => n,
            };
            if !is_placed(shdr, in_name, strip_debug)
                && !(relocatable
                    && (is_linker_ir_section(in_name)
                        || shdr.sh_flags & SHF_EXCLUDE != 0
                        // A `-r` output is an input to a later link, and
                        // that link is the one meant to deliver the message.
                        || in_name.starts_with(b".gnu.warning.")))
            {
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            // Where the script sends this section, asked once: the answer
            // is a walk over its input specs, and the walk below needs it
            // too. `/DISCARD/` outranks every special case in between — a
            // script that discards `.note.*` means the merged property note
            // as well.
            let script_place = script.and_then(|sc| sc.place(obj.name, in_name, shdr.sh_flags));
            if script_place == Some(bald_script::Place::Discard) {
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            // A section a script explicitly routed is placed where the
            // script put it, whole: the dedup machinery names output
            // sections for itself, deep inside a parallel scan that never
            // sees the script, and its fragments would land at the end of
            // the output section rather than between the specs that asked
            // for them — inside any symbols the script wrapped around them.
            // Everything the script did NOT name still deduplicates, which
            // is what keeps an `INSERT` script's ordinary `.rodata` from
            // growing by every duplicated string in the link.
            //
            // Gate on the SHF_MERGE flag before fetching the section bytes and
            // relocations: is_mergeable needs them, but only ~1% of sections
            // are mergeable, and `&&` short-circuits, so the other 99% skip the
            // section_bytes hashmap lookup and the relas_for slice build.
            if !relocatable
                && !matches!(script_place, Some(bald_script::Place::Into { .. }))
                && shdr.sh_flags & SHF_MERGE != 0
                && is_mergeable(
                    shdr,
                    obj.section_bytes(shndx)?,
                    !obj.relas_for(shndx)?.is_empty(),
                )
            {
                merge_inputs.push((file_idx as u32, shndx as u32));
                file_placements[shndx] = Placement {
                    out_sec: MERGE_SEC,
                    offset: 0,
                };
                continue;
            }
            // Program property notes are not concatenated: their properties
            // merge (AND for feature bits, OR for ISA sets) into one
            // synthetic note built below.
            if in_name == b".note.gnu.property" {
                property_inputs.push((file_idx as u32, shndx as u32));
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            if in_name == b".riscv.attributes" {
                riscv_attribute_inputs.push((file_idx as u32, shndx as u32));
                file_placements[shndx] = Placement {
                    out_sec: DROPPED,
                    offset: 0,
                };
                continue;
            }
            if !relocatable
                && (in_name == b".eh_frame"
                    || (in_name.starts_with(b".eh_frame") && in_name.get(9) == Some(&b'.')))
            {
                file_placements[shndx] = Placement {
                    out_sec: EH_FRAME_SEC,
                    offset: 0,
                };
                has_eh_frame = true;
                continue;
            }
            // A relocatable output is an input to a later link, and every
            // input section name it collapses is granularity that link can
            // never get back. GNU ld merges only exactly-equal names in -r,
            // so `.text.dead_alpha` stays its own section and a later
            // --gc-sections can still drop it; collapsing it into `.text`
            // fused the live and dead functions into one indivisible blob and
            // the final link kept all of them.
            let mut name = if relocatable {
                in_name
            } else {
                output_name_from(obj.name, in_name)
            };
            // A SECTIONS command decides where this section goes; only the
            // sections it never names fall back to the rule above.
            let mut rank = ORPHAN_RANK;
            if let Some(bald_script::Place::Into {
                name: into,
                rank: r,
                ..
            }) = script_place
            {
                name = into;
                rank = r;
            }
            let init_name = output_name_from(obj.name, in_name);
            if init_name == b".init_array" || init_name == b".fini_array" {
                // A relocatable output is an input to a later link, and the
                // number in `.init_array.00101` is that link's sort key.
                // Collapsing the suffix here spends it: the entries keep
                // their order among themselves and lose it against every
                // other object, so a two-stage build initializes in the
                // wrong order, still links, and still runs. GNU ld keeps
                // each priority section distinct in `-r` output for exactly
                // this reason. Only the final link may collapse them.
                if !relocatable && script.is_none() {
                    priority_inputs.push((file_idx as u32, shndx as u32));
                }
            }
            if shdr.sh_flags & SHF_LINK_ORDER != 0 {
                link_order_inputs.push((file_idx as u32, shndx as u32));
            }
            // Bare `--unique`: an orphan input section gets an output
            // section to itself. Under a SECTIONS command an orphan is what
            // the script did not name; without one it is what ld's built-in
            // script does not name, which is the same question asked of a
            // script nobody wrote down.
            // Lazily, because answering it means walking the default
            // script's name table and nothing else on the link needs the
            // answer: the flag is off in every ordinary one.
            let orphan = || {
                if script.is_some() {
                    script_place.is_none()
                } else {
                    !named_by_default_script(in_name)
                }
            };
            let idx = if group_member[shndx]
                || (opts.unique_orphans && orphan())
                || opts.unique.as_ref().is_some_and(|p| p.matches(in_name))
            {
                outsecs.add_unique(in_name, shdr.sh_flags, shdr.sh_type)
            } else {
                outsecs.get_sec(name, shdr.sh_flags, shdr.sh_type)
            };
            let osec = &mut outsecs[idx as usize];
            // Merge flags; a NOBITS output section becomes PROGBITS if any
            // contributor has file contents.
            osec.flags |= shdr.sh_flags & (SHF_WRITE | SHF_EXECINSTR);
            if relocatable {
                // Everything else a contributor declared travels too. Dropping
                // SHF_MERGE|SHF_STRINGS and the entsize left `.rodata.str1.8`
                // looking like plain data, so the final link could no longer
                // merge the strings a staged bundle had duplicated — 90 bytes
                // of `.rodata` where GNU ld's partial yielded 53, and no way
                // to recover it downstream.
                osec.flags |= shdr.sh_flags;
                osec.entsize = osec.entsize.max(shdr.sh_entsize);
            }
            if osec.sh_type == SHT_NOBITS && shdr.sh_type != SHT_NOBITS {
                osec.sh_type = shdr.sh_type;
            }
            let (sec_size, align) = obj.section_geometry(shndx);
            // riscv relaxation removes bytes from this section; its output is
            // that much shorter (zero for every non-relaxed section).
            let sec_size = sec_size - deletions.total(file_idx as u32, shndx as u32);
            if !align.is_power_of_two() {
                bail!(
                    "{}: section alignment {} is not a power of two",
                    obj.name,
                    align
                );
            }
            osec.align = osec.align.max(align);
            osec.size = align_up(osec.size, align);
            file_placements[shndx] = Placement {
                out_sec: idx,
                offset: osec.size,
            };
            let advance = if opts.incremental
                && incremental_pad_eligible(shdr.sh_type, shdr.sh_flags, name)
            {
                incremental_slot(sec_size)
            } else {
                sec_size
            };
            osec.size += advance;
            if script.is_some() {
                contribs.push(Contrib {
                    out_sec: idx,
                    rank,
                    name: in_name,
                    file: file_idx as u32,
                    shndx: shndx as u32,
                    align,
                    advance,
                });
            }
        }
        placements.push(file_placements);
    }
    // The walk laid every output section out in input order. Where a script
    // named the section, its input specs decide the order instead: replay
    // the section's body over the contributions it collected.
    let script_plans = match script {
        Some(sc) => apply_script_order(
            sc,
            &mut outsecs,
            contribs,
            opts,
            files,
            &link_order_inputs,
        )?,
        None => Vec::new(),
    };
    Ok(BinCore {
        outsecs,
        placements,
        script_plans,
        merge_inputs,
        property_inputs,
        riscv_attribute_inputs,
        priority_inputs,
        link_order_inputs,
        stack_exec,
        has_eh_frame,
        prescanned: None,
    })
}

/// Replay one script output section's body at the address it was given.
/// `. = ALIGN(n)` inside a body aligns an address, so the same body produces
/// different offsets at different addresses — which is why this is a
/// function of the address and not a fact binning could settle alone.
pub fn replay_script_section(
    plan: &ScriptSecPlan,
    sec_addr: u64,
    placements: &mut [&'static mut [Placement]],
    // `. = <expr>` needs the expression's value, and only layout knows what
    // the symbols in it are worth. Binning's provisional replay passes
    // nothing and leaves the counter where it was; the pass that has real
    // addresses answers, and the layout fixpoint settles the result.
    mut set_dot: Option<&mut dyn FnMut(u32, u64) -> Option<u64>>,
) -> ReplayOut {
    let mut out = ReplayOut::default();
    let mut rel = 0u64;
    let mut fill: Option<([u8; 8], u8)> = None;
    let pad = |from: u64, to: u64, fill: &Option<([u8; 8], u8)>, out: &mut ReplayOut| {
        if to <= from {
            return;
        }
        if let &Some((pattern, plen)) = fill {
            out.fills.push(ScriptWrite {
                out_sec: plan.out_sec,
                offset: from,
                len: to - from,
                pattern,
                plen,
            });
        }
    };
    for item in &plan.items {
        match *item {
            ScriptItem::Input {
                file,
                shndx,
                align,
                advance,
            } => {
                let a = plan.subalign.unwrap_or(align).max(1);
                let start = align_up(rel, a);
                pad(rel, start, &fill, &mut out);
                rel = start;
                placements[file as usize][shndx as usize].offset = rel;
                rel += advance;
            }
            // Against the ABSOLUTE address: the script asked for a boundary
            // in the image, not for one relative to wherever the section
            // happened to land.
            ScriptItem::Align(n) => {
                let n = n.max(1);
                let to = align_up(sec_addr + rel, n) - sec_addr;
                pad(rel, to, &fill, &mut out);
                rel = to;
            }
            ScriptItem::Advance(n) => {
                pad(rel, rel + n, &fill, &mut out);
                rel += n;
            }
            ScriptItem::SetDot { id } => {
                let Some(cb) = set_dot.as_deref_mut() else {
                    continue;
                };
                let Some(target) = cb(id, sec_addr + rel) else {
                    continue;
                };
                let to = target.saturating_sub(sec_addr);
                if to < rel {
                    out.moved_back = Some((id, sec_addr + rel, target));
                    continue;
                }
                pad(rel, to, &fill, &mut out);
                rel = to;
            }
            ScriptItem::Data { id, size } => {
                out.data.push((id, plan.out_sec, rel, size));
                rel += size as u64;
            }
            ScriptItem::Symbol { id } => {
                out.dots.push((id, plan.out_sec, rel));
                // Tell layout where it lands as we pass it, so a later
                // `. = <expr>` in the same body can read the symbol — the
                // kernel's `.data` sizes the init stack that way.
                if let Some(cb) = set_dot.as_deref_mut() {
                    cb(id, sec_addr + rel);
                }
            }
            ScriptItem::Fill { pattern, plen } => fill = Some((pattern, plen)),
            ScriptItem::Commons { align, size } => {
                let start = align_up(rel, align.max(1));
                pad(rel, start, &fill, &mut out);
                out.commons_base = Some(start);
                rel = start + size;
            }
        }
    }
    out.size = rel;
    out
}

/// Order the script-named output sections: every input section the first
/// `*(...)` spec matched, then the second's, and so on, with the body's
/// padding, data commands and symbol assignments between them. Ties inside
/// one spec keep input order — or sort by name, alignment or constructor
/// priority, as the spec asked.
/// One round of splitmix64: a mixing function good enough to shuffle with
/// and stateless, so each swap is a pure function of the seed and the index.
fn splitmix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn apply_script_order(
    sc: &bald_script::Sections,
    outsecs: &mut OutSecs,
    contribs: Vec<Contrib>,
    opts: &Options,
    files: &[FileRef],
    link_order_inputs: &[(u32, u32)],
) -> Result<Vec<ScriptSecPlan>> {
    use bald_script::SecCommand;
    let cenv = bald_script::ConstEnv {
        max_page_size: opts.page_size,
        common_page_size: PAGE_SIZE_DEFAULT,
    };
    let insert_mode = sc.insert().is_some();
    // Group the contributions by the spec that claimed them. Every spec is
    // one bucket and every output section one more for the sections no spec
    // named, so this is a counting sort over a few hundred buckets rather
    // than a comparison sort over every input section in the link — which on
    // a 27k-section link with ld's own script was the whole cost of binning.
    let nspecs = sc.spec_count();
    let mut orphan_slot = vec![usize::MAX; outsecs.len()];
    let mut nslots = 0usize;
    for c in &contribs {
        if c.rank == ORPHAN_RANK && orphan_slot[c.out_sec as usize] == usize::MAX {
            orphan_slot[c.out_sec as usize] = nslots;
            nslots += 1;
        }
    }
    let bucket = |c: &Contrib| -> usize {
        if c.rank == ORPHAN_RANK {
            nspecs + orphan_slot[c.out_sec as usize]
        } else {
            c.rank as usize
        }
    };
    let nbuckets = nspecs + nslots;
    let mut at = vec![0u32; nbuckets + 1];
    for c in &contribs {
        at[bucket(c) + 1] += 1;
    }
    for i in 0..nbuckets {
        at[i + 1] += at[i];
    }
    let ends = at.clone();
    let Some(&first) = contribs.first() else {
        return Ok(Vec::new());
    };
    let mut sorted = vec![first; contribs.len()];
    // Input order within a bucket: the walk visited files in command-line
    // order and sections in index order, and the scatter preserves it.
    for c in &contribs {
        let b = bucket(c);
        sorted[at[b] as usize] = *c;
        at[b] += 1;
    }
    // Only a spec that asked for an order pays for one.
    for rank in 0..nspecs {
        let kind = sc.sort_kind(rank as u32);
        if kind == bald_script::SortKind::None {
            continue;
        }
        let range = ends[rank] as usize..ends[rank + 1] as usize;
        sorted[range].sort_by(|a, b| {
            match kind {
                bald_script::SortKind::ByName => a.name.cmp(b.name),
                // Strictest alignment first, which is what packs the section.
                bald_script::SortKind::ByAlignment => b.align.cmp(&a.align),
                // `.init_array.5` runs before `.init_array.10`: the suffix is
                // a number, and comparing it as text is only right while the
                // compiler zero-pads it.
                bald_script::SortKind::ByInitPriority => {
                    init_priority_of(a.name).cmp(&init_priority_of(b.name))
                }
                bald_script::SortKind::None => std::cmp::Ordering::Equal,
            }
            .then_with(|| (a.file, a.shndx).cmp(&(b.file, b.shndx)))
        });
    }
    let contribs = sorted;
    // The range of `contribs` a spec owns, and the one an output section's
    // unnamed sections do.
    let spec_range = |rank: u32| ends[rank as usize] as usize..ends[rank as usize + 1] as usize;
    let orphan_range = |osec: u32| match orphan_slot.get(osec as usize) {
        Some(&slot) if slot != usize::MAX => {
            ends[nspecs + slot] as usize..ends[nspecs + slot + 1] as usize
        }
        _ => 0..0,
    };
    let mut plans: Vec<ScriptSecPlan> = Vec::new();
    for cmd in sc.commands.iter() {
        let bald_script::Command::Output(os) = cmd else {
            continue;
        };
        let writes_bytes = os.body.iter().any(|c| matches!(c, SecCommand::Data(_)));
        // A body that only moves the location counter reserves space: the
        // kernel's `.orc_lookup` is `{ orc_lookup = .; . += <expr>;
        // orc_lookup_end = .; }` and nothing else, and ld gives it a NOBITS
        // section of that size. Without one the two symbols come out equal
        // and the kernel's unwinder divides by the zero that leaves.
        let reserves = os
            .body
            .iter()
            .any(|c| matches!(c, SecCommand::Assign(a) if a.is_dot()));
        let idx = match outsecs.by_name.get(os.name_bytes).copied() {
            Some(i) => i,
            // A section whose body is nothing but data commands has no input
            // section to have created it, and still exists.
            None if writes_bytes => outsecs.get_sec(os.name_bytes, SHF_ALLOC, SHT_PROGBITS),
            None if reserves => {
                outsecs.get_sec(os.name_bytes, SHF_ALLOC | SHF_WRITE, SHT_NOBITS)
            }
            None => continue,
        };
        // `(NOLOAD)`: the section takes address space and no file space,
        // which in ELF is exactly SHT_NOBITS.
        if os.noload {
            outsecs[idx as usize].sh_type = SHT_NOBITS;
        }
        let subalign = match &os.subalign {
            Some(e) => Some(
                bald_script::eval(e, &cenv)
                    .map_err(|e| anyhow::anyhow!("{}: SUBALIGN: {e}", os.name))?,
            ),
            None => None,
        };
        let mut sec_align = outsecs[idx as usize].align;
        // `: ALIGN(n)` raises the output section's own alignment.
        for e in os.alignments() {
            if let Ok(a) = bald_script::eval(e, &cenv) {
                sec_align = sec_align.max(a.max(1));
            }
        }
        // Body commands plus everything its specs claimed: one allocation.
        let claimed: usize = os
            .body
            .iter()
            .map(|c| match c {
                SecCommand::Input(spec) => spec_range(spec.rank).len(),
                _ => 1,
            })
            .sum();
        let mut items: Vec<ScriptItem> = Vec::with_capacity(claimed + 1);
        if let Some(f) = &os.fill {
            items.push(fill_item(&f.bytes));
        }
        for c in &os.body {
            match c {
                SecCommand::Assign(a) if a.is_dot() => match a.dot_step(&cenv) {
                    Some(bald_script::DotStep::Align(n)) => {
                        items.push(ScriptItem::Align(n.max(1)));
                        // An INSERT script's sections are placed by the
                        // ordinary layout, which only knows the section's
                        // alignment; raising it is what makes the padding
                        // inside land where the script asked. A replacing
                        // script needs no such help — the replay sees the
                        // real address — and raising it there would move a
                        // section the script placed by hand.
                        if insert_mode {
                            sec_align = sec_align.max(n.max(1));
                        }
                    }
                    Some(bald_script::DotStep::Advance(n)) => items.push(ScriptItem::Advance(n)),
                    // Anything else: the script computed an address, and
                    // only layout can evaluate it (`. = untrain_thunk | (1 <<
                    // 21)` in the kernel's `.text`).
                    None => items.push(ScriptItem::SetDot { id: a.id }),
                },
                SecCommand::Assign(a) => items.push(ScriptItem::Symbol { id: a.id }),
                SecCommand::Data(d) => items.push(ScriptItem::Data {
                    id: d.id,
                    size: d.size,
                }),
                SecCommand::Fill(f) => items.push(fill_item(&f.bytes)),
                SecCommand::Input(spec) => {
                    for c in &contribs[spec_range(spec.rank)] {
                        sec_align = sec_align.max(subalign.unwrap_or(c.align).max(1));
                        items.push(ScriptItem::Input {
                            file: c.file,
                            shndx: c.shndx,
                            align: c.align,
                            advance: c.advance,
                        });
                    }
                }
            }
        }
        outsecs[idx as usize].align = sec_align;
        // Two descriptions of one name — `.eh_frame` under ONLY_IF_RO and
        // again under ONLY_IF_RW, as ld's own script writes it — fill one
        // output section, in the order they appear.
        match plans.iter_mut().find(|p| p.out_sec == idx) {
            Some(p) => p.items.append(&mut items),
            None => plans.push(ScriptSecPlan {
                out_sec: idx,
                subalign,
                items,
            }),
        }
    }
    // Sections the script never named that landed in one of its output
    // sections by their ordinary name go at the end of it — their own
    // bucket, so this is a range per plan rather than a scan of every
    // contribution against every plan.
    for plan in &mut plans {
        let osec_i = plan.out_sec;
        let subalign = plan.subalign;
        for c in &contribs[orphan_range(osec_i)] {
            plan.items.push(ScriptItem::Input {
                file: c.file,
                shndx: c.shndx,
                align: c.align,
                advance: c.advance,
            });
            let osec = &mut outsecs[osec_i as usize];
            osec.align = osec.align.max(subalign.unwrap_or(c.align).max(1));
        }
    }
    order_link_order_items(files, link_order_inputs, &mut plans);
    Ok(plans)
}

/// Put a script section's SHF_LINK_ORDER inputs in the order of the sections
/// they point at.
///
/// The script's wildcards collect in file order, which is usually already
/// the order of the text — but a `SORT_BY_NAME(.text.*)` in the same script
/// moves the functions and not the table that describes them, and then entry
/// i no longer belongs to function i. Only the link-order items move, and
/// only among the positions they already occupy, so anything the script
/// interleaved with them (a symbol assignment, a data command) stays where
/// the script put it.
fn order_link_order_items(
    files: &[FileRef],
    link_order_inputs: &[(u32, u32)],
    plans: &mut [ScriptSecPlan],
) {
    if link_order_inputs.is_empty() {
        return;
    }
    let marked: FxHashSet<(u32, u32)> = link_order_inputs.iter().copied().collect();
    // Where every input section sits in the plans: the target's position is
    // its place in this order, which is what SHF_LINK_ORDER is about.
    let mut pos: FxHashMap<(u32, u32), (usize, usize)> = FxHashMap::default();
    for (pi, plan) in plans.iter().enumerate() {
        for (ii, item) in plan.items.iter().enumerate() {
            if let ScriptItem::Input { file, shndx, .. } = item {
                pos.insert((*file, *shndx), (pi, ii));
            }
        }
    }
    for plan in plans {
        let slots: Vec<usize> = plan
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                matches!(item, ScriptItem::Input { file, shndx, .. } if marked.contains(&(*file, *shndx)))
            })
            .map(|(ii, _)| ii)
            .collect();
        if slots.len() < 2 {
            continue;
        }
        let mut moved: Vec<ScriptItem> =
            slots.iter().map(|&ii| plan.items[ii].clone()).collect();
        moved.sort_by_key(|item| {
            let ScriptItem::Input { file, shndx, .. } = item else {
                return ((usize::MAX, usize::MAX), 0, 0);
            };
            let obj = &files[*file as usize];
            let link = obj.sections[*shndx as usize].sh_link;
            (
                pos.get(&(*file, link)).copied().unwrap_or((usize::MAX, usize::MAX)),
                *file,
                *shndx,
            )
        });
        for (&ii, item) in slots.iter().zip(moved) {
            plan.items[ii] = item;
        }
    }
}

fn fill_item(bytes: &[u8]) -> ScriptItem {
    let mut pattern = [0u8; 8];
    let plen = bytes.len().min(8);
    pattern[..plen].copy_from_slice(&bytes[..plen]);
    ScriptItem::Fill {
        pattern,
        plen: plen as u8,
    }
}

/// The page size every target's COMMONPAGESIZE reports.
const PAGE_SIZE_DEFAULT: u64 = 0x1000;

/// The serial tail of binning, callable concurrently with the relocation
/// scan (see BinCore).
pub fn bin_finish(
    files: &[FileRef],
    resolution: &Resolution,
    opts: &Options,
    deletions: &Deletions,
    core: BinCore,
    merge_roots: Option<&[MergeRoot]>,
) -> Result<Bin> {
    let BinCore {
        outsecs,
        placements,
        script_plans,
        merge_inputs,
        property_inputs,
        riscv_attribute_inputs,
        priority_inputs,
        link_order_inputs,
        stack_exec,
        has_eh_frame,
        prescanned,
    } = core;
    finish_bin(
        files,
        resolution,
        opts,
        deletions,
        outsecs,
        placements,
        script_plans,
        merge_inputs,
        property_inputs,
        riscv_attribute_inputs,
        priority_inputs,
        link_order_inputs,
        stack_exec,
        has_eh_frame,
        prescanned,
        merge_roots,
    )
}

/// The shared tail of binning: init/fini priority ordering, SHF_MERGE dedup,
/// common allocation, property-note merging and the build-id reservation.
fn mark_merge_fragment(frags: &[MergeFrag], live: &mut [bool], in_off: u64) -> bool {
    let i = frags.partition_point(|f| f.in_off as u64 <= in_off);
    let Some(i) = i.checked_sub(1) else {
        return false;
    };
    let f = frags[i];
    if in_off - f.in_off as u64 >= f.len as u64 {
        return false;
    }
    live[i] = true;
    true
}

/// Remove unreferenced fragments from allocated SHF_MERGE sections after
/// ordinary section GC has settled. Mergeable sections carry no relocations
/// (the classifier deliberately sends those through the ordinary copy path),
/// so their liveness graph has no outgoing edges: surviving relocation sites
/// and symbols are the complete root set.
fn gc_merge_fragments<const SHARDS: usize, const OFFSETS: usize>(
    pd: &mut PreDedupN<OFFSETS>,
    files: &[FileRef],
    resolution: &Resolution,
    placements: &[&'static mut [Placement]],
    merge_inputs: &[(u32, u32)],
    opts: &Options,
    merge_roots: Option<&[MergeRoot]>,
) -> Result<Option<Vec<bool>>> {
    debug_assert_eq!(OFFSETS, SHARDS + 1);
    let mut merge_index: Vec<Vec<u32>> = files
        .iter()
        .map(|obj| vec![u32::MAX; obj.sections.len()])
        .collect();
    for (si, &(fi, shndx)) in merge_inputs.iter().enumerate() {
        merge_index[fi as usize][shndx as usize] = si as u32;
    }
    let mut live: Vec<Vec<bool>> = pd
        .scanned
        .iter()
        .map(|(scan, _)| vec![false; scan.len()])
        .collect();
    // A canonical output name is wholly live only when every input section
    // contributing to it is retained as a unit. Such a group cannot lose a
    // deduplicated fragment, so it can stay out of the hash/remap passes
    // below. Keep this proof per output name rather than per input section:
    // deduplication may make a fragment in one section share an owner with a
    // different section carrying the same canonical name.
    let mut wholly_live_names = vec![true; pd.names.len()];

    // Non-allocated merge sections are debug/string-table material, not part
    // of the section-GC graph. Retain them exactly as before. Explicit KEEP
    // and SHF_GNU_RETAIN likewise mean the whole input section, not merely
    // the fragments for which an ordinary relocation happens to survive.
    const SHF_GNU_RETAIN: u64 = 1 << 21;
    for (si, &(fi, shndx)) in merge_inputs.iter().enumerate() {
        let obj = files[fi as usize];
        let shdr = &obj.sections[shndx as usize];
        let keep = opts.script.is_some_and(|script| {
            matches!(
                script.place(obj.name, obj.section_name(shdr), shdr.sh_flags),
                Some(bald_script::Place::Into { keep: true, .. })
            )
        });
        let whole = shdr.sh_flags & SHF_ALLOC == 0
            || shdr.sh_flags & SHF_GNU_RETAIN != 0
            || keep;
        wholly_live_names[pd.sec_ni[si] as usize] &= whole;
        if whole {
            live[si].fill(true);
        }
    }

    // A named symbol retained in the static/dynamic symbol tables must still
    // denote bytes. Compiler-private .L names are omitted from the output and
    // become live through their relocation sites instead.
    for (fi, obj) in files.iter().enumerate() {
        for (sym_idx, sym) in obj.symbols.iter().enumerate() {
            if sym.sym_type() == STT_SECTION || sym.is_undef() || sym.is_abs() {
                continue;
            }
            let Some(shndx) = obj.sym_real_shndx(sym_idx) else {
                continue;
            };
            let si = merge_index[fi][shndx as usize];
            if si == u32::MAX {
                continue;
            }
            // A name is relevant only after the symbol has proved to belong
            // to one of the few merge inputs. Decoding every ordinary symbol
            // here made fragment GC rescan the complete symbol-name corpus.
            let name = obj.sym_name(sym);
            if sym.binding() == STB_LOCAL && (name.is_empty() || name.starts_with(b".L")) {
                continue;
            }
            let rep = pd.representatives[si as usize] as usize;
            let frags = pd.frag_tables[rep]
                .as_deref()
                .expect("merge representative has fragments");
            mark_merge_fragment(frags, &mut live[si as usize], sym.st_value);
        }
    }
    // Relocations in discarded allocated sections do not keep their target;
    // every other allocated site does. Section GC has already streamed these
    // relocations into a compact root list; consume that list when available
    // instead of resolving and reparsing the whole link here. The GC
    // precompute carries `.eh_frame` roots alongside its FDE skeleton too, so
    // the raw scan remains only as a fallback for callers without a precompute.
    let mut mark_root =
        |source_obj: &ObjectFile, target_file: u32, target_sec: u32, in_off: i128| {
            if !(0..=u64::MAX as i128).contains(&in_off) {
                return Ok(());
            }
            let si = merge_index[target_file as usize][target_sec as usize];
            if si == u32::MAX || wholly_live_names[pd.sec_ni[si as usize] as usize] {
                return Ok(());
            }
            let rep = pd.representatives[si as usize] as usize;
            let frags = pd.frag_tables[rep]
                .as_deref()
                .expect("merge representative has fragments");
            if !mark_merge_fragment(frags, &mut live[si as usize], in_off as u64) {
                let target_obj = files[target_file as usize];
                bail!(
                    "{}: live relocation references offset {:#x} outside merge section {}",
                    source_obj.name,
                    in_off,
                    String::from_utf8_lossy(
                        target_obj.section_name(&target_obj.sections[target_sec as usize])
                    )
                );
            }
            Ok(())
        };
    if let Some(roots) = merge_roots {
        for root in roots {
            let source_obj = files[root.file as usize];
            let source = root.source_section as usize;
            let Some(placement) = placements[root.file as usize].get(source) else {
                continue;
            };
            if placement.out_sec == DROPPED
                || source_obj.sections[source].sh_flags & SHF_ALLOC == 0
            {
                continue;
            }
            mark_root(
                source_obj,
                root.file,
                root.target_section,
                root.offset as i128,
            )?;
        }
    }
    let mut scan_source = |fi: usize, obj: &ObjectFile, source: usize| -> Result<()> {
        for rela in obj.relas_for(source)? {
            let input_sym = rela.sym() as usize;
            let target = if input_sym < obj.first_global {
                Some((fi as u32, input_sym as u32))
            } else {
                let Some(&gidx) = resolution.file_globals[fi].get(input_sym - obj.first_global)
                else {
                    continue;
                };
                match resolution.globals[gidx as usize].def {
                    Definition::Section(r) => Some((r.file, r.sym)),
                    _ => None,
                }
            };
            let Some((target_file, target_sym)) = target else {
                continue;
            };
            let target_obj = files[target_file as usize];
            let Some(sym) = target_obj.symbols.get(target_sym as usize) else {
                continue;
            };
            let Some(target_sec) = target_obj.sym_real_shndx(target_sym as usize) else {
                continue;
            };
            if merge_index[target_file as usize][target_sec as usize] == u32::MAX {
                continue;
            }
            // Only a section-symbol relocation uses its addend to select the
            // merge fragment. A named symbol's value was already mapped as a
            // unit; PC-relative encoding biases such as -4 must not move
            // liveness to the preceding string.
            let in_off = if sym.sym_type() == STT_SECTION {
                sym.st_value as i128 + rela.r_addend as i128
            } else {
                sym.st_value as i128
            };
            mark_root(obj, target_file, target_sec, in_off)?;
        }
        Ok(())
    };
    if merge_roots.is_none() {
        for (fi, obj) in files.iter().enumerate() {
            for (source, placement) in placements[fi].iter().enumerate() {
                if placement.out_sec == DROPPED
                    || obj.sections[source].sh_flags & SHF_ALLOC == 0
                {
                    continue;
                }
                scan_source(fi, obj, source)?;
            }
        }
    }

    // Convert occurrence liveness to deduplicated-fragment liveness. The key
    // is (canonical output name, content shard, old shard-local offset): one
    // live duplicate therefore keeps its single shared output copy.
    let mut live_unique: FxHashSet<(u32, u32, u32)> = FxHashSet::default();
    for (si, &(scan, offsets)) in pd.scanned.iter().enumerate() {
        if wholly_live_names[pd.sec_ni[si] as usize] {
            continue;
        }
        let rep = pd.representatives[si] as usize;
        let frags = pd.frag_tables[rep]
            .as_deref()
            .expect("merge representative has fragments");
        for sh in 0..SHARDS {
            for e in &scan[offsets[sh] as usize..offsets[sh + 1] as usize] {
                if live[si][e.fi as usize] {
                    live_unique.insert((pd.sec_ni[si], sh as u32, frags[e.fi as usize].out_off));
                }
            }
        }
    }

    let mut owners = 0usize;
    let mut kept = 0usize;
    for (si, &(scan, offsets)) in pd.scanned.iter().enumerate() {
        if pd.representatives[si] as usize != si {
            continue;
        }
        let ni = pd.sec_ni[si] as usize;
        if wholly_live_names[ni] {
            continue;
        }
        let frags = pd.frag_tables[si]
            .as_deref()
            .expect("merge representative has fragments");
        for sh in 0..SHARDS {
            for e in &scan[offsets[sh] as usize..offsets[sh + 1] as usize] {
                let f = frags[e.fi as usize];
                if f.owned {
                    owners += 1;
                    kept += live_unique.contains(&(ni as u32, sh as u32, f.out_off)) as usize;
                }
            }
        }
    }
    if kept == owners {
        return Ok(None);
    }

    // Reassign compact shard-local offsets in the original owner order, then
    // rewrite every duplicate's map through the same table.
    let mut remap: FxHashMap<(u32, u32, u32), u32> = FxHashMap::default();
    let mut new_sizes: Vec<Vec<u64>> = pd.shards.iter().map(|s| s.sizes.clone()).collect();
    for sizes in &mut new_sizes {
        for (ni, size) in sizes.iter_mut().enumerate() {
            if !wholly_live_names[ni] {
                *size = 0;
            }
        }
    }
    for (si, &(scan, offsets)) in pd.scanned.iter().enumerate() {
        if pd.representatives[si] as usize != si {
            continue;
        }
        let ni = pd.sec_ni[si];
        if wholly_live_names[ni as usize] {
            continue;
        }
        let align = files[merge_inputs[si].0 as usize].sections[merge_inputs[si].1 as usize]
            .sh_addralign
            .max(1);
        let frags = pd.frag_tables[si]
            .as_deref()
            .expect("merge representative has fragments");
        for sh in 0..SHARDS {
            for e in &scan[offsets[sh] as usize..offsets[sh + 1] as usize] {
                let f = frags[e.fi as usize];
                let key = (ni, sh as u32, f.out_off);
                if !f.owned || !live_unique.contains(&key) {
                    continue;
                }
                let local = &mut new_sizes[sh][ni as usize];
                let new = align_up(*local, align);
                *local = new + f.len as u64;
                remap.insert(key, new as u32);
            }
        }
    }
    for (si, &(scan, offsets)) in pd.scanned.iter().enumerate() {
        if pd.representatives[si] as usize != si {
            continue;
        }
        let ni = pd.sec_ni[si];
        if wholly_live_names[ni as usize] {
            continue;
        }
        let frags = pd.frag_tables[si]
            .as_deref_mut()
            .expect("merge representative has fragments");
        for sh in 0..SHARDS {
            for e in &scan[offsets[sh] as usize..offsets[sh + 1] as usize] {
                let f = &mut frags[e.fi as usize];
                match remap.get(&(ni, sh as u32, f.out_off)) {
                    Some(&new) => f.out_off = new,
                    None => {
                        f.out_off = 0;
                        f.owned = false;
                    }
                }
            }
        }
    }
    for (sh, sizes) in new_sizes.into_iter().enumerate() {
        pd.shards[sh].sizes = sizes;
        // Coalesced runs for a compacted name cannot be filtered safely, but
        // wholly-live names were not touched above and their original streams
        // remain exact. Keep those large debug-string streams and clear only
        // the names the finalizer must rebuild from the compact fragment maps.
        if let Some(writes) = pd.shards[sh].writes.as_mut() {
            for (ni, writes) in writes.iter_mut().enumerate() {
                if !wholly_live_names[ni] {
                    writes.clear();
                }
            }
        }
    }
    for whole in &mut wholly_live_names {
        *whole = !*whole;
    }
    Ok(Some(wholly_live_names))
}

#[derive(Clone, Copy)]
struct MergeDedupContext<'a, 'opts> {
    files: &'a [FileRef],
    resolution: &'a Resolution,
    options: &'a Options<'opts>,
    merge_inputs: &'a [(u32, u32)],
    merge_roots: Option<&'a [MergeRoot]>,
}

fn finish_merge_dedup<const SHARDS: usize, const OFFSETS: usize>(
    mut pd: PreDedupN<OFFSETS>,
    context: MergeDedupContext<'_, '_>,
    outsecs: &mut OutSecs,
    placements: &mut Vec<&'static mut [Placement]>,
    merge: &mut Vec<FragMap>,
    fmark: &mut impl FnMut(&str),
) -> Result<(bool, Vec<MergeWriteGroup>)> {
    let MergeDedupContext {
        files,
        resolution,
        options: opts,
        merge_inputs,
        merge_roots,
    } = context;
    debug_assert_eq!(OFFSETS, SHARDS + 1);
    let filtered_names = if opts.gc_sections {
        gc_merge_fragments::<SHARDS, OFFSETS>(
            &mut pd,
            files,
            resolution,
            placements,
            merge_inputs,
            opts,
            merge_roots,
        )?
    } else {
        None
    };
    let PreDedupN {
        scanned,
        names,
        name_meta,
        name_align,
        sec_ni,
        representatives,
        mut frag_tables,
        shards,
        many_merge_frags,
        compact_merge_radix,
    } = pd;

    // Intern the canonical output names in first-occurrence (command-line)
    // order — the same get_sec sequence the old per-input loop made.
    let mut osec_of: Vec<u32> = Vec::with_capacity(names.len());
    for (ni, &nm) in names.iter().enumerate() {
        let (fl, ty) = name_meta[ni];
        let idx = outsecs.get_sec(nm, fl, ty);
        outsecs[idx as usize].align = outsecs[idx as usize].align.max(name_align[ni]);
        osec_of.push(idx);
    }
    let sec_out: Vec<u32> = sec_ni.iter().map(|&ni| osec_of[ni as usize]).collect();
    let noutsec = outsecs.len();
    fmark("merge_2a");

    // Lay the shard regions end to end within each output section. Keeping
    // this array monomorphized is important: the previous adaptive design's
    // per-section allocation erased the large-link parallel win.
    let mut ni_of_osec: Vec<u32> = vec![u32::MAX; noutsec];
    for (ni, &os) in osec_of.iter().enumerate() {
        ni_of_osec[os as usize] = ni as u32;
    }
    let mut shard_base = vec![[0u64; SHARDS]; noutsec];
    for osec_i in 0..noutsec {
        let ni = ni_of_osec[osec_i];
        if ni == u32::MAX {
            continue;
        }
        for (sh, shard) in shards.iter().enumerate() {
            if shard.sizes[ni as usize] > 0 {
                let osec = &mut outsecs[osec_i];
                let base = align_up(osec.size, osec.align);
                shard_base[osec_i][sh] = base;
                osec.size = base + shard.sizes[ni as usize];
            }
        }
    }

    // The dedup workers appended owners exactly as they assigned offsets.
    // Preserve those per-(shard, output-section) streams for the writer: it
    // can then copy consecutive output ranges instead of walking every input
    // fragment again and faulting output pages in hash-scattered order.
    let mut merge_writes = Vec::new();
    for (sh, shard) in shards.into_iter().enumerate() {
        let Some(by_name) = shard.writes else {
            continue;
        };
        for (ni, mut writes) in by_name.into_iter().enumerate() {
            if writes.is_empty() {
                continue;
            }
            let outsec = osec_of[ni];
            let base = shard_base[outsec as usize][sh] as u32;
            for write in &mut writes {
                write.out_off += base;
            }
            merge_writes.push(MergeWriteGroup { outsec, writes });
        }
    }

    // Rebase each fragment's shard-local offset, then record the per-section
    // maps. Fresh and cached scans both prove `fi` is a permutation.
    frag_tables
        .par_iter_mut()
        .enumerate()
        .for_each(|(si, frags)| {
            let Some(frags) = frags.as_mut() else {
                return;
            };
            let osec = sec_out[si] as usize;
            let (scan, offsets) = scanned[si];
            for sh in 0..SHARDS {
                let base = shard_base[osec][sh] as u32;
                for e in &scan[offsets[sh] as usize..offsets[sh + 1] as usize] {
                    let fi = e.fi as usize;
                    debug_assert!(fi < frags.len());
                    // SAFETY: scan construction/cache validation proves the
                    // index is in range and each index occurs exactly once.
                    unsafe {
                        frags.get_unchecked_mut(fi).out_off += base;
                    }
                }
            }
        });

    // GC compaction invalidates the deduplicator's possibly-coalesced stream
    // only for the names it remapped. Rebuild those from their compact owner
    // maps; wholly-live streams already entered `merge_writes` above, and the
    // small-link writer walks fragment maps directly.
    if let Some(filtered_names) = filtered_names.filter(|_| many_merge_frags) {
        for sh in 0..SHARDS {
            for (ni, &outsec) in osec_of.iter().enumerate() {
                if !filtered_names[ni] {
                    continue;
                }
                let mut writes: Vec<MergeWrite> = Vec::new();
                for (si, &(file_idx, shndx)) in merge_inputs.iter().enumerate() {
                    if representatives[si] as usize != si || sec_ni[si] as usize != ni {
                        continue;
                    }
                    let Some(frags) = frag_tables[si].as_deref() else {
                        continue;
                    };
                    let (scan, offsets) = scanned[si];
                    let data = files[file_idx as usize].section_bytes(shndx as usize)?;
                    let first_write = writes.len();
                    for e in &scan[offsets[sh] as usize..offsets[sh + 1] as usize] {
                        let f = frags[e.fi as usize];
                        if !f.owned {
                            continue;
                        }
                        let write = MergeWrite::new(
                            data[f.in_off as usize..].as_ptr(),
                            f.out_off,
                            f.len,
                        );
                        let coalesced = writes.len() > first_write
                            && writes.last_mut().is_some_and(|last| {
                                // SAFETY: records since first_write point into
                                // this one validated input section.
                                unsafe { last.try_coalesce(write) }
                            });
                        if !coalesced {
                            writes.push(write);
                        }
                    }
                }
                if !writes.is_empty() {
                    merge_writes.push(MergeWriteGroup { outsec, writes });
                }
            }
        }
    }
    let frag_tables: Vec<Option<&'static [MergeFrag]>> = frag_tables
        .into_iter()
        .map(|frags| frags.map(|frags| &*frags))
        .collect();
    for (si, &rep) in representatives.iter().enumerate() {
        let (file_idx, shndx) = merge_inputs[si];
        placements[file_idx as usize][shndx as usize].offset = merge.len() as u64;
        let frags = frag_tables[rep as usize].expect("representative fragment table");
        merge.push(if rep as usize == si {
            FragMap::new(sec_out[si], frags, compact_merge_radix)
        } else {
            debug_assert_eq!(sec_out[si], sec_out[rep as usize]);
            FragMap::alias(sec_out[si], frags, compact_merge_radix)
        });
    }
    fmark("merge_2cd");
    Ok((many_merge_frags, merge_writes))
}

#[allow(clippy::too_many_arguments)]
fn finish_bin(
    files: &[FileRef],
    resolution: &Resolution,
    opts: &Options,
    deletions: &Deletions,
    mut outsecs: OutSecs,
    mut placements: Vec<&'static mut [Placement]>,
    mut script_plans: Vec<ScriptSecPlan>,
    merge_inputs: Vec<(u32, u32)>,
    property_inputs: Vec<(u32, u32)>,
    riscv_attribute_inputs: Vec<(u32, u32)>,
    priority_inputs: Vec<(u32, u32)>,
    link_order_inputs: Vec<(u32, u32)>,
    stack_exec: bool,
    has_eh_frame: bool,
    prescanned: Option<PreDedup>,
    merge_roots: Option<&[MergeRoot]>,
) -> Result<Bin> {
    let relocatable = opts.relocatable;
    let build_id = opts.build_id.clone();
    let fdbg = std::env::var_os("BALD_BIN_STATS").is_some();
    let mut ft0 = std::time::Instant::now();
    let mut fmark = |what: &str| {
        if fdbg {
            let now = std::time::Instant::now();
            eprintln!("fin.{what}: {:.3} ms", (now - ft0).as_secs_f64() * 1e3);
            ft0 = now;
        }
    };

    // Constructor/destructor priority (GNU ld's SORT_BY_INIT_PRIORITY). Input
    // sections `.init_array.<N>` / `.fini_array.<N>` must be laid out by their
    // numeric suffix ascending, with the unsuffixed `.init_array`/`.fini_array`
    // (default priority) last. The main loop concatenated them in input order;
    // re-sort those two output sections here so a constructor(101) in a later
    // object still runs before a constructor(200) in an earlier one.
    // At most two output sections are priority-sorted, and most links have
    // neither. Classification records their few contributors while it already
    // has each input name hot; do not rediscover them here by walking all 245k
    // placements in a mold self-link.
    // Not in a relocatable link: there the priority sections keep their own
    // names for the final link to sort, so nothing was recorded here — and
    // this pass ends by ASSIGNING the section size from what it recorded, so
    // running it with an empty contribution list zeroed a `.init_array` whose
    // relocations were still emitted, and the runtime called a destructor
    // where a constructor belonged.
    let targets: Vec<u32> = (0..outsecs.len() as u32)
        .filter(|&i| {
            let n = outsecs[i as usize].name;
            // Under a script, `KEEP(*(SORT_BY_NAME(.init_array.*)))` — or its
            // absence — is the answer; this implicit sort would fight it and
            // would resize the section from a contributor list the script's
            // own routing never filled.
            !relocatable && opts.script.is_none() && (n == b".init_array" || n == b".fini_array")
        })
        .collect();
    if !targets.is_empty() {
        // There is at most one `.init_array` and one `.fini_array` output
        // section (get_sec interns by name), so the per-placement test is two
        // scalar compares held in registers. A `targets.iter().position()`
        // here cost +0.7% instructions on the mold self-link — more than the
        // second scan it removed — because the iterator and its bounds check
        // run 245k times while the compare it replaced was one instruction.
        let mut per_target: Vec<Vec<(u32, u32, u32)>> = vec![Vec::new(); targets.len()];
        // With one target both slots hold it: an unused slot must NOT be
        // u32::MAX, which is the DROPPED sentinel a placement can legitimately
        // carry — that collision indexed outsecs[u32::MAX] and panicked on
        // every link with exactly one of the two arrays.
        let t0 = targets[0];
        let t1 = targets.get(1).copied().unwrap_or(t0);
        debug_assert!(
            targets.len() <= 2,
            "priority-sorted output sections: {}",
            targets.len()
        );
        for &(fi, shndx) in &priority_inputs {
            let os = placements[fi as usize][shndx as usize].out_sec;
            if os != t0 && os != t1 {
                continue;
            }
            let t = if os == t0 { 0 } else { 1 };
            let obj = &files[fi as usize];
            let inm = obj.section_name(&obj.sections[shndx as usize]);
            let oname = outsecs[os as usize].name;
            per_target[t].push((fi, shndx, init_priority(inm, oname)));
        }
        for (t, &out_idx) in targets.iter().enumerate() {
            let mut contribs = std::mem::take(&mut per_target[t]);
            // Stable by construction: ties (same priority) keep command-line /
            // section order via the (prio, file, shndx) key.
            contribs.sort_by_key(|&(fi, shndx, prio)| (prio, fi, shndx));
            let mut size = 0u64;
            for &(fi, shndx, _) in &contribs {
                let (sec_size, a) = files[fi as usize].section_geometry(shndx as usize);
                let sec_size = sec_size - deletions.total(fi, shndx);
                size = align_up(size, a);
                placements[fi as usize][shndx as usize].offset = size;
                size += sec_size;
            }
            outsecs[out_idx as usize].size = size;
        }
    }

    // --- `--symbol-ordering-file`: the sections defining the named symbols
    // go first in their output section, in the order the file lists them.
    // That is how a profile-driven build puts the hot functions next to each
    // other; everything else keeps the order it had, behind them. A link
    // without the flag tests one `is_empty` and moves on.
    if !opts.symbol_order.is_empty() && !relocatable && opts.script.is_none() {
        // Symbol -> the section that defines it, in the file's order.
        let mut wanted: Vec<(u32, u32)> = Vec::with_capacity(opts.symbol_order.len());
        let mut missing = 0usize;
        for name in &opts.symbol_order {
            let placed = resolution.lookup(name).and_then(|g| match g.def {
                bald_resolve::Definition::Section(r) => {
                    let shndx = files[r.file as usize].sym_real_shndx(r.sym as usize)?;
                    Some((r.file, shndx))
                }
                _ => None,
            });
            match placed {
                Some(p) if !wanted.contains(&p) => wanted.push(p),
                Some(_) => {}
                None => {
                    missing += 1;
                    if opts.warn_symbol_ordering {
                        bald_args::warn(format_args!(
                            "symbol ordering file: no section defines `{}`",
                            String::from_utf8_lossy(name)
                        ));
                    }
                }
            }
        }
        let _ = missing;
        place_first(&wanted, files, deletions, &mut placements[..], &mut outsecs.secs);
    }

    // --- Call-graph ordering. The objects of a profiled build carry the
    // measured call counts in `.llvm.call-graph-profile`; a build without a
    // profile can supply the same graph as text. Either way the hot chains
    // are clustered and placed first, by the same pass the symbol ordering
    // file uses.
    let any_profile = opts.call_graph_profile_sort && files.iter().any(|f| f.has_cg_profile);
    if (any_profile || !opts.call_graph_order.is_empty())
        && !relocatable
        && opts.script.is_none()
    {
        let edges = collect_call_graph(files, resolution, opts, &placements);
        if !edges.is_empty() {
            // Compact node space: the graph names a few thousand sections
            // out of a link's hundreds of thousands.
            let mut index: FxHashMap<(u32, u32), u32> = FxHashMap::default();
            let mut nodes: Vec<(u32, u32)> = Vec::new();
            let mut sizes: Vec<u64> = Vec::new();
            let mut node_of = |sec: (u32, u32), index: &mut FxHashMap<(u32, u32), u32>| -> u32 {
                *index.entry(sec).or_insert_with(|| {
                    nodes.push(sec);
                    let (size, _) = files[sec.0 as usize].section_geometry(sec.1 as usize);
                    sizes.push(size);
                    (nodes.len() - 1) as u32
                })
            };
            let mut graph: Vec<cgsort::Edge> = Vec::with_capacity(edges.len());
            for (from, to, weight) in &edges {
                let from = node_of(*from, &mut index);
                let to = node_of(*to, &mut index);
                graph.push(cgsort::Edge {
                    from,
                    to,
                    weight: *weight,
                });
            }
            let order: Vec<(u32, u32)> = cgsort::sort(&sizes, &graph)
                .into_iter()
                .map(|n| nodes[n as usize])
                .collect();
            if let Some(path) = &opts.print_symbol_order {
                write_symbol_order(path, &order, files, resolution)?;
            }
            place_first(&order, files, deletions, &mut placements[..], &mut outsecs.secs);
        }
    }

    // --- `--reverse-sections` / `--shuffle-sections`: deliberately disturb
    // the order of input sections inside their output section, which is how
    // a build finds code that depends on an order nothing promised. Runs
    // before the link-order pass, whose sections have an order that IS
    // promised and is re-derived after this; the constructor arrays are left
    // alone for the same reason — their order is a contract, not an
    // accident.
    if opts.section_order != bald_args::SectionOrder::Input && !relocatable {
        if opts.script.is_some() {
            bald_args::warn(format_args!(
                "--reverse-sections/--shuffle-sections: the script's order governs, leaving it alone"
            ));
        } else {
            // Sections whose order is a contract, not an accident: the
            // constructor arrays, the unwind table, and — the one that turns
            // a shuffle into a crash rather than a finding — `.init` and
            // `.fini`, which are not lists but a single function split across
            // the crt files, prologue in one and epilogue in another.
            let fixed = |name: &[u8]| {
                matches!(
                    name,
                    b".init_array"
                        | b".fini_array"
                        | b".preinit_array"
                        | b".eh_frame"
                        | b".init"
                        | b".fini"
                )
            };
            let mut members: FxHashMap<u32, Vec<(u64, u32, u32)>> = FxHashMap::default();
            for (fi, file) in placements.iter().enumerate() {
                for (shndx, p) in file.iter().enumerate() {
                    if p.out_sec < MERGE_SEC && !fixed(outsecs[p.out_sec as usize].name) {
                        members
                            .entry(p.out_sec)
                            .or_default()
                            .push((p.offset, fi as u32, shndx as u32));
                    }
                }
            }
            let mut secs: Vec<u32> = members.keys().copied().collect();
            secs.sort_unstable();
            for out_idx in secs {
                let mut list = members.remove(&out_idx).unwrap();
                list.sort_unstable();
                match opts.section_order {
                    bald_args::SectionOrder::Reverse => list.reverse(),
                    // A seeded shuffle: the same seed gives the same link, so
                    // a program that misbehaves under one can be relinked
                    // exactly. splitmix64 over (seed, section, position) —
                    // no state to thread, and deterministic per element.
                    bald_args::SectionOrder::Shuffle(seed) => {
                        let n = list.len();
                        for i in (1..n).rev() {
                            let j = (splitmix64(
                                seed ^ ((out_idx as u64) << 32) ^ (i as u64).wrapping_mul(0x9E37),
                            ) % (i as u64 + 1)) as usize;
                            list.swap(i, j);
                        }
                    }
                    bald_args::SectionOrder::Input => {}
                }
                let mut size = 0u64;
                for &(_, fi, shndx) in &list {
                    let (sec_size, a) = files[fi as usize].section_geometry(shndx as usize);
                    let sec_size = sec_size - deletions.total(fi, shndx);
                    size = align_up(size, a);
                    placements[fi as usize][shndx as usize].offset = size;
                    size += sec_size;
                }
                outsecs[out_idx as usize].size = size;
            }
        }
    }

    // --- SHF_LINK_ORDER: the flag says this section's place in the output
    // must follow the place of the section its sh_link names. That is how
    // `-fpatchable-function-entry` keeps its table parallel to the functions
    // it describes: entry i of the table belongs to function i of the text,
    // and a consumer walks them together. bald's natural order — by file,
    // then by section index — already agrees with the text in a plain link,
    // but ICF, a script's SORT_BY_*, or anything else that moves text apart
    // would break the correspondence silently, so the order is made explicit
    // here. Every link without such a section skips the whole pass.
    let mut link_order_targets: Vec<(u32, u32)> = Vec::new();
    if !link_order_inputs.is_empty() && !relocatable {
        let mut by_out: FxHashMap<u32, Vec<(u32, u32)>> = FxHashMap::default();
        for &(fi, shndx) in &link_order_inputs {
            let p = &placements[fi as usize][shndx as usize];
            if p.out_sec >= MERGE_SEC {
                continue; // dropped, or folded into another section
            }
            by_out.entry(p.out_sec).or_default().push((fi, shndx));
        }
        // How many sections landed in each of those output sections in
        // total: reordering is only safe if the link-order inputs are all of
        // them, which is how a compiler emits these but not something to
        // assume. One pass over the placements, and only for a link that has
        // such a section at all.
        let mut total: FxHashMap<u32, usize> = by_out.keys().map(|&k| (k, 0usize)).collect();
        for file in placements.iter() {
            for p in file.iter() {
                if let Some(n) = total.get_mut(&p.out_sec) {
                    *n += 1;
                }
            }
        }
        let mut outs: Vec<u32> = by_out.keys().copied().collect();
        outs.sort_unstable();
        for out_idx in outs {
            let mut contribs = by_out.remove(&out_idx).unwrap();
            let name = String::from_utf8_lossy(outsecs[out_idx as usize].name).into_owned();
            if total[&out_idx] != contribs.len() {
                bald_args::warn(format_args!(
                    "{name}: mixes SHF_LINK_ORDER sections with ordinary ones; \
                     leaving the input order alone"
                ));
                continue;
            }
            // Where the section this one describes ended up. A target that
            // was dropped sorts last, as ld leaves such an entry at the end
            // rather than dropping the description with it.
            let target_of = |fi: u32, shndx: u32| -> Option<(u32, u64)> {
                let obj = &files[fi as usize];
                let link = obj.sections[shndx as usize].sh_link as usize;
                let p = placements[fi as usize].get(link)?;
                (p.out_sec < MERGE_SEC).then_some((p.out_sec, p.offset))
            };
            // All of them must describe sections in ONE output section, or
            // the single sh_link the header carries would be a lie.
            let mut target_sec = None;
            let mut mixed = false;
            for &(fi, shndx) in &contribs {
                if let Some((t, _)) = target_of(fi, shndx) {
                    match target_sec {
                        None => target_sec = Some(t),
                        Some(prev) if prev != t => mixed = true,
                        _ => {}
                    }
                }
            }
            if mixed {
                bald_args::warn(format_args!(
                    "{name}: its SHF_LINK_ORDER sections point into several output sections"
                ));
            } else if let Some(t) = target_sec {
                link_order_targets.push((out_idx, t));
            }
            contribs.sort_by_key(|&(fi, shndx)| {
                (
                    target_of(fi, shndx).unwrap_or((u32::MAX, u64::MAX)),
                    fi,
                    shndx,
                )
            });
            let mut size = 0u64;
            for &(fi, shndx) in &contribs {
                let (sec_size, a) = files[fi as usize].section_geometry(shndx as usize);
                let sec_size = sec_size - deletions.total(fi, shndx);
                size = align_up(size, a);
                placements[fi as usize][shndx as usize].offset = size;
                size += sec_size;
            }
            outsecs[out_idx as usize].size = size;
        }
    }

    fmark("ctor_sort");
    // --- SHF_MERGE dedup: split each mergeable section into fragments
    // (NUL-terminated strings or fixed-size records), keep one copy of each
    // distinct fragment, and record per-input-section offset maps for symbol
    // and relocation remapping. Sequential and in command-line order, so
    // output offsets are deterministic.
    let mut merge: Vec<FragMap> = Vec::with_capacity(merge_inputs.len());
    let many_merge_frags;
    let merge_writes;
    {
        // Phase 1+2b: the scan and the content-keyed dedup, normally already
        // done off the critical path (during resolve on non-gc links, during
        // the gc mark on gc links); the serial classify path runs them here.
        let pd: PreDedup = match prescanned {
            Some(pd) => pd,
            None => {
                let scanned = scan_merge_sections_dispatch(files, &merge_inputs)?;
                record_and_dedup(files, &merge_inputs, scanned)
            }
        };
        fmark("merge_scan+dedup");
        let context = MergeDedupContext {
            files,
            resolution,
            options: opts,
            merge_inputs: &merge_inputs,
            merge_roots,
        };
        (many_merge_frags, merge_writes) = match pd {
            PreDedup::Small(pd) => finish_merge_dedup::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(
                pd,
                context,
                &mut outsecs,
                &mut placements,
                &mut merge,
                &mut fmark,
            )?,
            PreDedup::Large(pd) => finish_merge_dedup::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
                pd,
                context,
                &mut outsecs,
                &mut placements,
                &mut merge,
                &mut fmark,
            )?,
        };
    }

    // --- Allocate common symbols in .bss.
    let mut common_offsets: Vec<(u32, u64)> = Vec::new(); // (global idx, offset in .bss)
    // -r keeps commons tentative (SHN_COMMON in the output symtab); the
    // final link allocates them.
    let has_commons = (!relocatable || opts.force_common)
        && resolution
            .globals
            .iter()
            .any(|g| matches!(g.def, Definition::Common { .. }));
    let mut common_sec = None;
    if has_commons {
        // `*(COMMON)` in a script names the section commons belong to; the
        // built-in answer is `.bss`.
        let cname = match opts.script.and_then(|sc| sc.common_place()) {
            Some(bald_script::Place::Into { name, .. }) => name,
            _ => b".bss",
        };
        let bss = outsecs.get_sec(cname, SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
        common_sec = Some(bss);
        // In a script-planned section the commons are a block the replay
        // reserves: their offsets are relative to it, and rebased once the
        // section's body has been laid out at a real address.
        if let Some(plan) = script_plans.iter_mut().find(|p| p.out_sec == bss) {
            let mut size = 0u64;
            let mut align = 1u64;
            for (gidx, g) in resolution.globals.iter().enumerate() {
                if let Definition::Common {
                    size: csize,
                    align: calign,
                } = g.def
                {
                    align = align.max(calign);
                    size = align_up(size, calign);
                    common_offsets.push((gidx as u32, size));
                    size += csize;
                }
            }
            outsecs[bss as usize].align = outsecs[bss as usize].align.max(align);
            plan.items.push(ScriptItem::Commons { align, size });
        } else {
            for (gidx, g) in resolution.globals.iter().enumerate() {
                if let Definition::Common { size, align } = g.def {
                    let osec = &mut outsecs[bss as usize];
                    osec.align = osec.align.max(align);
                    osec.size = align_up(osec.size, align);
                    common_offsets.push((gidx as u32, osec.size));
                    osec.size += size;
                }
            }
        }
    }

    // `.riscv.attributes` is a nested, length-delimited format. Raw
    // concatenation is invalid, and keeping the first input understates the
    // ISA required by later objects, so rebuild one file-scope superset.
    let (riscv_attributes, riscv_attributes_sec) = if riscv_attribute_inputs.is_empty() {
        (None, None)
    } else {
        let attributes = merge_riscv_attributes(files, &riscv_attribute_inputs)?;
        let sec = outsecs.get_sec(b".riscv.attributes", 0, SHT_RISCV_ATTRIBUTES);
        let osec = &mut outsecs[sec as usize];
        osec.align = 1;
        osec.size = attributes.len() as u64;
        (Some(attributes), Some(sec))
    };

    // --- Merged program properties (.note.gnu.property + PT_GNU_PROPERTY).
    // Feature bits like CET's IBT/SHSTK are guarantees about every byte of
    // code in the image, so AND-class properties survive only when *every*
    // input object supplies them; OR-class (ISA needed/used) accumulate.
    let gnu_properties: Vec<(u32, u32)> = {
        // (value, distinct-file count, last file counted) per AND property.
        let mut and_props: FxHashMap<u32, (u32, usize, u32)> = FxHashMap::default();
        let mut or_props: FxHashMap<u32, u32> = FxHashMap::default();
        for &(fi, shndx) in &property_inputs {
            let data = files[fi as usize].section_bytes(shndx as usize)?;
            for (pr_type, value) in parse_gnu_properties(data) {
                if is_and_property(pr_type) {
                    let e = and_props.entry(pr_type).or_insert((u32::MAX, 0, u32::MAX));
                    e.0 &= value;
                    if e.2 != fi {
                        e.1 += 1;
                        e.2 = fi;
                    }
                } else if is_or_property(pr_type) {
                    *or_props.entry(pr_type).or_insert(0) |= value;
                }
            }
        }
        let mut props: Vec<(u32, u32)> = and_props
            .into_iter()
            // An object without the property contributes all-zeroes; only
            // properties present in every input object survive the AND.
            .filter(|&(_, (v, n, _))| n == files.len() && v != 0)
            .map(|(t, (v, ..))| (t, v))
            .chain(or_props.into_iter().filter(|&(_, v)| v != 0))
            .collect();
        props.sort_unstable(); // the gABI requires ascending pr_type order
        props
    };
    let gnu_property_sec = if gnu_properties.is_empty() {
        None
    } else {
        let s = outsecs.get_sec(b".note.gnu.property", SHF_ALLOC, SHT_NOTE);
        let osec = &mut outsecs[s as usize];
        osec.align = 8;
        // namesz/descsz/type + "GNU\0" + 16 bytes per 4-byte property.
        osec.size = 16 + gnu_properties.len() as u64 * 16;
        Some(s)
    };

    // --- Build-ID note: fixed-size synthetic note whose descriptor is
    // filled with a content hash after the output is written.
    let build_id_sec = if let Some(bid) = &build_id {
        let s = outsecs.get_sec(b".note.gnu.build-id", SHF_ALLOC, SHT_NOTE);
        let osec = &mut outsecs[s as usize];
        osec.align = 4;
        // namesz(4) descsz(4) type(4) + "GNU\0"(4) + the descriptor, whose
        // reserved space is 4-byte aligned per the ELF note format.
        osec.size = 16 + align_up(bid.len() as u64, 4);
        Some(s)
    } else {
        None
    };

    // --- Package metadata: the distribution's JSON, verbatim, in the note
    // a crash handler reads out of the core dump.
    let package_note_sec = opts.package_metadata.as_ref().map(|json| {
        let s = outsecs.get_sec(b".note.package", SHF_ALLOC, SHT_NOTE);
        let osec = &mut outsecs[s as usize];
        osec.align = 4;
        // namesz/descsz/type + "FDO\0" + the JSON with its terminator.
        osec.size = 16 + align_up(json.len() as u64 + 1, 4);
        s
    });

    // --- Android's memory-tagging note: four bytes telling the loader which
    // mode to run this program in, and whether to tag the heap and stack.
    let memtag_note_sec = opts.memtag_mode.map(|_| {
        let s = outsecs.get_sec(b".note.android.memtag", SHF_ALLOC, SHT_NOTE);
        let osec = &mut outsecs[s as usize];
        osec.align = 4;
        // namesz/descsz/type + "Android\0" + the four-byte descriptor.
        osec.size = 12 + 8 + 4;
        s
    });

    // Replay every script section once here, at offset zero: an INSERT
    // script keeps exactly these offsets (the ordinary layout aligns the
    // section itself), and a replacing script re-runs the same replay
    // against the address it hands out.
    let mut script_dots = Vec::new();
    let mut script_data = Vec::new();
    let mut script_fills = Vec::new();
    for plan in &script_plans {
        let mut out = replay_script_section(plan, 0, &mut placements, None);
        let osec = &mut outsecs[plan.out_sec as usize];
        osec.size = out.size;
        if let Some(base) = out.commons_base {
            for (_, off) in common_offsets.iter_mut() {
                *off += base;
            }
        }
        script_dots.append(&mut out.dots);
        script_data.append(&mut out.data);
        if !osec.is_nobits() {
            script_fills.append(&mut out.fills);
        }
    }

    fmark("commons+props");
    Ok(Bin {
        outsecs,
        placements,
        script_plans,
        merge,
        merge_inputs,
        merge_writes,
        many_merge_frags,
        common_offsets,
        common_sec,
        link_order_targets,
        script_dots,
        script_data,
        script_fills,
        gnu_properties,
        gnu_property_sec,
        riscv_attributes,
        riscv_attributes_sec,
        build_id_sec,
        package_note_sec,
        memtag_note_sec,
        stack_exec,
        has_eh_frame,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RiscvAttributeValue {
    Integer(u64),
    String(Vec<u8>),
}

#[derive(Default)]
struct ParsedRiscvAttributes {
    file: BTreeMap<u64, RiscvAttributeValue>,
    /// Unknown vendor blocks are opaque. Keeping one byte-identical copy is
    /// sound; combining different definitions for the same vendor is not.
    vendors: BTreeMap<Vec<u8>, Vec<u8>>,
    saw_riscv: bool,
}

fn read_attr_u32(data: &[u8], off: usize) -> Result<u32> {
    let bytes = data
        .get(off..off + 4)
        .ok_or_else(|| anyhow::anyhow!("truncated 32-bit attribute length"))?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn read_uleb(data: &[u8], pos: &mut usize, end: usize) -> Result<u64> {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = *data
            .get(*pos)
            .filter(|_| *pos < end)
            .ok_or_else(|| anyhow::anyhow!("truncated ULEB128 attribute value"))?;
        *pos += 1;
        if shift >= 64 && byte & 0x7f != 0 {
            bail!("RISC-V attribute ULEB128 value overflows u64");
        }
        value |= u64::from(byte & 0x7f) << shift.min(63);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift > 63 {
            bail!("RISC-V attribute ULEB128 value is too long");
        }
    }
}

fn parse_riscv_attributes(data: &[u8]) -> Result<ParsedRiscvAttributes> {
    if data.first() != Some(&b'A') {
        bail!("unsupported RISC-V attributes format (expected version A)");
    }
    let mut parsed = ParsedRiscvAttributes::default();
    let mut pos = 1usize;
    while pos < data.len() {
        let block_start = pos;
        let len = read_attr_u32(data, pos)? as usize;
        if len < 5 {
            bail!("invalid RISC-V vendor attribute block length {len}");
        }
        let end = pos
            .checked_add(len)
            .filter(|&e| e <= data.len())
            .ok_or_else(|| anyhow::anyhow!("RISC-V vendor attribute block extends past section"))?;
        pos += 4;
        let nul = data[pos..end]
            .iter()
            .position(|&b| b == 0)
            .map(|n| pos + n)
            .ok_or_else(|| anyhow::anyhow!("unterminated RISC-V attribute vendor name"))?;
        let vendor = &data[pos..nul];
        pos = nul + 1;
        if vendor != b"riscv" {
            let raw = data[block_start..end].to_vec();
            if let Some(previous) = parsed.vendors.insert(vendor.to_vec(), raw.clone())
                && previous != raw
            {
                bail!(
                    "vendor {} has several incompatible attribute blocks",
                    String::from_utf8_lossy(vendor)
                );
            }
            pos = end;
            continue;
        }
        parsed.saw_riscv = true;
        while pos < end {
            let subsection_start = pos;
            let scope = read_uleb(data, &mut pos, end)?;
            let subsection_len = read_attr_u32(data, pos)? as usize;
            pos += 4;
            let subsection_end = subsection_start
                .checked_add(subsection_len)
                .filter(|&e| e <= end && e >= pos)
                .ok_or_else(|| anyhow::anyhow!("invalid RISC-V attribute subsection length"))?;
            if scope != 1 {
                bail!("unsupported RISC-V attribute scope {scope} (only Tag_file is defined)");
            }
            while pos < subsection_end {
                let tag = read_uleb(data, &mut pos, subsection_end)?;
                let value = if tag & 1 == 0 {
                    RiscvAttributeValue::Integer(read_uleb(data, &mut pos, subsection_end)?)
                } else {
                    let nul = data[pos..subsection_end]
                        .iter()
                        .position(|&b| b == 0)
                        .map(|n| pos + n)
                        .ok_or_else(|| anyhow::anyhow!("unterminated RISC-V string attribute"))?;
                    let value = RiscvAttributeValue::String(data[pos..nul].to_vec());
                    pos = nul + 1;
                    value
                };
                if let Some(previous) = parsed.file.insert(tag, value.clone())
                    && previous != value
                {
                    bail!("RISC-V attribute tag {tag} is defined more than once differently");
                }
            }
            pos = subsection_end;
        }
        pos = end;
    }
    if !parsed.saw_riscv {
        bail!(".riscv.attributes has no mandatory riscv vendor subsection");
    }
    // RV64I's specified default. Making it explicit ensures an object that
    // omits the default still conflicts with one requesting another value.
    parsed
        .file
        .entry(4)
        .or_insert(RiscvAttributeValue::Integer(16));
    Ok(parsed)
}

fn attr_integer(value: &RiscvAttributeValue, tag: u64) -> Result<u64> {
    match value {
        RiscvAttributeValue::Integer(value) => Ok(*value),
        RiscvAttributeValue::String(_) => bail!("RISC-V attribute tag {tag} has the wrong type"),
    }
}

#[derive(Clone, Eq, PartialEq)]
struct IsaVersion {
    major: u64,
    minor: u64,
}

fn parse_isa_version(text: &[u8]) -> Result<(String, IsaVersion)> {
    let text = std::str::from_utf8(text).context("RISC-V architecture attribute is not UTF-8")?;
    let p = text
        .rfind('p')
        .ok_or_else(|| anyhow::anyhow!("RISC-V extension {text} has no explicit version"))?;
    let major_start = text[..p]
        .rfind(|c: char| !c.is_ascii_digit())
        .map_or(0, |i| i + 1);
    let name = &text[..major_start];
    if name.is_empty() || major_start == p || p + 1 == text.len() {
        bail!("malformed RISC-V extension {text}");
    }
    let major = text[major_start..p]
        .parse()
        .with_context(|| format!("malformed version in RISC-V extension {text}"))?;
    let minor = text[p + 1..]
        .parse()
        .with_context(|| format!("malformed version in RISC-V extension {text}"))?;
    Ok((name.to_owned(), IsaVersion { major, minor }))
}

fn parse_arch_string(data: &[u8]) -> Result<(String, BTreeMap<String, IsaVersion>)> {
    let arch = std::str::from_utf8(data).context("RISC-V architecture attribute is not UTF-8")?;
    let (xlen, tail) = if let Some(tail) = arch.strip_prefix("rv32") {
        ("rv32".to_owned(), tail)
    } else if let Some(tail) = arch.strip_prefix("rv64") {
        ("rv64".to_owned(), tail)
    } else {
        bail!("malformed RISC-V architecture attribute {arch}");
    };
    let mut extensions = BTreeMap::new();
    for (part_index, part) in tail.split('_').filter(|p| !p.is_empty()).enumerate() {
        let bytes = part.as_bytes();
        let mut pos = 0;
        while pos < bytes.len() {
            // Only the first component can contain the compact sequence of
            // single-letter extensions. Multi-letter extensions are required
            // to be underscore-separated by the attributes ABI.
            let name_end = if part_index == 0 || !matches!(bytes[pos], b'z' | b's' | b'x') {
                pos + 1
            } else {
                bytes.len()
            };
            let mut end = name_end;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end < bytes.len() && bytes[end] == b'p' {
                end += 1;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
            } else if name_end != bytes.len() {
                bail!("RISC-V extension in {arch} has no explicit version");
            }
            if name_end == bytes.len() {
                end = bytes.len();
            }
            let (name, version) = parse_isa_version(&bytes[pos..end])?;
            match extensions.entry(name) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(version);
                }
                std::collections::btree_map::Entry::Occupied(e) if *e.get() == version => {}
                std::collections::btree_map::Entry::Occupied(e) => {
                    bail!("RISC-V extension {} is listed with several versions", e.key())
                }
            }
            pos = end;
        }
    }
    if extensions.is_empty() {
        bail!("RISC-V architecture attribute {arch} has no base ISA");
    }
    Ok((xlen, extensions))
}

fn merge_arch_strings(left: &[u8], right: &[u8]) -> Result<Vec<u8>> {
    let (xlen, mut extensions) = parse_arch_string(left)?;
    let (right_xlen, right_extensions) = parse_arch_string(right)?;
    if xlen != right_xlen {
        bail!("cannot merge {xlen} and {right_xlen} RISC-V architecture attributes");
    }
    for (name, version) in right_extensions {
        extensions
            .entry(name)
            .and_modify(|current| {
                if (version.major, version.minor) > (current.major, current.minor) {
                    *current = version.clone();
                }
            })
            .or_insert(version);
    }
    if extensions.contains_key("i") && extensions.contains_key("e") {
        bail!("RISC-V I and E base ISAs cannot be merged");
    }
    for (register_ext, inx_ext) in [
        ("f", "zfinx"),
        ("d", "zdinx"),
        ("q", "zqinx"),
        ("h", "zhinx"),
    ] {
        if extensions.contains_key(register_ext) && extensions.contains_key(inx_ext) {
            bail!("conflicting RISC-V extensions {register_ext} and {inx_ext}");
        }
    }
    let mut output = xlen;
    let base = if extensions.contains_key("i") { "i" } else { "e" };
    let base_version = extensions.remove(base).unwrap();
    output.push_str(&format!("{base}{}p{}", base_version.major, base_version.minor));
    const SINGLE_ORDER: &str = "mafdqlcbkjtpvnh";
    for name in SINGLE_ORDER.chars().map(|c| c.to_string()) {
        if let Some(version) = extensions.remove(&name) {
            output.push_str(&format!("_{name}{}p{}", version.major, version.minor));
        }
    }
    for (name, version) in extensions {
        output.push_str(&format!("_{name}{}p{}", version.major, version.minor));
    }
    Ok(output.into_bytes())
}

fn merge_riscv_attribute(
    merged: &mut BTreeMap<u64, RiscvAttributeValue>,
    tag: u64,
    value: RiscvAttributeValue,
) -> Result<()> {
    if !matches!(tag, 4 | 5 | 6 | 8 | 10 | 12 | 14 | 16) {
        if tag % 128 < 64 {
            bail!("unknown mandatory RISC-V attribute tag {tag}");
        }
        // The ABI permits unknown optional attributes to be ignored.
        return Ok(());
    }
    let Some(previous) = merged.get(&tag).cloned() else {
        merged.insert(tag, value);
        return Ok(());
    };
    let result = match tag {
        5 => match (&previous, &value) {
            (RiscvAttributeValue::String(a), RiscvAttributeValue::String(b)) => {
                RiscvAttributeValue::String(merge_arch_strings(a, b)?)
            }
            _ => bail!("RISC-V architecture attribute has the wrong type"),
        },
        6 => RiscvAttributeValue::Integer(
            attr_integer(&previous, tag)? | attr_integer(&value, tag)?,
        ),
        14 => {
            let a = attr_integer(&previous, tag)?;
            let b = attr_integer(&value, tag)?;
            let atomic = match (a, b) {
                (a, b) if a == b => a,
                (0, b) => b,
                (a, 0) => a,
                (1, 2) | (2, 1) => 1,
                (2, 3) | (3, 2) => 3,
                _ => bail!("incompatible RISC-V atomic ABIs {a} and {b}"),
            };
            RiscvAttributeValue::Integer(atomic)
        }
        16 => {
            let a = attr_integer(&previous, tag)?;
            let b = attr_integer(&value, tag)?;
            let usage = if a == b {
                a
            } else if a == 0 && matches!(b, 1 | 2) {
                b
            } else if b == 0 && matches!(a, 1 | 2) {
                a
            } else {
                bail!("incompatible RISC-V x3/gp usages {a} and {b}");
            };
            RiscvAttributeValue::Integer(usage)
        }
        // Stack alignment and the deprecated privileged-spec version tuple
        // are compatibility selectors and therefore require exact equality.
        4 | 8 | 10 | 12 => {
            if previous != value {
                bail!("incompatible RISC-V attribute tag {tag}");
            }
            previous
        }
        _ => unreachable!(),
    };
    merged.insert(tag, result);
    Ok(())
}

fn push_uleb(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn encode_riscv_attributes(
    attributes: &BTreeMap<u64, RiscvAttributeValue>,
    vendors: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    for (&tag, value) in attributes {
        push_uleb(&mut payload, tag);
        match value {
            RiscvAttributeValue::Integer(value) => push_uleb(&mut payload, *value),
            RiscvAttributeValue::String(value) => {
                payload.extend_from_slice(value);
                payload.push(0);
            }
        }
    }
    let subsection_len = 1usize
        .checked_add(4)
        .and_then(|n| n.checked_add(payload.len()))
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| anyhow::anyhow!("merged RISC-V attributes are too large"))?;
    let vendor_len = 4usize
        .checked_add(6)
        .and_then(|n| n.checked_add(subsection_len as usize))
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| anyhow::anyhow!("merged RISC-V attributes are too large"))?;
    let mut out = Vec::with_capacity(1 + vendor_len as usize);
    out.push(b'A');
    out.extend_from_slice(&vendor_len.to_le_bytes());
    out.extend_from_slice(b"riscv\0");
    push_uleb(&mut out, 1);
    out.extend_from_slice(&subsection_len.to_le_bytes());
    out.extend_from_slice(&payload);
    for raw in vendors.values() {
        out.extend_from_slice(raw);
    }
    Ok(out)
}

fn merge_riscv_attributes(files: &[FileRef], inputs: &[(u32, u32)]) -> Result<Vec<u8>> {
    let mut attributes = BTreeMap::new();
    let mut vendors: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for &(fi, shndx) in inputs {
        let obj = files[fi as usize];
        let parsed = parse_riscv_attributes(obj.section_bytes(shndx as usize)?)
            .with_context(|| format!("{}: invalid .riscv.attributes", obj.name))?;
        for (tag, value) in parsed.file {
            merge_riscv_attribute(&mut attributes, tag, value)
                .with_context(|| format!("{}: cannot merge .riscv.attributes", obj.name))?;
        }
        for (vendor, raw) in parsed.vendors {
            if let Some(previous) = vendors.insert(vendor.clone(), raw.clone())
                && previous != raw
            {
                bail!(
                    "{}: incompatible {} vendor RISC-V attributes",
                    obj.name,
                    String::from_utf8_lossy(&vendor)
                );
            }
        }
    }
    encode_riscv_attributes(&attributes, &vendors)
}

/// Parse the properties out of one input .note.gnu.property section:
/// (pr_type, value) pairs for the 4-byte-payload properties we can merge.
/// Malformed or unusual notes contribute nothing — dropping a property is
/// always safe (it only disables an optional hardening/ISA annotation).
fn parse_gnu_properties(data: &[u8]) -> Vec<(u32, u32)> {
    let u32le = |off: usize| -> Option<u32> {
        data.get(off..off + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let mut props = Vec::new();
    let (Some(namesz), Some(descsz), Some(ntype)) = (u32le(0), u32le(4), u32le(8)) else {
        return props;
    };
    if namesz != 4 || ntype != NT_GNU_PROPERTY_TYPE_0 || data.get(12..16) != Some(b"GNU\0") {
        return props;
    }
    let desc_end = (16 + descsz as usize).min(data.len());
    let mut pos = 16;
    while pos + 8 <= desc_end {
        let (Some(pr_type), Some(pr_datasz)) = (u32le(pos), u32le(pos + 4)) else {
            break;
        };
        if pr_datasz == 4
            && let Some(v) = u32le(pos + 8)
        {
            props.push((pr_type, v));
        }
        // Payload padded to 8 bytes in ELF64 property notes.
        pos += 8 + (pr_datasz as usize).div_ceil(8) * 8;
    }
    props
}

/// AND-merged properties: guarantees that must hold for every input object
/// (e.g. GNU_PROPERTY_X86_FEATURE_1_AND's IBT/SHSTK bits).
fn is_and_property(pr_type: u32) -> bool {
    (GNU_PROPERTY_UINT32_AND_LO..=GNU_PROPERTY_UINT32_AND_HI).contains(&pr_type)
        || (GNU_PROPERTY_X86_AND_LO..=GNU_PROPERTY_X86_AND_HI).contains(&pr_type)
}

/// OR-merged properties: accumulated facts (ISA needed/used sets).
fn is_or_property(pr_type: u32) -> bool {
    (GNU_PROPERTY_UINT32_OR_LO..=GNU_PROPERTY_UINT32_OR_HI).contains(&pr_type)
        || (GNU_PROPERTY_X86_OR_LO..=GNU_PROPERTY_X86_OR_HI).contains(&pr_type)
}

/// Move the sections in `wanted` to the front of their output sections, in
/// the order given, leaving everything else where it was. Both
/// `--symbol-ordering-file` and the call-graph sort end here: they differ
/// only in how the list is arrived at.
fn place_first(
    wanted: &[(u32, u32)],
    files: &[FileRef],
    deletions: &Deletions,
    placements: &mut [&'static mut [Placement]],
    outsecs: &mut [OutputSection],
) {
    let mut rank: FxHashMap<(u32, u32), usize> = FxHashMap::default();
    let mut touched: Vec<u32> = Vec::new();
    for (i, &(fi, shndx)) in wanted.iter().enumerate() {
        let p = &placements[fi as usize][shndx as usize];
        if p.out_sec >= MERGE_SEC {
            continue;
        }
        rank.insert((fi, shndx), i);
        if !touched.contains(&p.out_sec) {
            touched.push(p.out_sec);
        }
    }
    if touched.is_empty() {
        return;
    }
    // Every contribution to those sections, in the order they have now: one
    // pass over the placements, taken only for a link that asked for this.
    let mut members: FxHashMap<u32, Vec<(u64, u32, u32)>> =
        touched.iter().map(|&s| (s, Vec::new())).collect();
    for (fi, file) in placements.iter().enumerate() {
        for (shndx, p) in file.iter().enumerate() {
            if let Some(list) = members.get_mut(&p.out_sec) {
                list.push((p.offset, fi as u32, shndx as u32));
            }
        }
    }
    for out_idx in touched {
        let mut list = members.remove(&out_idx).unwrap();
        // Named sections first in the requested order, then everything else
        // exactly as it was.
        list.sort_by_key(|&(off, fi, shndx)| {
            (
                rank.get(&(fi, shndx)).copied().unwrap_or(usize::MAX),
                off,
                fi,
                shndx,
            )
        });
        let mut size = 0u64;
        for &(_, fi, shndx) in &list {
            let (sec_size, a) = files[fi as usize].section_geometry(shndx as usize);
            let sec_size = sec_size - deletions.total(fi, shndx);
            size = align_up(size, a);
            placements[fi as usize][shndx as usize].offset = size;
            size += sec_size;
        }
        outsecs[out_idx as usize].size = size;
    }
}

type InputSectionId = (u32, u32);
type CallGraphEdge = (InputSectionId, InputSectionId, u64);

/// The call graph over input SECTIONS, aggregated from every source the link
/// was given.
///
/// The profile section holds one 8-byte call count per entry and names the
/// caller and callee through a pair of relocations against it — an encoding
/// that costs the compiler no symbol table of its own and costs the linker
/// nothing to read, since the relocation already says which symbol it means.
fn collect_call_graph(
    files: &[FileRef],
    resolution: &bald_resolve::Resolution,
    opts: &Options,
    placements: &[&'static mut [Placement]],
) -> Vec<CallGraphEdge> {
    // A symbol's defining section, following the resolution for globals: a
    // profile records the call as the compiler saw it, and the definition
    // that won may be in another object entirely.
    let section_of_sym = |file: usize, sym: usize| -> Option<InputSectionId> {
        let obj = &files[file];
        let sym_ref = if sym >= obj.first_global {
            let slot = sym - obj.first_global;
            let gidx = *resolution.file_globals.get(file)?.get(slot)?;
            match resolution.globals.get(gidx as usize)?.def {
                bald_resolve::Definition::Section(r) => (r.file as usize, r.sym as usize),
                _ => return None,
            }
        } else {
            (file, sym)
        };
        let shndx = files[sym_ref.0].sym_real_shndx(sym_ref.1)?;
        Some((sym_ref.0 as u32, shndx))
    };
    let live = |sec: InputSectionId| -> bool {
        placements
            .get(sec.0 as usize)
            .and_then(|f| f.get(sec.1 as usize))
            .is_some_and(|p| p.out_sec < MERGE_SEC)
    };
    let mut edges: FxHashMap<(InputSectionId, InputSectionId), u64> = FxHashMap::default();
    let mut add = |from: InputSectionId, to: InputSectionId, weight: u64| {
        if from == to || weight == 0 || !live(from) || !live(to) {
            return;
        }
        *edges.entry((from, to)).or_insert(0) += weight;
    };

    if opts.call_graph_profile_sort {
        for (fi, obj) in files.iter().enumerate() {
            if !obj.has_cg_profile {
                continue;
            }
            for (idx, shdr) in obj.sections.iter().enumerate() {
                if shdr.sh_type != SHT_LLVM_CALL_GRAPH_PROFILE {
                    continue;
                }
                let Ok(counts) = obj.section_bytes(idx) else {
                    continue;
                };
                // The relocations that name the symbols: two per entry, at
                // the entry's own offset, caller first.
                let Some(rel) = obj.sections.iter().find(|r| {
                    r.sh_type == SHT_REL && r.sh_info as usize == idx
                }) else {
                    continue;
                };
                let Ok(raw) = obj.section_bytes(
                    obj.sections.iter().position(|s| std::ptr::eq(s, rel)).unwrap_or(idx),
                ) else {
                    continue;
                };
                let entries = raw.len() / 16;
                let mut i = 0;
                while i + 1 < entries {
                    let read = |k: usize| -> (u64, u32) {
                        let at = k * 16;
                        let offset = u64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
                        let info = u64::from_le_bytes(raw[at + 8..at + 16].try_into().unwrap());
                        (offset, (info >> 32) as u32)
                    };
                    let (offset, from_sym) = read(i);
                    let (_, to_sym) = read(i + 1);
                    i += 2;
                    let at = offset as usize;
                    let Some(bytes) = counts.get(at..at + 8) else {
                        continue;
                    };
                    let weight = u64::from_le_bytes(bytes.try_into().unwrap());
                    let (Some(from), Some(to)) = (
                        section_of_sym(fi, from_sym as usize),
                        section_of_sym(fi, to_sym as usize),
                    ) else {
                        continue;
                    };
                    add(from, to, weight);
                }
            }
        }
    }
    // The text form, which a build without instrumented objects can write by
    // hand or generate from a profile.
    for (from, to, weight) in &opts.call_graph_order {
        let lookup = |name: &str| -> Option<InputSectionId> {
            match resolution.lookup(name.as_bytes())?.def {
                bald_resolve::Definition::Section(r) => {
                    let shndx = files[r.file as usize].sym_real_shndx(r.sym as usize)?;
                    Some((r.file, shndx))
                }
                _ => None,
            }
        };
        if let (Some(from), Some(to)) = (lookup(from), lookup(to)) {
            add(from, to, *weight);
        }
    }
    // Deterministic order in, deterministic order out: the clustering reads
    // the edges in sequence and its merges depend on it.
    let mut out: Vec<CallGraphEdge> =
        edges.into_iter().map(|((f, t), w)| (f, t, w)).collect();
    out.sort_unstable_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)).then(a.1.cmp(&b.1)));
    out
}

/// `--print-symbol-order`: the symbols defined in each ordered section, in
/// the order the clustering produced — which is exactly the file
/// `--symbol-ordering-file` reads, so a build can measure once and reuse the
/// answer.
fn write_symbol_order(
    path: &std::path::Path,
    order: &[InputSectionId],
    files: &[FileRef],
    resolution: &bald_resolve::Resolution,
) -> Result<()> {
    use std::io::Write as _;
    let mut by_section: FxHashMap<InputSectionId, Vec<&[u8]>> = FxHashMap::default();
    for global in &resolution.globals {
        if let bald_resolve::Definition::Section(r) = global.def
            && let Some(shndx) = files[r.file as usize].sym_real_shndx(r.sym as usize)
        {
            by_section
                .entry((r.file, shndx))
                .or_default()
                .push(global.name);
        }
    }
    let mut out = std::io::BufWriter::new(
        std::fs::File::create(path)
            .map_err(|e| anyhow::anyhow!("cannot write --print-symbol-order {}: {e}", path.display()))?,
    );
    for sec in order {
        let Some(names) = by_section.get(sec) else {
            continue;
        };
        for name in names {
            writeln!(out, "{}", String::from_utf8_lossy(name))?;
        }
    }
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_name_dispatch_preserves_prefix_rules() {
        let cases: &[(&[u8], &[u8])] = &[
            (b".text", b".text"),
            (b".text.hot", b".text"),
            (b".tbss.foo", b".tbss"),
            (b".tdata.foo", b".tdata"),
            (b".data.rel.ro", b".data.rel.ro"),
            (b".data.rel.ro.local", b".data.rel.ro"),
            (b".data.foo", b".data"),
            (b".rodata.str1.1", b".rodata"),
            (b".bss.foo", b".bss"),
            (b".init_array.101", b".init_array"),
            (b".fini_array.101", b".fini_array"),
            (b".gcc_except_table.foo", b".gcc_except_table"),
            (b".ldata.foo", b".ldata"),
            (b".lrodata.foo", b".lrodata"),
            (b".lbss.foo", b".lbss"),
            (b".gnu.linkonce.t.foo", b".text"),
            (b".gnu.linkonce.wi.foo", b".debug_info"),
            (b".debug_info", b".debug_info"),
            (b".textual", b".textual"),
            (b"", b""),
        ];
        for &(input, expected) in cases {
            assert_eq!(output_name(input), expected, "{input:?}");
        }

        assert_eq!(output_name_from("ordinary.o", b".ctors.101"), b".init_array");
        assert_eq!(output_name_from("ordinary.o", b".dtors.101"), b".fini_array");
        assert_eq!(output_name_from("crtbegin.o", b".ctors"), b".ctors");
        assert_eq!(output_name_from("lib.a(crtendS.o)", b".dtors"), b".dtors");
    }

    #[test]
    fn long_merge_equality_covers_full_range() {
        for len in 32..=512 {
            let original: Vec<u8> = (0..len).map(|i| (i * 37 + len * 11) as u8).collect();
            let mut other = original.clone();
            // SAFETY: both allocations contain exactly `len` readable bytes.
            assert!(unsafe { long_merge_fragment_equal(original.as_ptr(), other.as_ptr(), len) });
            for pos in [0, len / 2, len - 1] {
                other[pos] ^= 1;
                // SAFETY: both allocations contain exactly `len` readable bytes.
                assert!(!unsafe {
                    long_merge_fragment_equal(original.as_ptr(), other.as_ptr(), len)
                });
                other[pos] ^= 1;
            }
        }
    }

    #[test]
    fn fused_merge_string_scan_matches_fxhasher() {
        for len in 1..=1024 {
            let mut data: Vec<u8> = (0..len)
                .map(|i| ((i * 37 + len * 11) % 255 + 1) as u8)
                .collect();
            data[len - 1] = 0;
            data.extend((0..65).map(|i| (i % 255 + 1) as u8));
            data.push(0);

            let (got_len, got_hash) = scan_merge_string_hash(&data);
            let mut expected = FxHasher::default();
            expected.write(&data[..len]);
            assert_eq!(got_len, len, "length {len}");
            assert_eq!(got_hash, expected.finish(), "length {len}");
        }
    }
}
