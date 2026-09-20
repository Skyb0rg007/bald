//! Shared representations and hot loops for SHF_MERGE processing.

use core::mem::size_of;
use std::hash::Hasher;
use std::num::NonZeroU32;

use hashbrown::HashTable;
use rustc_hash::FxHasher;

use bald_arithmetic::align_up_pow2 as align_up;
use bald_layout_merge_types::{MergeFrag, MergeWrite};
use bald_parallel_write::SharedInit;

/// Dedup shard count and selector: fragments partition by content, so the
/// merge layout that falls out is deterministic. Use middle hash bits: the
/// low bits select hashbrown's initial bucket and its SIMD tag uses the top
/// seven. Keeping the shard selector independent preserves both sources of
/// entropy inside each shard.
pub const SMALL_MERGE_SHARDS: usize = 8;
pub const SMALL_MERGE_OFFSETS: usize = SMALL_MERGE_SHARDS + 1;
// Large debug links run this phase with twelve workers. Sixteen shards leave
// an imbalanced 12+4 wave; 32 make the last wave half-sized while retaining
// power-of-two hash partitioning. Smaller links avoid the extra scan setup.
pub const LARGE_MERGE_SHARDS: usize = 32;
pub const LARGE_MERGE_OFFSETS: usize = LARGE_MERGE_SHARDS + 1;
/// Index of one fragment within an input merge section.
#[repr(transparent)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
pub struct FragmentId(u32);

impl FragmentId {
    /// Construct after the containing section's fragment count has been
    /// proven to fit the compact scan representation.
    #[inline(always)]
    pub const fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index <= u32::MAX as usize);
        Self(index as u32)
    }

    #[inline(always)]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

const _: [(); 4] = [(); size_of::<FragmentId>()];

/// Index of one input section within an SHF_MERGE pass. The non-zero
/// encoding keeps `Option<MergeInputId>` compact for the per-file section
/// lookup used by merge GC.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MergeInputId(NonZeroU32);

impl MergeInputId {
    /// Construct after the merge-scan entry point has proven that the input
    /// count fits the non-zero `u32` representation.
    #[inline(always)]
    pub const fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index < u32::MAX as usize);
        // The boundary proof keeps `index + 1` in 1..=u32::MAX.
        Self(unsafe { NonZeroU32::new_unchecked(index as u32 + 1) })
    }

    #[inline(always)]
    pub const fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

const _: [(); 4] = [(); size_of::<MergeInputId>()];
const _: [(); 4] = [(); size_of::<Option<MergeInputId>>()];

#[inline]
pub fn shard_of<const SHARDS: usize>(h: u64) -> usize {
    (h >> 32) as usize & (SHARDS - 1)
}

/// One scanned fragment: its hash, original index within the section
/// (offset maps are built in original order), and byte range.
#[repr(C, packed)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
pub struct FragScan {
    pub h: u64,
    pub fi: FragmentId,
    pub in_off: u32,
    pub len: u32,
}

const _: [(); 20] = [(); size_of::<FragScan>()];

/// Scan-order staging record. The slice index is the fragment index and the
/// input offset is the prefix sum of `len`, so neither needs to be stored.
#[repr(C, packed)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
pub struct FragStage {
    pub h: u64,
    pub len: u32,
}

const _: [(); 12] = [(); size_of::<FragStage>()];

/// One distinct fragment in a shard/output-name transient dedup table. The
/// input files stay mapped for the link, so pointer + length represents the
/// fragment without a 16-byte fat slice. The table's Swiss control bytes
/// retain the routing hash; exact bytes confirm the rare tag collision, so
/// the entry itself needs neither the full hash nor an output-name field.
/// This table dominates random reads on debug-heavy links.
#[repr(C)]
pub struct DedupEntry {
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
///
/// # Safety
///
/// Both pointers must address readable ranges of at least `len` bytes.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn long_merge_fragment_equal(a: *const u8, b: *const u8, len: usize) -> bool {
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
/// Equality fallback for long merge strings on targets without the x86-64
/// vectorized implementation.
///
/// # Safety
///
/// Both pointers must address readable ranges of at least `len` bytes.
pub unsafe fn long_merge_fragment_equal(a: *const u8, b: *const u8, len: usize) -> bool {
    // SAFETY: the caller supplies two readable `len`-byte ranges.
    unsafe { std::slice::from_raw_parts(a, len) == std::slice::from_raw_parts(b, len) }
}

/// Deduplicate one content-shard slice. Alignment one is overwhelmingly
/// common (`.debug_str` / `.debug_line_str`), so select that variant once per
/// section rather than testing every hash-table candidate and every new
/// fragment. The strict variant retains the mixed-alignment rule for constant
/// pools which share a canonical output section.
#[inline(never)]
pub fn dedup_fragment_slice<'link, const CHECK_ALIGN: bool>(
    own: &[FragScan],
    data: &'link [u8],
    table: &mut HashTable<DedupEntry>,
    output: SharedInit<'_, MergeFrag>,
    align: u64,
    local: &mut u64,
    mut writes: Option<&mut Vec<MergeWrite<'link>>>,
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
                    let write = MergeWrite::new(frag, o as u32);
                    // SAFETY: every record since `first_write` points into
                    // this input section's `data` slice.
                    unsafe { write.push_coalesced(writes, first_write) };
                }
                (o, true)
            }
        };
        debug_assert!(fi.index() < output.len());
        // SAFETY: `fi < output.len`, and this shard is the only writer of this slot.
        unsafe {
            output.write(
                fi.index(),
                MergeFrag {
                    in_off,
                    out_off: out as u32,
                    len,
                    owned,
                },
            );
        }
    }
}

/// Giant duplicate-heavy string populations use the same dedup semantics as
/// `dedup_fragment_slice`, but a different equality loop. Keep this as a
/// separate hot-loop clone: adding a per-candidate route to the established
/// loop costs smaller links, and also discards that loop's retained PGO data.
#[inline(never)]
pub fn dedup_fragment_slice_long<'link, const CHECK_ALIGN: bool>(
    own: &[FragScan],
    data: &'link [u8],
    table: &mut HashTable<DedupEntry>,
    output: SharedInit<'_, MergeFrag>,
    align: u64,
    local: &mut u64,
    mut writes: Option<&mut Vec<MergeWrite<'link>>>,
) {
    let align = if CHECK_ALIGN {
        debug_assert!(align > 1);
        align
    } else {
        debug_assert_eq!(align, 1);
        1
    };
    let first_write = writes.as_ref().map_or(0, |writes| writes.len());
    for (index, &FragScan { h, fi, in_off, len }) in own.iter().enumerate() {
        #[cfg(target_arch = "x86_64")]
        if let Some(next) = own.get(index + 8) {
            use core::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
            // SAFETY: scans validate the full fragment range. These hints only
            // name bytes in that range (or its legal one-past pointer when
            // empty); they neither read past the mapping nor change contents.
            unsafe {
                let address = data.as_ptr().add(next.in_off as usize);
                _mm_prefetch(address.cast(), _MM_HINT_T0);
                if next.len > 64 {
                    _mm_prefetch(address.add(64).cast(), _MM_HINT_T0);
                }
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = index;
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
                    let write = MergeWrite::new(frag, o as u32);
                    // SAFETY: every record since `first_write` points into
                    // this input section's `data` slice.
                    unsafe { write.push_coalesced(writes, first_write) };
                }
                (o, true)
            }
        };
        debug_assert!(fi.index() < output.len());
        // SAFETY: `fi < output.len`, and this shard is the only writer of this slot.
        unsafe {
            output.write(
                fi.index(),
                MergeFrag {
                    in_off,
                    out_off: out as u32,
                    len,
                    owned,
                },
            );
        }
    }
}

/// One merge section's scan result: fragments counting-sorted by shard
/// (stable), plus the shard boundary offsets.
pub type ScanSec<'link, const OFFSETS: usize> = (&'link [FragScan], &'link [u32; OFFSETS]);

pub struct ScannedSections<'link, const OFFSETS: usize> {
    pub sections: Vec<(ScanSec<'link, OFFSETS>, bool)>,
    /// First byte-identical section with the same output name and fragment
    /// grammar. A representative points to itself.
    pub representatives: Vec<MergeInputId>,
}

pub struct DedupScans<'link, const OFFSETS: usize> {
    pub sections: Vec<ScanSec<'link, OFFSETS>>,
    pub representatives: Vec<MergeInputId>,
}

pub enum ScannedSectionsAny<'link> {
    Small(ScannedSections<'link, SMALL_MERGE_OFFSETS>),
    Large(ScannedSections<'link, LARGE_MERGE_OFFSETS>),
}

pub type LargeScan<'link> = (ScanSec<'link, LARGE_MERGE_OFFSETS>, bool);
