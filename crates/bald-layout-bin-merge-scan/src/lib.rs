//! Boundary scanning and hashing for SHF_MERGE input sections.

use std::hash::Hasher;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, bail};
use hashbrown::HashTable;
use rayon::prelude::*;
use rustc_hash::FxHasher;

use bald_elf::{SHF_MERGE, SHF_STRINGS, SHF_TLS, SHF_WRITE};
use bald_elf_abi::Shdr;
use bald_input_cache_state::CacheRead;
use bald_input_cache_store::mergescan;
use bald_input_storage::{LinkStorage, par_collect_ok};
use bald_input_types::{FileRef, InputSectionId, ObjectFile, SectionId};
use bald_layout_bin_merge_core::{
    FragScan, FragStage, FragmentId, LARGE_MERGE_OFFSETS, LARGE_MERGE_SHARDS, LargeScan,
    MergeInputId, SMALL_MERGE_OFFSETS, SMALL_MERGE_SHARDS, ScanSec, ScannedSections,
    ScannedSectionsAny, shard_of,
};
use bald_layout_bin_names::{is_placed, name_irrelevant_type, output_name};
use bald_parallel_write::assume_init_prefix;

/// Large-shard fragment scans completed beside archive-member parsing. The
/// global dedup still runs later in command-line order; only the pure
/// per-section boundary/hash/counting-sort pass moves into the extraction
/// window while each member's bytes are already hot.
pub struct MergePipeline<'link> {
    slots: Vec<std::sync::OnceLock<Vec<(SectionId, LargeScan<'link>)>>>,
    strip_debug: bool,
    has_scans: AtomicBool,
}

impl<'link> MergePipeline<'link> {
    pub fn new(n: usize, strip_debug: bool) -> Self {
        Self {
            slots: (0..n).map(|_| std::sync::OnceLock::new()).collect(),
            strip_debug,
            has_scans: AtomicBool::new(false),
        }
    }

    pub fn fill(
        &self,
        storage: &'link LinkStorage,
        cache_session: CacheRead<'link>,
        idx: usize,
        obj: &'link ObjectFile<'link>,
    ) {
        self.slots[idx].get_or_init(|| {
            let scans = (|| -> Result<Vec<(SectionId, LargeScan<'link>)>> {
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
                    let section = SectionId::from_usize_unchecked(shndx);
                    out.push((
                        section,
                        scan_merge_section_obj::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
                            storage,
                            cache_session,
                            obj,
                            section,
                        )?,
                    ));
                }
                Ok(out)
            })();
            // This work is speculative: a malformed section in a discarded
            // COMDAT must not turn into an early link error. Drop this member's
            // prepared scans on failure and let the ordinary active-section
            // pass reproduce the original error timing and scope.
            let scans = scans.unwrap_or_default();
            if !scans.is_empty() {
                self.has_scans.store(true, Ordering::Relaxed);
            }
            scans
        });
    }

    pub fn has_scans(&self) -> bool {
        self.has_scans.load(Ordering::Relaxed)
    }

    fn get(&self, idx: usize, section: SectionId) -> Option<LargeScan<'link>> {
        self.slots[idx]
            .get()?
            .iter()
            .find(|(stored, _)| *stored == section)
            .map(|(_, x)| *x)
    }
}

/// Stable counting sort of one section's fragments into content-shard groups.
///
/// The scan-order staging table retains only each fragment's hash and length.
/// Its offset is the running length and its slice index is `FragScan::fi`.
fn bucket_by_shard<'link, const SHARDS: usize, const OFFSETS: usize>(
    storage: &'link LinkStorage,
    v: &[FragStage],
    counts: [u32; SHARDS],
) -> ScanSec<'link, OFFSETS> {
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
    let sorted = storage.with_arena(|arena| arena.slice_sparse_prefault::<FragScan>(v.len()));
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
                    fi: FragmentId::from_usize_unchecked(fi),
                    in_off,
                    len,
                }));
        }
        cursor[sh] += 1;
        in_off += len;
    }
    // SAFETY: the counting scatter above initializes every slot exactly once.
    let sorted = unsafe { assume_init_prefix(sorted, sorted.len()) };
    (sorted, storage.with_arena(|arena| &*arena.boxed(offsets)))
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
fn cached_merge_scan<'link, const OFFSETS: usize>(
    cache_session: CacheRead<'link>,
    obj: &ObjectFile<'link>,
    section: SectionId,
) -> Option<ScanSec<'link, OFFSETS>> {
    let blob = mergescan(cache_session, obj.name)?;
    let section_len = obj.section_bytes(section.index()).ok()?.len() as u64;
    if blob.len() < 8 {
        return None;
    }
    let rd =
        |offset: usize| bald_binary_read::read_u32_le(blob, offset).map(|value| value as usize);
    let nsecs = rd(0)?;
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
        if sx == section.index() {
            let offsets: &'link [u32] = bytemuck::cast_slice(&blob[obytes.0..obytes.1]);
            let offsets: &'link [u32; OFFSETS] = offsets.try_into().ok()?;
            let frags: &'link [FragScan] = bytemuck::cast_slice(&blob[fbytes.0..fbytes.1]);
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
                let fi = e.fi.index();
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

/// A non-empty SHF_STRINGS byte range whose final byte is NUL.
///
/// Proving this once lets every fragment scan use the mandatory final NUL as
/// its sentinel without carrying a panic or a redundant error branch.
#[derive(Clone, Copy)]
struct MergeStringData<'a>(&'a [u8]);

impl<'a> MergeStringData<'a> {
    #[inline(never)]
    fn new(data: &'a [u8]) -> Option<Self> {
        (data.last() == Some(&0)).then_some(Self(data))
    }

    #[inline]
    fn bytes(self) -> &'a [u8] {
        self.0
    }

    #[inline]
    fn suffix(self, start: usize) -> Self {
        Self(&self.0[start..])
    }

    /// Locate the mandatory sentinel without an impossible `Option` result.
    #[inline]
    fn first_nul_from(self, start: usize) -> usize {
        debug_assert!(start < self.0.len());
        // Keep the sentinel proof in this capability while allowing rustc's
        // optimized slice search to scan the tail. A byte-at-a-time pointer
        // walk here costs millions of instructions on merge-heavy links.
        let relative = self.0[start..].iter().position(|&byte| byte == 0);
        // SAFETY: construction proved that the final byte is NUL. Since
        // `start` is in bounds, this suffix necessarily contains a sentinel.
        start + unsafe { relative.unwrap_unchecked() }
    }
}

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
///
#[cfg(target_pointer_width = "64")]
#[inline(always)]
fn scan_merge_string_hash(strings: MergeStringData<'_>) -> (usize, u64) {
    let data = strings.bytes();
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

    let len = strings.first_nul_from(pos) + 1;
    (len, finish_merge_string_hash(data, len, s0, s1))
}

#[cfg(not(target_pointer_width = "64"))]
#[inline(always)]
fn scan_merge_string_hash(strings: MergeStringData<'_>) -> (usize, u64) {
    let data = strings.bytes();
    // Byte-at-a-time, as the 64-bit path's own tail scan already is: this
    // fallback exists for non-64-bit targets, and carrying a dependency for
    // it alone is not worth it.
    let len = strings.first_nul_from(0) + 1;
    let mut h = FxHasher::default();
    h.write(&data[..len]);
    (len, h.finish())
}

#[inline]
fn scan_merge_section_obj<'link, const SHARDS: usize, const OFFSETS: usize>(
    storage: &'link LinkStorage,
    cache_session: CacheRead<'link>,
    obj: &'link ObjectFile<'link>,
    section: SectionId,
) -> Result<(ScanSec<'link, OFFSETS>, bool)> {
    // Warm path: the fragment boundaries, hashes (FxHasher — unkeyed,
    // deterministic), and shard sort are pure functions of the section
    // bytes, all pinned by the file's validated cache entry.
    if let Some(sec) = cached_merge_scan::<OFFSETS>(cache_session, obj, section) {
        return Ok((sec, true));
    }
    let shdr = &obj.sections[section.index()];
    let data = obj.section_bytes(section.index())?;
    if data.len() > u32::MAX as usize {
        return Err(bald_error::unsupported(format!(
            "{}: merge section is larger than 4 GiB",
            obj.name
        )));
    }
    let hash = |b: &[u8]| {
        let mut h = FxHasher::default();
        h.write(b);
        h.finish()
    };
    // Arena-backed, counted up front (a SIMD NUL count for strings,
    // arithmetic otherwise): no Vec per merge section.
    if shdr.sh_flags & SHF_STRINGS != 0 {
        let Some(strings) = MergeStringData::new(data) else {
            bail!(
                "{}: SHF_STRINGS merge section is not NUL-terminated",
                obj.name
            );
        };
        debug_assert!(std::ptr::eq(strings.bytes(), data));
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
                // Every suffix retains the sentinel proven by `strings`.
                let (len, h) = scan_merge_string_hash(strings.suffix(start));
                v.push(FragStage { h, len: len as u32 });
                counts[shard_of::<SHARDS>(h)] += 1;
                start += len;
            }
        }
        let sec = bucket_by_shard::<SHARDS, OFFSETS>(storage, &v, counts);
        Ok((sec, false))
    } else {
        let entsize = (shdr.sh_entsize as usize).max(1);
        let count = data.len() / entsize;
        let v = storage.with_arena(|arena| arena.slice_zeroed::<FragStage>(count));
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
        let sec = bucket_by_shard::<SHARDS, OFFSETS>(storage, v, counts);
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
fn scan_merge_sections<'link, const SHARDS: usize, const OFFSETS: usize>(
    storage: &'link LinkStorage,
    cache_session: CacheRead<'link>,
    files: &[FileRef<'link>],
    merge_inputs: &[InputSectionId],
) -> Result<ScannedSections<'link, OFFSETS>> {
    struct WholeKey<'link> {
        h: u64,
        name: &'link [u8],
        strings: u64,
        entsize: u64,
        align: u64,
        data: &'link [u8],
    }
    struct WholeEntry {
        h: u64,
        si: MergeInputId,
        scan: UniqueScanId,
    }
    #[repr(transparent)]
    #[derive(Clone, Copy)]
    struct UniqueScanId(u32);
    impl UniqueScanId {
        #[inline(always)]
        const fn from_usize_unchecked(index: usize) -> Self {
            debug_assert!(index <= u32::MAX as usize);
            Self(index as u32)
        }

        #[inline(always)]
        const fn index(self) -> usize {
            self.0 as usize
        }
    }

    // Most compiler-generated merge sections are exact whole-section
    // duplicates (`.comment` is the extreme case). When the entire candidate
    // corpus is small, hash it once and retain only the first exact occurrence
    // for fragment scanning and dedup. The byte budget is the guardrail: a
    // debug link with tens of MiB of mostly-unique strings must not acquire a
    // second whole-content pass. Hash equality is only routing; bytes and
    // fragment grammar are checked before an alias is accepted.
    let enough_sections =
        bald_performance_policy::merge::PRODUCTION.whole_dedup_candidate(merge_inputs.len());
    let total_bytes: u64 = if enough_sections {
        merge_inputs
            .iter()
            .map(|&section| {
                files[section.file().index()].sections[section.section().index()].sh_size
            })
            .sum()
    } else {
        0
    };
    let whole_enabled =
        bald_performance_policy::merge::PRODUCTION.whole_dedup(merge_inputs.len(), total_bytes);
    if !whole_enabled {
        let sections = par_collect_ok(merge_inputs.par_iter().map(|&section| {
            scan_merge_section_obj::<SHARDS, OFFSETS>(
                storage,
                cache_session,
                files[section.file().index()],
                section.section(),
            )
        }))?;
        return Ok(ScannedSections {
            sections,
            representatives: (0..merge_inputs.len())
                .map(MergeInputId::from_usize_unchecked)
                .collect(),
        });
    }

    let (representatives, scan_indices, unique) = {
        let keys: Vec<WholeKey<'link>> = par_collect_ok(merge_inputs.par_iter().map(
            |&section| -> Result<WholeKey<'link>> {
                let obj = &files[section.file().index()];
                let shdr = &obj.sections[section.section().index()];
                let data = obj.section_bytes(section.section().index())?;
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
        let mut scan_indices = Vec::with_capacity(keys.len());
        let mut unique = Vec::new();
        for (si, key) in keys.iter().enumerate() {
            let (rep, scan) = match whole.entry(
                key.h,
                |e| {
                    let old = &keys[e.si.index()];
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
                hashbrown::hash_table::Entry::Occupied(e) => (e.get().si, e.get().scan),
                hashbrown::hash_table::Entry::Vacant(e) => {
                    let si = MergeInputId::from_usize_unchecked(si);
                    let scan = UniqueScanId::from_usize_unchecked(unique.len());
                    e.insert(WholeEntry { h: key.h, si, scan });
                    unique.push(si);
                    (si, scan)
                }
            };
            representatives.push(rep);
            scan_indices.push(scan);
        }
        (representatives, scan_indices, unique)
    };
    let unique_scans: Vec<(ScanSec<'link, OFFSETS>, bool)> =
        par_collect_ok(unique.par_iter().map(|&si| {
            let section = merge_inputs[si.index()];
            scan_merge_section_obj::<SHARDS, OFFSETS>(
                storage,
                cache_session,
                files[section.file().index()],
                section.section(),
            )
        }))?;
    let sections = representatives
        .iter()
        .zip(scan_indices)
        .enumerate()
        .map(|(si, (&rep, scan))| {
            if si != rep.index() {
                let section = merge_inputs[si];
                if let Some(sec) = cached_merge_scan::<OFFSETS>(
                    cache_session,
                    files[section.file().index()],
                    section.section(),
                ) {
                    return (sec, true);
                }
            }
            unique_scans[scan.index()]
        })
        .collect();
    Ok(ScannedSections {
        sections,
        representatives,
    })
}

fn scan_merge_sections_large_pipelined<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRead<'link>,
    files: &[FileRef<'link>],
    merge_inputs: &[InputSectionId],
    loaded_indices: &[usize],
    pipeline: &MergePipeline<'link>,
) -> Result<ScannedSections<'link, LARGE_MERGE_OFFSETS>> {
    // Preserve the existing whole-section shortcut for its deliberately
    // narrow small-byte regime. Large debug links exceed this budget and use
    // the per-member scans below.
    let total_bytes: u64 = merge_inputs
        .iter()
        .map(|&section| files[section.file().index()].sections[section.section().index()].sh_size)
        .sum();
    if bald_performance_policy::merge::PRODUCTION.whole_dedup(merge_inputs.len(), total_bytes) {
        return scan_merge_sections::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
            storage,
            cache_session,
            files,
            merge_inputs,
        );
    }
    let sections = par_collect_ok(merge_inputs.par_iter().map(
        |&section| -> Result<LargeScan<'link>> {
            if let Some(&loaded_idx) = loaded_indices.get(section.file().index())
                && let Some(scan) = pipeline.get(loaded_idx, section.section())
            {
                return Ok(scan);
            }
            scan_merge_section_obj::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
                storage,
                cache_session,
                files[section.file().index()],
                section.section(),
            )
        },
    ))?;
    Ok(ScannedSections {
        sections,
        representatives: (0..merge_inputs.len())
            .map(MergeInputId::from_usize_unchecked)
            .collect(),
    })
}

#[inline]
fn use_large_merge_shards(files: &[FileRef], merge_inputs: &[InputSectionId]) -> bool {
    let bytes = merge_inputs
        .iter()
        .map(|&section| files[section.file().index()].sections[section.section().index()].sh_size)
        .sum::<u64>();
    bald_performance_policy::merge::PRODUCTION.large_shards(bytes)
}

pub fn scan_merge_sections_dispatch<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRead<'link>,
    files: &[FileRef<'link>],
    merge_inputs: &[InputSectionId],
) -> Result<ScannedSectionsAny<'link>> {
    validate_merge_id_capacity(merge_inputs.len())?;
    if use_large_merge_shards(files, merge_inputs) {
        scan_merge_sections::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
            storage,
            cache_session,
            files,
            merge_inputs,
        )
        .map(ScannedSectionsAny::Large)
    } else {
        scan_merge_sections::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(
            storage,
            cache_session,
            files,
            merge_inputs,
        )
        .map(ScannedSectionsAny::Small)
    }
}

pub fn scan_merge_sections_dispatch_pipelined<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRead<'link>,
    files: &[FileRef<'link>],
    merge_inputs: &[InputSectionId],
    loaded_indices: &[usize],
    pipeline: &MergePipeline<'link>,
) -> Result<ScannedSectionsAny<'link>> {
    validate_merge_id_capacity(merge_inputs.len())?;
    if use_large_merge_shards(files, merge_inputs) {
        scan_merge_sections_large_pipelined(
            storage,
            cache_session,
            files,
            merge_inputs,
            loaded_indices,
            pipeline,
        )
        .map(ScannedSectionsAny::Large)
    } else {
        scan_merge_sections::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(
            storage,
            cache_session,
            files,
            merge_inputs,
        )
        .map(ScannedSectionsAny::Small)
    }
}

#[inline]
fn validate_merge_id_capacity(count: usize) -> Result<()> {
    if count > u32::MAX as usize {
        return Err(bald_error::unsupported("SHF_MERGE input count exceeds u32"));
    }
    Ok(())
}

#[cfg(test)]
mod capacity_tests {
    use super::validate_merge_id_capacity;

    #[test]
    fn merge_input_limit_is_fallible() {
        assert!(validate_merge_id_capacity(1_000).is_ok());
        assert!(validate_merge_id_capacity(u32::MAX as usize).is_ok());
        let error = validate_merge_id_capacity(u32::MAX as usize + 1).unwrap_err();
        assert_eq!(
            bald_error::categorize(bald_error::ErrorKind::MalformedInput, error).kind(),
            bald_error::ErrorKind::UnsupportedFeature
        );
    }
}

/// Is this a section whose contents we deduplicate at fragment granularity?
/// Anything unusual falls back to plain copying — never wrong, just larger.
pub fn is_mergeable(shdr: &Shdr, data: &[u8], has_relocs: bool) -> bool {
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
    if entsize == 0
        || entsize > u32::MAX as u64
        || data.is_empty()
        || data.len() > u32::MAX as usize
    {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fused_merge_string_scan_matches_fxhasher() {
        for len in 1..=1024 {
            let mut data: Vec<u8> = (0..len)
                .map(|i| ((i * 37 + len * 11) % 255 + 1) as u8)
                .collect();
            data[len - 1] = 0;
            data.extend((0..65).map(|i| (i % 255 + 1) as u8));
            data.push(0);

            let validated = MergeStringData::new(&data).unwrap();
            // SAFETY: the checked wrapper proves the scanner's sentinel.
            let (got_len, got_hash) = scan_merge_string_hash(validated);
            let mut expected = FxHasher::default();
            expected.write(&data[..len]);
            assert_eq!(got_len, len, "length {len}");
            assert_eq!(got_hash, expected.finish(), "length {len}");
        }
    }

    #[test]
    fn merge_string_data_requires_a_final_nul() {
        assert!(MergeStringData::new(b"").is_none());
        assert!(MergeStringData::new(b"unterminated").is_none());
        assert!(MergeStringData::new(b"terminated\0").is_some());
    }
}
