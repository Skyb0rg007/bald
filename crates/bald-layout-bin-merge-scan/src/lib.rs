//! Boundary scanning and hashing for SHF_MERGE input sections.

use std::hash::Hasher;

use anyhow::{Result, bail};
use hashbrown::HashTable;
use rayon::prelude::*;
use rustc_hash::FxHasher;

use bald_binary_read::nul_strings::NulStrings as MergeStringData;
use bald_elf_types::{SHF_MERGE, SHF_STRINGS};
use bald_input_cache_state::CacheRead;
use bald_input_cache_store::{MERGE_SCAN_HASHED2, mergescan};
use bald_input_storage::{LinkStorage, par_collect_ok};
use bald_input_types::{FileRef, InputSectionId, ObjectFile, SectionId};
use bald_layout_bin_merge_core::sketch::ScanSketches;
use bald_layout_bin_merge_core::{
    FragOrder, FragScan, FragStage, FragmentId, LARGE_MERGE_OFFSETS, LARGE_MERGE_SHARDS, LargeScan,
    MergeInputId, ORDER_LONG, ORDER_SHARD_BITS, SMALL_MERGE_OFFSETS, SMALL_MERGE_SHARDS,
    ScanResult, ScanSec, ScannedSections, ScannedSectionsAny, merge_hash2, shard_of,
};
#[cfg(target_pointer_width = "64")]
use bald_layout_bin_merge_core::{HASH2_SEED1, HASH2_SEED2, hash2_block, hash2_finish};
use bald_merge_eligibility::is_mergeable;

/// Sketches to feed, and the slot of the scanned section's output name.
type Sketch<'a, 'link> = (&'a ScanSketches<'link>, usize);
use bald_layout_bin_names::{DebugOutput, is_placed, name_irrelevant_type, output_name};
use bald_parallel_write::assume_init_prefix;

/// Large-shard fragment scans completed beside archive-member parsing. The
/// global dedup still runs later in command-line order; only the pure
/// per-section boundary/hash/counting-sort pass moves into the extraction
/// window while each member's bytes are already hot.
pub struct MergePipeline<'link> {
    slots: Vec<std::sync::OnceLock<Vec<(SectionId, LargeScan<'link>)>>>,
    debug: DebugOutput,
    /// Record second hashes for byte-free deduplication; cardinality sketches
    /// are reserved separately for giant populations.
    hash2: bool,
    sketches: Option<ScanSketches<'link>>,
}

impl<'link> MergePipeline<'link> {
    /// `archive_bytes` are what the archive parse will scan; it decides
    /// whether the byte-free dedup's second hash is worth recording.
    pub fn new(n: usize, debug: DebugOutput, archive_bytes: u64) -> Self {
        let hash2 =
            bald_performance_policy::merge::PRODUCTION.second_hash_for_archives(archive_bytes);
        Self {
            slots: (0..n).map(|_| std::sync::OnceLock::new()).collect(),
            debug,
            hash2,
            sketches: bald_performance_policy::merge::PRODUCTION
                .sketch_archives(archive_bytes)
                .then(ScanSketches::default),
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
                    if !is_placed(shdr, name, self.debug) {
                        continue;
                    }
                    let data = obj.section_bytes(shndx)?;
                    if !is_mergeable(shdr, data, obj.relocation_count(shndx) != 0) {
                        continue;
                    }
                    let section = SectionId::from_usize_unchecked(shndx);
                    let sketch = self.sketch(output_name(name));
                    out.push((
                        section,
                        scan_merge_section_obj::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
                            storage,
                            cache_session,
                            obj,
                            section,
                            sketch,
                            self.hash2,
                        )?,
                    ));
                }
                Ok(out)
            })();
            // This work is speculative: a malformed section in a discarded
            // COMDAT must not turn into an early link error. Drop this member's
            // prepared scans on failure and let the ordinary active-section
            // pass reproduce the original error timing and scope.
            scans.unwrap_or_default()
        });
    }

    fn sketch(&self, name: &'link [u8]) -> Option<Sketch<'_, 'link>> {
        let sketches = self.sketches.as_ref()?;
        Some((sketches, sketches.slot(name)?))
    }

    fn estimates(&self) -> Option<bald_layout_bin_merge_core::sketch::NameEstimates<'link>> {
        self.sketches.as_ref().and_then(ScanSketches::estimates)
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
    record_order: bool,
) -> (ScanSec<'link, OFFSETS>, FragOrder<'link>) {
    debug_assert_eq!(OFFSETS, SHARDS + 1);
    let mut offsets = [0u32; OFFSETS];
    for sh in 0..SHARDS {
        offsets[sh + 1] = offsets[sh] + counts[sh];
    }
    // The scatter below writes in shard order, so letting it make the first
    // touch on virgin pages would fault them in random order. Prefault the
    // allocation sequentially instead, without memsetting records that are
    // overwritten below.
    let sorted = storage.with_arena(|arena| arena.slice_sparse_prefault::<FragScan>(v.len()));
    let mut order = (record_order && SHARDS == 1 << ORDER_SHARD_BITS)
        .then(|| storage.with_arena(|arena| arena.slice_uninit::<u16>(v.len())));
    let mut cursor = offsets;
    let mut in_off = 0u32;
    for (fi, &FragStage { h, h2, len }) in v.iter().enumerate() {
        let sh = shard_of::<SHARDS>(h);
        if let Some(order) = order.as_mut() {
            let len = len.min(u32::from(ORDER_LONG)) as u16;
            order[fi].write(len << ORDER_SHARD_BITS | sh as u16);
        }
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
                    h2,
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
    // SAFETY: the loop above wrote every fragment's order entry.
    let order = order.map(|order| unsafe { assume_init_prefix(order, v.len()) });
    // SAFETY: metadata teardown drops owned containers without reading borrowed input.
    let offsets = storage.with_arena(|arena| &*unsafe { arena.boxed_borrowed(offsets) });
    ((sorted, offsets), order)
}

/// Serve one merge section's scan from the warm-relink cache: walk the
/// file's blob for a record with this section index, and check the shard
/// count still matches. The tables are Pod slices into the cache mmap.
/// Also says whether the cached records carry their second hash.
fn cached_merge_scan<'link, const OFFSETS: usize>(
    cache_session: CacheRead<'link>,
    obj: &ObjectFile<'link>,
    section: SectionId,
) -> Option<(ScanSec<'link, OFFSETS>, bool)> {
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
    let width = rd(4)?;
    let hashed2 = width & MERGE_SCAN_HASHED2 as usize != 0;
    if width & !(MERGE_SCAN_HASHED2 as usize) != OFFSETS * size_of::<u32>() {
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
            return Some(((frags, offsets), hashed2));
        }
        off = fbytes.1;
    }
    None
}

// rustc-hash 2.1's 64-bit byte hash, with its 16-byte bulk rounds folded
// into the NUL scan so each string is read once. The test below pins this
// copy to FxHasher so a dependency update cannot make the small and large
// scan paths disagree about equal strings.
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

/// Length (including the first NUL), FxHash and second hash (see
/// `merge_hash2`) of that exact string.
#[cfg(target_pointer_width = "64")]
#[inline(always)]
fn scan_merge_string_hash<const H2: bool>(strings: MergeStringData<'_>) -> (usize, u64, u64) {
    let data = strings.bytes();
    let mut s0 = FX_MERGE_SEED1;
    let mut s1 = FX_MERGE_SEED2;
    let mut u0 = HASH2_SEED1;
    let mut u1 = HASH2_SEED2;
    let mut pos = 0usize;
    let finish = |len: usize, s0, s1, u0, u1| {
        (
            len,
            finish_merge_string_hash(data, len, s0, s1),
            if H2 {
                hash2_finish(data, len, u0, u1)
            } else {
                0
            },
        )
    };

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
                if H2 {
                    let t = hash2_block(u0, w0, w1);
                    u0 = u1;
                    u1 = t;
                }
                16 + z1
            };
            return finish(pos + rel + 1, s0, s1, u0, u1);
        }
        let t0 = merge_hash_mix(s0 ^ w0, FX_MERGE_ZERO_GUARD ^ w1);
        let t1 = merge_hash_mix(s1 ^ w2, FX_MERGE_ZERO_GUARD ^ w3);
        s0 = t0;
        s1 = t1;
        if H2 {
            u0 = hash2_block(u0, w0, w1);
            u1 = hash2_block(u1, w2, w3);
        }
        pos += 32;
    }

    while pos + 16 <= data.len() {
        // SAFETY: the loop guard bounds the 16-byte load.
        let (x, y, zero) = unsafe { load_merge_hash_scan_16(data.as_ptr().add(pos)) };
        if zero != 16 {
            return finish(pos + zero + 1, s0, s1, u0, u1);
        }
        let t = merge_hash_mix(s0 ^ x, FX_MERGE_ZERO_GUARD ^ y);
        s0 = s1;
        s1 = t;
        if H2 {
            let t = hash2_block(u0, x, y);
            u0 = u1;
            u1 = t;
        }
        pos += 16;
    }

    finish(strings.first_nul_from(pos) + 1, s0, s1, u0, u1)
}

#[cfg(not(target_pointer_width = "64"))]
#[inline(always)]
fn scan_merge_string_hash<const H2: bool>(strings: MergeStringData<'_>) -> (usize, u64, u64) {
    let data = strings.bytes();
    // Byte-at-a-time, as the 64-bit path's own tail scan already is: this
    // fallback exists for non-64-bit targets, and carrying a dependency for
    // it alone is not worth it.
    let len = strings.first_nul_from(0) + 1;
    let mut h = FxHasher::default();
    h.write(&data[..len]);
    (
        len,
        h.finish(),
        if H2 { merge_hash2(&data[..len]) } else { 0 },
    )
}

#[inline]
fn scan_merge_section_obj<'link, const SHARDS: usize, const OFFSETS: usize>(
    storage: &'link LinkStorage,
    cache_session: CacheRead<'link>,
    obj: &'link ObjectFile<'link>,
    section: SectionId,
    sketch: Option<Sketch<'_, 'link>>,
    hash2: bool,
) -> Result<ScanResult<'link, OFFSETS>> {
    // Warm path: the fragment boundaries, hashes (FxHasher — unkeyed,
    // deterministic), and shard sort are pure functions of the section
    // bytes, all pinned by the file's validated cache entry.
    if let Some((sec, hashed2)) = cached_merge_scan::<OFFSETS>(cache_session, obj, section) {
        if let Some((sketches, _)) = sketch {
            sketches.mark_incomplete();
        }
        return Ok((sec, true, hashed2, None));
    }
    let second = |b: &[u8]| if hash2 { merge_hash2(b) } else { 0 };
    let estimate = |h| {
        if let Some((sketches, slot)) = sketch {
            sketches.insert(slot, h);
        }
    };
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
    if shdr.sh_flags & SHF_STRINGS != 0 {
        let Some(strings) = MergeStringData::new(data) else {
            bail!(
                "{}: SHF_STRINGS merge section is not NUL-terminated",
                obj.name
            );
        };
        debug_assert!(std::ptr::eq(strings.bytes(), data));
        // Tiny sections (every object's `.comment`) use a plain byte loop:
        // setting up the fused word scanner costs more than the whole
        // section. Larger ones find each terminator while computing its
        // FxHash. This staging buffer dies after bucketing, so a Vec (sized
        // generously at one slot per 32 bytes) avoids a NUL-count pass.
        let mut v = Vec::with_capacity((data.len() / 32).max(4));
        let mut counts = [0u32; SHARDS];
        let mut start = 0usize;
        let unit = shdr.sh_entsize as usize;
        if unit > 1 {
            for (index, bytes) in data.chunks_exact(unit).enumerate() {
                let pos = (index + 1) * unit - 1;
                if bytes.iter().all(|&b| b == 0) {
                    let h = hash(&data[start..=pos]);
                    v.push(FragStage {
                        h,
                        h2: second(&data[start..=pos]),
                        len: (pos + 1 - start) as u32,
                    });
                    counts[shard_of::<SHARDS>(h)] += 1;
                    estimate(h);
                    start = pos + 1;
                }
            }
        } else if data.len() < 128 {
            for (pos, &b) in data.iter().enumerate() {
                if b == 0 {
                    let h = hash(&data[start..=pos]);
                    v.push(FragStage {
                        h,
                        h2: second(&data[start..=pos]),
                        len: (pos + 1 - start) as u32,
                    });
                    counts[shard_of::<SHARDS>(h)] += 1;
                    estimate(h);
                    start = pos + 1;
                }
            }
        } else {
            while start < data.len() {
                // Every suffix retains the sentinel proven by `strings`.
                let (len, h, h2) = if hash2 {
                    scan_merge_string_hash::<true>(strings.suffix(start))
                } else {
                    scan_merge_string_hash::<false>(strings.suffix(start))
                };
                v.push(FragStage {
                    h,
                    h2,
                    len: len as u32,
                });
                counts[shard_of::<SHARDS>(h)] += 1;
                estimate(h);
                start += len;
            }
        }
        let (sec, order) = bucket_by_shard::<SHARDS, OFFSETS>(storage, &v, counts, hash2);
        Ok((sec, false, hash2, order))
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
                h2: second(&data[pos..pos + entsize]),
                len: entsize as u32,
            };
            counts[shard_of::<SHARDS>(h)] += 1;
            estimate(h);
        }
        let (sec, order) = bucket_by_shard::<SHARDS, OFFSETS>(storage, v, counts, hash2);
        Ok((sec, false, hash2, order))
    }
}

/// Split each mergeable section into fragments (NUL-terminated strings or
/// fixed-size records), hash each, and counting-sort the section's fragments
/// by shard, stably, so first-occurrence dedup order is preserved.
///
/// Cache recording is left to the caller, which records the whole batch
/// under one pair of locks; each result says whether it came from the cache.
fn scan_merge_sections<'link, const SHARDS: usize, const OFFSETS: usize>(
    storage: &'link LinkStorage,
    cache_session: CacheRead<'link>,
    files: &[FileRef<'link>],
    merge_inputs: &[InputSectionId],
    hash2: bool,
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
    let total_bytes = if enough_sections {
        merge_input_bytes(files, merge_inputs)
    } else {
        0
    };
    let whole_enabled = bald_performance_policy::merge::PRODUCTION
        .whole_dedup(merge_inputs.len(), total_bytes)
        && !files
            .iter()
            .any(|file| file.section_features.has_gnu_mbind());
    if !whole_enabled {
        let sections = par_collect_ok(merge_inputs.par_iter().map(|&section| {
            scan_merge_section_obj::<SHARDS, OFFSETS>(
                storage,
                cache_session,
                files[section.file().index()],
                section.section(),
                None,
                hash2,
            )
        }))?;
        return Ok(ScannedSections {
            sections,
            representatives: (0..merge_inputs.len())
                .map(MergeInputId::from_usize_unchecked)
                .collect(),
            estimates: None,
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
                    align: obj.section_geometry(section.section().index()).1,
                    data,
                })
            },
        ))?;
        let mut whole: HashTable<WholeEntry> = HashTable::new();
        let mut representatives = Vec::with_capacity(keys.len());
        let mut scan_indices = Vec::with_capacity(keys.len());
        let mut unique = Vec::new();
        for (si, key) in keys.iter().enumerate() {
            // Serial and in order: fetch a coming section's bytes while this
            // one is compared, so the cold loads overlap instead of queueing.
            #[cfg(target_arch = "x86_64")]
            if let Some(ahead) = keys.get(si + 8) {
                // SAFETY: prefetching never faults; the pointer is a live slice.
                unsafe {
                    core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T0 }>(
                        ahead.data.as_ptr().cast(),
                    );
                }
            }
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
    let unique_scans: Vec<ScanResult<'link, OFFSETS>> =
        par_collect_ok(unique.par_iter().map(|&si| {
            let section = merge_inputs[si.index()];
            scan_merge_section_obj::<SHARDS, OFFSETS>(
                storage,
                cache_session,
                files[section.file().index()],
                section.section(),
                None,
                hash2,
            )
        }))?;
    let sections = representatives
        .iter()
        .zip(scan_indices)
        .enumerate()
        .map(|(si, (&rep, scan))| {
            if si != rep.index() {
                let section = merge_inputs[si];
                if let Some((sec, hashed2)) = cached_merge_scan::<OFFSETS>(
                    cache_session,
                    files[section.file().index()],
                    section.section(),
                ) {
                    return (sec, true, hashed2, None);
                }
            }
            unique_scans[scan.index()]
        })
        .collect();
    Ok(ScannedSections {
        sections,
        representatives,
        estimates: None,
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
    let total_bytes = merge_input_bytes(files, merge_inputs);
    if bald_performance_policy::merge::PRODUCTION.whole_dedup(merge_inputs.len(), total_bytes) {
        return scan_merge_sections::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
            storage,
            cache_session,
            files,
            merge_inputs,
            pipeline.hash2,
        );
    }
    // Small lazy archives can accompany giant eager merge inputs. Their
    // early byte estimate must not disable recorded second hashes globally.
    let hash2 = pipeline.hash2
        || bald_performance_policy::merge::PRODUCTION.second_hash_for_merge(total_bytes);
    // Most sections arrive scanned from the archive parse; the rest (loose
    // objects on the command line, typically) cluster in one stretch of the
    // input order. Short chunks keep that stretch from landing on one worker:
    // ClickHouse debug rescans 486 MB here, which took 120 ms nearly alone.
    let sections = par_collect_ok(merge_inputs.par_iter().with_max_len(16).map(
        |&section| -> Result<LargeScan<'link>> {
            if let Some(&loaded_idx) = loaded_indices.get(section.file().index())
                && let Some(scan) = pipeline.get(loaded_idx, section.section())
                && (!hash2 || scan.2)
            {
                return Ok(scan);
            }
            let obj = files[section.file().index()];
            let name = obj.section_name(&obj.sections[section.section().index()]);
            scan_merge_section_obj::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
                storage,
                cache_session,
                obj,
                section.section(),
                pipeline.sketch(output_name(name)),
                hash2,
            )
        },
    ))?;
    Ok(ScannedSections {
        sections,
        representatives: (0..merge_inputs.len())
            .map(MergeInputId::from_usize_unchecked)
            .collect(),
        estimates: pipeline.estimates(),
    })
}

fn merge_input_bytes(files: &[FileRef], merge_inputs: &[InputSectionId]) -> u64 {
    merge_inputs
        .iter()
        .map(|&section| files[section.file().index()].sections[section.section().index()].sh_size)
        .sum()
}

pub fn scan_merge_sections_dispatch<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRead<'link>,
    files: &[FileRef<'link>],
    merge_inputs: &[InputSectionId],
) -> Result<ScannedSectionsAny<'link>> {
    validate_merge_id_capacity(merge_inputs.len())?;
    let policy = bald_performance_policy::merge::PRODUCTION;
    let bytes = merge_input_bytes(files, merge_inputs);
    if policy.large_shards(bytes) {
        scan_merge_sections::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
            storage,
            cache_session,
            files,
            merge_inputs,
            policy.second_hash_for_merge(bytes),
        )
        .map(ScannedSectionsAny::Large)
    } else {
        scan_merge_sections::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(
            storage,
            cache_session,
            files,
            merge_inputs,
            false,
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
    // No extracted member contributes a merge section. Any populated slots
    // then describe discarded speculative work; keep the ordinary small route.
    if merge_inputs
        .iter()
        .all(|section| files[section.file().index()].origin.extraction_order() == 0)
    {
        return scan_merge_sections::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(
            storage,
            cache_session,
            files,
            merge_inputs,
            false,
        )
        .map(ScannedSectionsAny::Small);
    }
    // Pipeline availability follows the current archive population. Its filled
    // slots do not: retained selection bypasses speculative parsing, and an
    // ordered replay can discard a member that was already scanned. Keep the
    // shard regime independent of either history so merge order and suffix
    // folding match a scratch link without rescanning populated slots.
    scan_merge_sections_large_pipelined(
        storage,
        cache_session,
        files,
        merge_inputs,
        loaded_indices,
        pipeline,
    )
    .map(ScannedSectionsAny::Large)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipeline_sketches_report_only_complete_recorded_populations() {
        for archive_bytes in [
            0,
            (32 << 20) - 1,
            32 << 20,
            (1 << 30) - 1,
            1 << 30,
            u64::MAX,
        ] {
            let pipeline = MergePipeline::new(4, DebugOutput::Keep, archive_bytes);
            let sketch = pipeline.sketch(b".debug_str");
            if archive_bytes < 1 << 30 {
                assert!(sketch.is_none());
                assert!(pipeline.estimates().is_none());
            } else {
                let (sketches, slot) = sketch.unwrap();
                sketches.insert(slot, 0x123456789abcdef0);
                let estimates = pipeline.estimates().unwrap();
                assert_eq!(estimates.len(), 1);
                assert_eq!(estimates[0].0, b".debug_str");
                assert_eq!(estimates[0].1.len(), LARGE_MERGE_SHARDS);
                assert!(estimates[0].1.iter().any(|s| s.capacity() != 0));
                sketches.mark_incomplete();
                assert!(pipeline.estimates().is_none());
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

            let validated = MergeStringData::new(&data).unwrap();
            let (got_len, got_hash, got_hash2) = scan_merge_string_hash::<true>(validated);
            let (_, plain_hash, _) = scan_merge_string_hash::<false>(validated);
            assert_eq!(plain_hash, got_hash, "length {len}");
            let mut expected = FxHasher::default();
            expected.write(&data[..len]);
            assert_eq!(got_len, len, "length {len}");
            assert_eq!(got_hash, expected.finish(), "length {len}");
            assert_eq!(got_hash2, merge_hash2(&data[..len]), "length {len}");
        }
    }

    #[test]
    fn merge_string_data_requires_a_final_nul() {
        assert!(MergeStringData::new(b"").is_none());
        assert!(MergeStringData::new(b"unterminated").is_none());
        assert!(MergeStringData::new(b"terminated\0").is_some());
    }
}
