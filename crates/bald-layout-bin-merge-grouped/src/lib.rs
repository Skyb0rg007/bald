//! Giant-link SHF_MERGE scan and dedup over groups of consecutive input
//! sections, the way Wild's string merger works: each group's fragments are
//! hashed once into per-shard runs, each shard walks the groups in input
//! order, and results land by fragment index, so each section's fragment
//! table is one sequential pass rather than a scatter.
//!
//! Output is that of the per-section route: the same hashes and shards, the
//! same first-occurrence order within (output name, shard), the same probe
//! table, alignment rule and per-section write coalescing.
use anyhow::Result;
use rayon::prelude::*;

use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_merge_core::long_table::Table as LongTable;
use bald_layout_bin_merge_core::{DEDUP_OWNED, LARGE_MERGE_SHARDS, dedup_result, shard_of};
use bald_layout_bin_merge_scan::for_each_fragment;
use bald_layout_merge_types::{MergeFrag, MergeWrite};
use bald_parallel_write::{UninitVec, assume_init_mut};

const SHARDS: usize = LARGE_MERGE_SHARDS;
/// Input bytes per scan group: enough to amortize a group's setup and the
/// shards' walk over the groups, few enough to spread across the pool.
const GROUP_BYTES: u64 = 256 << 10;
/// A fragment's per-index word: its length above the shard's five bits.
const SHARD_BITS: u32 = SHARDS.trailing_zeros();
const _: () = assert!(1 << SHARD_BITS == SHARDS);
const MAX_LEN: u32 = u32::MAX >> SHARD_BITS;

#[derive(Clone, Copy)]
struct Rec {
    h: u64,
    h2: u64,
    len: u32,
    in_off: u32,
    input: u32,
    fragment: u32,
}

struct Group {
    shards: Vec<Vec<Rec>>,
    meta: Vec<u32>,
    counts: Vec<u32>,
}

/// Every merge input's fragments, grouped and hashed.
pub struct Grouped {
    groups: Vec<Group>,
    /// Each merge input's first fragment index, plus the total.
    frag_start: Vec<usize>,
    /// Per fragment, in input order: its length above its shard.
    meta: Vec<u32>,
}

impl Grouped {
    #[inline]
    pub fn fragments(&self, input: usize) -> usize {
        self.frag_start[input + 1] - self.frag_start[input]
    }
}

/// Scan `merge_inputs` in groups. `None` when a fragment is too long for the
/// per-fragment word, which the per-section route then handles.
pub fn scan(files: &[FileRef<'_>], merge_inputs: &[InputSectionId], hash2: bool) -> Result<Option<Grouped>> {
    let mut bounds = vec![0usize];
    let mut bytes = 0u64;
    for (index, section) in merge_inputs.iter().enumerate() {
        bytes += files[section.file().index()].sections[section.section().index()].sh_size;
        if bytes >= GROUP_BYTES {
            bounds.push(index + 1);
            bytes = 0;
        }
    }
    if *bounds.last().unwrap() != merge_inputs.len() {
        bounds.push(merge_inputs.len());
    }
    let groups: Vec<Option<Group>> = bounds
        .par_windows(2)
        .map(|range| scan_group(files, merge_inputs, range[0]..range[1], hash2))
        .collect::<Result<_>>()?;
    let Some(groups) = groups.into_iter().collect::<Option<Vec<Group>>>() else {
        return Ok(None);
    };
    let mut frag_start = Vec::with_capacity(merge_inputs.len() + 1);
    let mut group_start = Vec::with_capacity(groups.len());
    let mut at = 0usize;
    for group in &groups {
        group_start.push(at);
        for &count in &group.counts {
            frag_start.push(at);
            at += count as usize;
        }
    }
    frag_start.push(at);
    let mut meta = UninitVec::<u32>::new(at);
    let writer = meta.writer();
    groups.par_iter().zip(&group_start).for_each(|(group, &start)| {
        for (index, &word) in group.meta.iter().enumerate() {
            // SAFETY: groups own disjoint, consecutive fragment ranges.
            unsafe { writer.write(start + index, word) };
        }
    });
    // SAFETY: the groups' ranges cover every fragment index exactly once.
    let meta = unsafe { meta.assume_init() };
    Ok(Some(Grouped { groups, frag_start, meta }))
}

fn scan_group(
    files: &[FileRef<'_>],
    merge_inputs: &[InputSectionId],
    inputs: std::ops::Range<usize>,
    hash2: bool,
) -> Result<Option<Group>> {
    let mut shards: Vec<Vec<Rec>> = (0..SHARDS).map(|_| Vec::new()).collect();
    let mut meta = Vec::new();
    let mut counts = Vec::with_capacity(inputs.len());
    let mut too_long = false;
    for input in inputs {
        let section = merge_inputs[input];
        let (mut fragment, mut in_off) = (0u32, 0u32);
        for_each_fragment(files[section.file().index()], section.section(), hash2, |h, h2, len| {
            let shard = shard_of::<SHARDS>(h);
            too_long |= len > MAX_LEN;
            meta.push(len << SHARD_BITS | shard as u32);
            shards[shard].push(Rec { h, h2, len, in_off, input: input as u32, fragment });
            fragment += 1;
            in_off = in_off.wrapping_add(len);
        })?;
        counts.push(fragment);
    }
    Ok((!too_long).then_some(Group { shards, meta, counts }))
}

/// One shard's deduped bytes, alignment and unique writes per output name.
pub struct ShardOut<'link> {
    pub sizes: Vec<u64>,
    pub aligns: Vec<u64>,
    pub writes: Option<Vec<Vec<MergeWrite<'link>>>>,
}

/// Each merge input's output-name index, alignment and bytes.
#[derive(Clone, Copy)]
pub struct Inputs<'a, 'link> {
    pub name: &'a [u32],
    pub align: &'a [u64],
    pub data: &'a [&'link [u8]],
}

/// Deduplicate every fragment, first occurrence first within each (output
/// name, shard). Returns each fragment's result word (see `DEDUP_OWNED`) by
/// fragment index, and each shard's totals.
pub fn dedup<'link>(
    grouped: &Grouped,
    inputs: Inputs<'_, 'link>,
    capacity: &[usize],
    keep_writes: bool,
) -> (Vec<u32>, Vec<ShardOut<'link>>) {
    let nnames = capacity.len();
    let mut results = UninitVec::<u32>::new(grouped.meta.len());
    let writer = results.writer();
    let shards: Vec<ShardOut<'link>> = (0..SHARDS)
        .into_par_iter()
        .map(|sh| {
            let mut tables: Vec<LongTable<'link>> = capacity.iter().map(|&n| LongTable::with_capacity(n)).collect();
            let mut sizes = vec![0u64; nnames];
            let mut aligns = vec![1u64; nnames];
            let mut writes = keep_writes.then(|| capacity.iter().map(|&n| Vec::with_capacity(n)).collect::<Vec<_>>());
            let (mut current, mut name, mut align, mut first_write) = (u32::MAX, 0usize, 1u64, 0usize);
            for group in &grouped.groups {
                let recs = &group.shards[sh];
                for (index, rec) in recs.iter().enumerate() {
                    if let Some(next) = recs.get(index + 8) {
                        tables[inputs.name[next.input as usize] as usize].prefetch(next.h);
                    }
                    if rec.input != current {
                        // A section's run: its name, alignment and the write
                        // records it may coalesce, as one per-section call.
                        current = rec.input;
                        name = inputs.name[current as usize] as usize;
                        align = inputs.align[current as usize];
                        aligns[name] = aligns[name].max(align);
                        first_write = writes.as_ref().map_or(0, |writes| writes[name].len());
                    }
                    let start = rec.in_off as usize;
                    let fragment = &inputs.data[current as usize][start..start + rec.len as usize];
                    let local = &mut sizes[name];
                    let (out, owned) = if align == 1 {
                        tables[name].get_or_insert::<false>((rec.h, rec.h2), fragment, 1, local)
                    } else {
                        tables[name].get_or_insert::<true>((rec.h, rec.h2), fragment, align, local)
                    };
                    if owned && let Some(writes) = writes.as_mut() {
                        let write = MergeWrite::new(fragment, out as u32);
                        // SAFETY: records since `first_write` come from this
                        // input section's bytes alone.
                        unsafe { write.push_coalesced(&mut writes[name], first_write) };
                    }
                    let slot = grouped.frag_start[current as usize] + rec.fragment as usize;
                    // SAFETY: each fragment is in exactly one shard's run, so
                    // this shard is its slot's only writer.
                    unsafe { writer.write(slot, dedup_result(out, owned)) };
                }
            }
            ShardOut { sizes, aligns, writes }
        })
        .collect();
    // SAFETY: every fragment's record was in one shard, which wrote its slot.
    (unsafe { results.assume_init() }, shards)
}

/// Each merge input's fragment table in input order, with shard-local
/// output offsets (binning's finish adds the shard bases).
#[expect(clippy::mut_from_ref, reason = "each table is a fresh, disjoint allocation from the link arena")]
pub fn tables<'link>(storage: &'link LinkStorage, grouped: &Grouped, results: &[u32]) -> Vec<&'link mut [MergeFrag]> {
    (0..grouped.frag_start.len() - 1)
        .into_par_iter()
        .map(|input| {
            let range = grouped.frag_start[input]..grouped.frag_start[input + 1];
            let slots = storage.with_arena(|arena| arena.slice_uninit::<MergeFrag>(range.len()));
            let mut in_off = 0u32;
            for (slot, index) in slots.iter_mut().zip(range) {
                let word = grouped.meta[index];
                let len = word >> SHARD_BITS;
                let result = results[index];
                slot.write(MergeFrag {
                    discarded: false,
                    in_off,
                    out_off: result & !DEDUP_OWNED,
                    len,
                    owned: result & DEDUP_OWNED != 0,
                    shard: (word & (SHARDS as u32 - 1)) as u8,
                });
                in_off = in_off.wrapping_add(len);
            }
            // SAFETY: the loop wrote every slot of the table.
            unsafe { assume_init_mut(slots) }
        })
        .collect()
}
