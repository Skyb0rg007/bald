//! SHF_MERGE inputs inside script sections, merged as GNU ld merges them
//! (BFD's `merge.c`): within one output section, the inputs of one class —
//! the same merge flags, entry size and alignment — become one block of
//! distinct entries, in input order (files, then sections), where the
//! script placed the first of them. A string that ends another one is kept only as that
//! other string's tail.

use anyhow::Result;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{SHF_MERGE, SHF_STRINGS};
use bald_error::InternalErrorExt as _;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::{
    FragMap, MergeFrag, MergeMapId, MergeWrite, MergeWritePlan, OutputSection, OutputSectionId,
};
use bald_layout_placement::{MERGE_SEC, Placement};
use bald_layout_script_types::{ScriptItem, ScriptMergeBlock, ScriptSecPlan};
use rayon::prelude::{IntoParallelIterator, ParallelIterator, ParallelSliceMut};
use rustc_hash::FxHashMap;
use std::cmp::Ordering;

mod dedup;
use bald_script_merge_live as live;

/// A block whose contents are known but not yet its offset.
pub struct PendingBlock<'link> {
    out_sec: OutputSectionId,
    /// Each member and its fragments, at offsets relative to the block.
    members: Vec<(InputSectionId, &'link mut [MergeFrag])>,
    writes: Vec<MergeWrite<'link>>,
}

/// The inputs of one class in one section, with their items.
struct Class<'link> {
    members: Vec<(usize, InputSectionId, &'link [u8])>,
    entsize: u64,
    align: u64,
    strings: bool,
}

/// Merge the mergeable inputs of every plan: the item of each class's first
/// input becomes the block, the others' items go, and every member's
/// placement names its fragment map, numbered from `first_map` in the
/// order [`finish`] builds them. `script` is `None` in a relocatable
/// link, which merges nothing, as in ld.
pub struct Policy<'a, 'link> {
    pub script: Option<&'a bald_script_sections::Sections>,
    pub gc: Option<(
        &'a bald_resolve_types::Resolution<'link>,
        &'a [bald_gc_edges::merge::MergeRoot],
    )>,
}
pub fn plan<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    outsecs: &mut [OutputSection],
    plans: &mut Vec<ScriptSecPlan>,
    placements: &mut [&mut [Placement]],
    first_map: usize,
    policy: Policy<'_, 'link>,
) -> Result<Vec<PendingBlock<'link>>> {
    let Policy { script, gc } = policy;
    let mut blocks = Vec::new();
    let Some(script) = script else {
        return Ok(blocks);
    };
    // A replacing script's orphans are laid out by the walk too; one made
    // of mergeable inputs gets a body to merge them in.
    if script.insert().is_none() {
        orphan_plans(files, outsecs, plans, placements);
    }
    let mut live = gc
        .map(|(resolution, roots)| live::Live::new(files, resolution, placements, roots))
        .transpose()?;
    if let Some(live) = &mut live {
        for plan in plans.iter() {
            for item in &plan.items {
                if let ScriptItem::Input { section, .. } = item {
                    let obj = files[section.file().index()];
                    let header = &obj.sections[section.section().index()];
                    if matches!(
                        script.place(
                            obj.origin.source(obj.name),
                            obj.section_name(header),
                            header.sh_flags
                        ),
                        Some(bald_script_sections::Place::Into { keep: true, .. })
                    ) {
                        live.whole(*section);
                    }
                }
            }
        }
    }
    let mut next_map = first_map;
    for plan in plans.iter_mut() {
        if outsecs[plan.out_sec].is_nobits() {
            continue;
        }
        let mut classes: FxHashMap<(u64, u64, u64), usize> = FxHashMap::default();
        let mut found: Vec<Class<'link>> = Vec::new();
        let mut gone = vec![false; plan.items.len()];
        let mut compact = false;
        for (index, item) in plan.items.iter().enumerate() {
            let ScriptItem::Input {
                section, advance, ..
            } = *item
            else {
                continue;
            };
            let obj = files[section.file().index()];
            let shndx = section.section().index();
            let shdr = &obj.sections[shndx];
            if shdr.sh_flags & SHF_MERGE == 0 {
                continue;
            }
            let data = obj.section_bytes(shndx)?;
            if live
                .as_ref()
                .is_some_and(|live| !live.keeps(files, section, 0, data.len() as u64, script.lld))
            {
                gone[index] = true;
                compact = true;
                placements[section.file().index()][shndx] = Placement {
                    out_sec: bald_layout_placement::DROPPED,
                    offset: 0,
                };
                continue;
            }
            let align = obj.section_geometry(shndx).1;
            let entsize = shdr.sh_entsize;
            let strings = shdr.sh_flags & SHF_STRINGS != 0;
            // ld's sanity check: characters narrower than the alignment
            // must be a power of two wide, and the alignment must divide
            // wider entries.
            if advance != data.len() as u64
                || !bald_merge_eligibility::is_mergeable(
                    shdr,
                    data,
                    !obj.relas_for(shndx)?.is_empty(),
                )
                || (entsize < align && (!entsize.is_power_of_two() || !strings))
                || (entsize > align && !entsize.is_multiple_of(align))
            {
                continue;
            }
            let key = (shdr.sh_flags & (SHF_MERGE | SHF_STRINGS), entsize, align);
            let class = *classes.entry(key).or_insert_with(|| {
                found.push(Class {
                    members: Vec::new(),
                    entsize,
                    align,
                    strings,
                });
                found.len() - 1
            });
            found[class].members.push((index, section, data));
        }
        for mut class in found {
            // ld merges a class in input order, files then sections, into
            // the first of them, wherever the script placed that one.
            class.members.sort_by_key(|&(_, section, _)| section);
            let item = class.members[0].0;
            for &(other, _, _) in &class.members[1..] {
                gone[other] = true;
                compact = true;
            }
            let (block, size) = merge(
                storage,
                plan.out_sec,
                &class,
                files,
                live.as_ref(),
                script.lld,
            )?;
            for &(_, section, _) in &class.members {
                let placement = placements
                    .get_mut(section.file().index())
                    .and_then(|file| file.get_mut(section.section().index()))
                    .internal_context("internal error: merged input section is missing")?;
                *placement = Placement {
                    out_sec: MERGE_SEC,
                    offset: 0,
                };
                placement.set_merge_map(MergeMapId::from_usize_unchecked(next_map));
                next_map += 1;
            }
            outsecs[plan.out_sec].inputs.add_merged();
            plan.address_sensitive = true;
            plan.items[item] = ScriptItem::Merged {
                block: u32::try_from(blocks.len())
                    .internal_context("internal error: too many merged blocks")?,
                align: class.align,
                size,
            };
            blocks.push(block);
        }
        let mut index = 0;
        if compact {
            let mut removed = vec![0; gone.len() + 1];
            for (index, gone) in gone.iter().enumerate() {
                removed[index + 1] = removed[index] + usize::from(*gone);
            }
            for group in &mut plan.order_groups {
                if let bald_layout_script_types::ScriptOrderGroup::Sorted(sorted) = group {
                    let start = sorted.range.start;
                    let mut key = 0;
                    sorted.keys.retain(|_| {
                        let keep = !gone[start + key];
                        key += 1;
                        keep
                    });
                }
                let range = group.range_mut();
                let start = range.start;
                range.start -= removed[start];
                range.end -= removed[range.end];
            }
        }
        plan.items.retain(|_| {
            index += 1;
            !gone[index - 1]
        });
    }
    Ok(blocks)
}

/// Bodies for the output sections no plan describes whose every input is
/// mergeable, listing the inputs where binning placed them.
fn orphan_plans(
    files: &[FileRef<'_>],
    outsecs: &[OutputSection],
    plans: &mut Vec<ScriptSecPlan>,
    placements: &[&mut [Placement]],
) {
    let mut candidate: Vec<bool> = outsecs.iter().map(|o| !o.is_nobits()).collect();
    for plan in plans.iter() {
        candidate[plan.out_sec.index()] = false;
    }
    let mut members: Vec<Vec<(u64, InputSectionId)>> = vec![Vec::new(); outsecs.len()];
    for (file, table) in placements.iter().enumerate() {
        for (shndx, placement) in table.iter().enumerate() {
            let Some(out) = placement.out_sec.output_section() else {
                continue;
            };
            if !candidate[out.index()] {
                continue;
            }
            if files[file].sections[shndx].sh_flags & SHF_MERGE == 0 {
                candidate[out.index()] = false;
                continue;
            }
            let section = InputSectionId::from_usize_unchecked(file, shndx);
            members[out.index()].push((placement.offset, section));
        }
    }
    for (index, mut inputs) in members.into_iter().enumerate() {
        if !candidate[index] || inputs.is_empty() {
            continue;
        }
        inputs.sort_unstable();
        let items = inputs
            .into_iter()
            .map(|(_, section)| {
                let obj = files[section.file().index()];
                let (size, align) = obj.section_geometry(section.section().index());
                ScriptItem::Input {
                    section,
                    align,
                    advance: size,
                    zero: obj.sections[section.section().index()].sh_type
                        == bald_elf_types::SHT_NOBITS,
                }
            })
            .collect();
        plans.push(ScriptSecPlan {
            address_sensitive: true,
            input_policy: 0,
            memory_eligible: outsecs[index].flags & bald_elf_types::SHF_ALLOC != 0,
            zero_contents: false,
            out_sec: OutputSectionId::from_usize_unchecked(index),
            subalign: None,
            items,
            order_groups: Vec::new(),
        });
    }
}

struct Entry<'link> {
    bytes: &'link [u8],
    align: u64,
    offset: u64,
    /// The kept string this one is the tail of.
    tail_of: Option<usize>,
}

/// One class's block and its size.
fn merge<'link>(
    storage: &'link LinkStorage,
    out_sec: OutputSectionId,
    class: &Class<'link>,
    files: &[FileRef<'link>],
    live: Option<&live::Live>,
    lld: bool,
) -> Result<(PendingBlock<'link>, u64)> {
    let live = live.filter(|live| {
        class
            .members
            .iter()
            .any(|&(_, section, _)| !live.whole_input(files, section, lld))
    });
    if live.is_some() {
        merge_filtered::<true>(storage, out_sec, class, files, live, lld)
    } else {
        merge_filtered::<false>(storage, out_sec, class, files, None, lld)
    }
}

fn merge_filtered<'link, const GC: bool>(
    storage: &'link LinkStorage,
    out_sec: OutputSectionId,
    class: &Class<'link>,
    files: &[FileRef<'link>],
    live: Option<&live::Live>,
    lld: bool,
) -> Result<(PendingBlock<'link>, u64)> {
    let Class {
        ref members,
        entsize,
        align,
        strings,
        ..
    } = *class;
    // ld pads the block as the inputs were padded, if every one was.
    let padded = members
        .iter()
        .all(|&(_, _, data)| (data.len() as u64).is_multiple_of(align));
    let inputs: Vec<&'link [u8]> = members.iter().map(|&(_, _, data)| data).collect();
    let found = dedup::find(&inputs, entsize, align, strings);
    let firsts: Vec<usize> = found.entries.iter().map(|d| d.first).collect();
    let mut entries: Vec<Entry<'link>> = found
        .entries
        .into_iter()
        .map(|d| Entry {
            bytes: d.bytes,
            align: d.align,
            offset: 0,
            tail_of: None,
        })
        .collect();
    let mut kept = if GC {
        vec![false; entries.len()]
    } else {
        Vec::new()
    };
    if GC && let Some(live) = live {
        for segment in &found.segments {
            for (&(offset, len), &entry) in segment.copies.iter().zip(&segment.entries) {
                kept[entry as usize] |= live.keeps(
                    files,
                    members[segment.input].1,
                    offset as u64,
                    len as u64,
                    lld,
                );
            }
        }
    }
    if strings {
        merge_tails::<GC>(&mut entries, entsize, &kept);
    }
    let mut size = 0;
    for (_, entry) in entries
        .iter_mut()
        .enumerate()
        .filter(|(i, e)| (!GC || kept[*i]) && e.tail_of.is_none())
    {
        size = align_up(size, entry.align);
        entry.offset = size;
        size += entry.bytes.len() as u64;
    }
    for i in 0..entries.len() {
        if (!GC || kept[i])
            && let Some(whole) = entries[i].tail_of
        {
            entries[i].offset = entries[whole].offset
                + (entries[whole].bytes.len() - entries[i].bytes.len()) as u64;
        }
    }
    if padded {
        size = align_up(size, align);
    }
    if size > u64::from(u32::MAX) {
        return Err(bald_error::unsupported(
            "a script section's merged block is larger than 4 GiB",
        ));
    }
    // A copy owns its entry's bytes if it is the entry's first copy and the
    // entry is no other's tail.
    let entries_ref = &entries;
    // Each input's table, in link storage, filled segment by segment.
    let mut lens = vec![0; members.len()];
    for segment in &found.segments {
        lens[segment.input] += segment.copies.len();
    }
    let mut frags: Vec<&'link mut [MergeFrag]> = lens
        .iter()
        .map(|&len| storage.with_arena(|arena| arena.slice_zeroed(len)))
        .collect();
    let mut pieces = Vec::with_capacity(found.segments.len());
    let mut rest: Vec<&mut [MergeFrag]> = frags.iter_mut().map(|f| &mut **f).collect();
    for segment in &found.segments {
        let slot = std::mem::take(&mut rest[segment.input]);
        let (piece, tail) = slot.split_at_mut(segment.copies.len());
        rest[segment.input] = tail;
        pieces.push((segment, piece));
    }
    pieces.into_par_iter().for_each(|(segment, piece)| {
        let copies = segment.copies.iter().zip(&segment.entries).enumerate();
        for ((i, (&(in_off, len), &entry)), frag) in copies.zip(piece.iter_mut()) {
            let entry = entry as usize;
            *frag = MergeFrag {
                discarded: GC && !kept[entry],
                in_off,
                out_off: entries_ref[entry].offset as u32,
                len,
                owned: (!GC || kept[entry])
                    && entries_ref[entry].tail_of.is_none()
                    && firsts[entry] == segment.base + i,
                shard: 0,
            };
        }
    });
    let members = members
        .iter()
        .zip(frags)
        .map(|(&(_, section, _), frags)| (section, frags))
        .collect();
    let writes = entries
        .iter()
        .enumerate()
        .filter(|(i, e)| (!GC || kept[*i]) && e.tail_of.is_none())
        .map(|(_, e)| MergeWrite::new(e.bytes, e.offset as u32))
        .collect();
    Ok((
        PendingBlock {
            out_sec,
            members,
            writes,
        },
        size,
    ))
}

/// ld's `merge_strings`: sort the strings by their reversed text, and a
/// string that ends the one after it, at an offset its alignment allows,
/// becomes that one's tail.
fn merge_tails<'link, const GC: bool>(entries: &mut [Entry<'link>], entsize: u64, kept: &[bool]) {
    if entries.is_empty() {
        return;
    }
    let first = entries[0].align;
    let common = entries.iter().all(|e| e.align == first);
    let by_tail_alignment = common && first > entsize;
    let text = |e: &Entry<'link>| -> &'link [u8] { &e.bytes[..e.bytes.len() - entsize as usize] };
    let mut order: Vec<usize> = (0..entries.len()).filter(|&i| !GC || kept[i]).collect();
    order.par_sort_by(|&a, &b| {
        let (a, b) = (&entries[a], &entries[b]);
        let (ta, tb) = (text(a), text(b));
        let mask = a.align as usize - 1;
        let by_alignment = if by_tail_alignment {
            (ta.len() & mask).cmp(&(tb.len() & mask))
        } else {
            Ordering::Equal
        };
        by_alignment
            .then_with(|| ta.iter().rev().cmp(tb.iter().rev()))
            .then(ta.len().cmp(&tb.len()))
    });
    let mut whole = order[order.len() - 1];
    for &candidate in order[..order.len() - 1].iter().rev() {
        let (w, c) = (&entries[whole], &entries[candidate]);
        if w.align >= c.align
            && w.bytes.len() > c.bytes.len()
            && ((w.bytes.len() - c.bytes.len()) as u64).is_multiple_of(c.align)
            && w.bytes.ends_with(c.bytes)
        {
            entries[candidate].tail_of = Some(whole);
        } else {
            whole = candidate;
        }
    }
}

/// Build the fragment maps of `blocks`, now that the replay put them at
/// `bases`, after the link's other maps (`merge` must hold `first_map` of
/// them), and add their writes when the link writes merges from a plan.
pub fn finish<'link>(
    storage: &'link LinkStorage,
    blocks: Vec<PendingBlock<'link>>,
    bases: &[(u32, u64)],
    outsecs: &[OutputSection],
    merge: &mut Vec<FragMap<'link>>,
    merge_inputs: &mut Vec<InputSectionId>,
    merge_writes: &mut MergeWritePlan<'link>,
) -> Result<Vec<ScriptMergeBlock>> {
    let mut done = Vec::with_capacity(blocks.len());
    for (id, block) in blocks.into_iter().enumerate() {
        let base = bases
            .iter()
            .find(|&&(b, _)| b as usize == id)
            .map(|&(_, base)| base)
            .internal_context("internal error: a merged block was not replayed")?;
        let start = merge.len();
        let shift = u32::try_from(base)
            .internal_context("internal error: merged block offset overflows")?;
        for (section, frags) in block.members {
            for f in frags.iter_mut() {
                f.out_off = f
                    .out_off
                    .checked_add(shift)
                    .internal_context("internal error: merged fragment offset overflows")?;
            }
            merge.push(FragMap::new(storage, block.out_sec, frags, false));
            merge_inputs.push(section);
        }
        let group = match block.writes.first() {
            Some(first) if !merge_writes.is_empty() => {
                let first = first.out_off;
                let writes = block
                    .writes
                    .iter()
                    .map(|w| shifted(*w, base))
                    .collect::<Result<_>>()?;
                let size = outsecs[block.out_sec].size;
                Some((merge_writes.push_group(block.out_sec, writes, size)?, first))
            }
            _ => None,
        };
        done.push(ScriptMergeBlock {
            out_sec: block.out_sec,
            base,
            maps: start..merge.len(),
            group,
        });
    }
    Ok(done)
}

/// Move the blocks a later replay put somewhere else than binning's.
pub fn rebase<'link>(
    storage: &'link LinkStorage,
    blocks: &[ScriptMergeBlock],
    bases: &[(u32, u64)],
    outsecs: &[OutputSection],
    merge: &mut [FragMap<'link>],
    merge_writes: &mut MergeWritePlan<'link>,
) -> Result<()> {
    for &(id, base) in bases {
        let block = blocks
            .get(id as usize)
            .internal_context("internal error: a replay names a missing merged block")?;
        if base == block.base {
            continue;
        }
        for map in &mut merge[block.maps.clone()] {
            let frags: Vec<MergeFrag> = map
                .fragments()
                .iter()
                .map(|f| MergeFrag {
                    out_off: f.out_off - block.base as u32,
                    ..*f
                })
                .collect();
            *map = rebased(storage, block.out_sec, frags, base)?;
        }
        if let Some((group, first)) = block.group {
            let first = u32::try_from(base + u64::from(first))
                .internal_context("internal error: merged block offset overflows")?;
            merge_writes.move_group(group, first, outsecs[block.out_sec].size)?;
        }
    }
    Ok(())
}

fn rebased<'link>(
    storage: &'link LinkStorage,
    out_sec: OutputSectionId,
    mut frags: Vec<MergeFrag>,
    base: u64,
) -> Result<FragMap<'link>> {
    let base =
        u32::try_from(base).internal_context("internal error: merged block offset overflows")?;
    for f in &mut frags {
        f.out_off = f
            .out_off
            .checked_add(base)
            .internal_context("internal error: merged fragment offset overflows")?;
    }
    let table = storage.with_arena(|arena| arena.copy_slice(&frags));
    Ok(FragMap::new(storage, out_sec, table, false))
}

fn shifted(mut write: MergeWrite<'_>, base: u64) -> Result<MergeWrite<'_>> {
    write.out_off = u32::try_from(base)
        .ok()
        .and_then(|base| write.out_off.checked_add(base))
        .internal_context("internal error: merged write offset overflows")?;
    Ok(write)
}

/// Placement readers may overlap only finish steps that preserve placement kinds.
/// The iterator is lazy: ordinary links never inspect per-input flags here.
#[inline]
pub fn scan_order(
    script: bool,
    sframe: bool,
    inputs: impl IntoIterator<Item = (u64, bool)>,
) -> bald_join::Order {
    if sframe
        || script
            && inputs
                .into_iter()
                .any(|(flags, placed)| placed && flags & SHF_MERGE != 0)
    {
        bald_join::Order::SecondThenFirst
    } else {
        bald_join::Order::Concurrent
    }
}
#[cfg(test)]
mod scan_order_tests {
    use super::scan_order;
    use bald_elf_types::{SHF_EXECINSTR, SHF_MERGE};
    #[test]
    fn placement_writers_choose_the_required_scan_order() {
        assert_eq!(
            scan_order(
                false,
                false,
                std::iter::from_fn(|| panic!("ordinary inputs scanned"))
            ),
            bald_join::Order::Concurrent
        );
        assert_eq!(
            scan_order(true, false, [(SHF_EXECINSTR, true)]),
            bald_join::Order::Concurrent
        );
        assert_eq!(
            scan_order(true, false, [(SHF_MERGE, false)]),
            bald_join::Order::Concurrent
        );
        assert_eq!(
            scan_order(false, false, [(SHF_MERGE, true)]),
            bald_join::Order::Concurrent
        );
        assert_eq!(
            scan_order(true, false, [(SHF_MERGE, true)]),
            bald_join::Order::SecondThenFirst
        );
        assert_eq!(
            scan_order(false, true, []),
            bald_join::Order::SecondThenFirst
        );
    }
}
