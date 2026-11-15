//! 32-bit ARM's `.ARM.exidx`: the table the EHABI unwinder binary-searches
//! for the function containing a PC.
//!
//! Each entry is two words: a PREL31 offset to the first function it covers
//! (up to the next entry's), and either `EXIDX_CANTUNWIND`, an inline
//! unwind description (bit 31 set) or a PREL31 offset to the function's
//! `.ARM.extab` record. The search needs the entries sorted by address and
//! believes an entry covers everything up to the next one, so, as GNU ld
//! does, the link adds a CANTUNWIND entry for every piece of code no input
//! describes (hand-written assembly, mostly, and the linker's own thunks)
//! and one after the end of the text; without them a PC in such code would
//! be unwound with its neighbour's instructions.
//!
//! GNU ld also drops an entry that says nothing the one before did not: a
//! CANTUNWIND after a CANTUNWIND, and under `--merge-exidx-entries` (its
//! default) an inline description equal to the previous one.
//!
//! The table is the output section the `SHT_ARM_EXIDX` inputs went to,
//! whatever a script called it (STM32CubeIDE's `.ARM`). Layout reserves the
//! room ([`reserve`], [`reserve_thunks`]) before addresses are known, and
//! the inputs' entries are copied into the table where layout placed them,
//! so the table keeps at least their room. Once they are relocated,
//! [`finish`] rewrites it sorted, complete and merged. Spare slots retain
//! redundant coverage at real code addresses, preserving sorted
//! address ordering without changing unwind behavior. Should a script split
//! the inputs over several output sections, each is sorted in place, and
//! the first takes the added entries.

#[cfg(test)]
mod tests;

use anyhow::Result;
use bald_elf_arm::{EXIDX_CANTUNWIND, SHT_ARM_EXIDX};
use bald_elf_types::{EM_ARM, SHF_ALLOC, SHF_EXECINSTR};
use bald_folded_sections::FoldedSections;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Placement;
use bald_layout_script_types::{ScriptItem, ScriptSecPlan};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

const NAME: &[u8] = b".ARM.exidx";
pub type RelocationOffsets = Vec<(u64, Option<u64>)>;
type Written = Vec<(u64, u64, u32, Option<u64>)>;

fn is_table(section: &OutputSection) -> bool {
    section.sh_type == SHT_ARM_EXIDX && section.flags & SHF_ALLOC != 0
}

/// Whether the link is 32-bit ARM's: elsewhere the type is another's
/// (x86-64's `.eh_frame` may be `SHT_X86_64_UNWIND`).
fn arm(files: &[FileRef]) -> bool {
    files.iter().any(|file| file.e_machine == EM_ARM)
}

/// The table that takes the entries the link adds and the PT_ARM_EXIDX
/// segment: `.ARM.exidx`, or else the first output section of unwind
/// tables.
fn exidx_section(outsecs: &[OutputSection]) -> Option<usize> {
    let mut tables = (outsecs.iter().enumerate()).filter(|(_, section)| is_table(section));
    let first = tables.clone().next()?.0;
    Some(tables.find(|(_, section)| &*section.name == NAME).map_or(first, |(index, _)| index))
}

// A firmware script can keep unwind inputs in an ordinary executable
// output. Reuse its input summary only when no dedicated table exists.
fn script_table(
    files: &[FileRef],
    placements: &[&mut [Placement]],
    outsecs: &[OutputSection],
    plans: &[ScriptSecPlan],
) -> Option<usize> {
    exidx_section(outsecs).or_else(|| {
        plans.iter().find_map(|plan| {
            (outsecs[plan.out_sec].flags & SHF_ALLOC != 0
                && plan.items.iter().any(|item| {
                    if let ScriptItem::Input { section, .. } = item {
                        files[section.file().index()].sections[section.section().index()].sh_type == SHT_ARM_EXIDX
                            && placements[section.file().index()][section.section().index()].out_sec.output_section()
                                == Some(plan.out_sec)
                    } else {
                        false
                    }
                }))
            .then_some(plan.out_sec.index())
        })
    })
}

/// Each `SHT_ARM_EXIDX` input placed in a table, as (file, section index,
/// output section).
fn inputs<'a>(
    files: &'a [FileRef],
    placements: &'a [&mut [Placement]],
    outsecs: &'a [OutputSection],
) -> impl Iterator<Item = (usize, usize, usize)> + 'a {
    files.iter().zip(placements).enumerate().flat_map(move |(file, (obj, placements))| {
        (obj.sections.iter().enumerate()).filter_map(move |(index, section)| {
            let output = placements[index].out_sec.output_section()?.index();
            (section.sh_type == SHT_ARM_EXIDX && outsecs[output].flags & SHF_ALLOC != 0)
                .then_some((file, index, output))
        })
    })
}

/// Executable input sections no `.ARM.exidx` input describes, as (output
/// section, offset) in file and section order.
fn uncovered(
    files: &[FileRef],
    placements: &[&mut [Placement]],
    outsecs: &[OutputSection],
    order: &FxHashMap<InputSectionId, u64>,
    folded: Option<&FoldedSections>,
    lld: bool,
) -> Vec<(usize, u64)> {
    files
        .par_iter()
        .zip(placements)
        .enumerate()
        .flat_map_iter(|(file, (obj, placements))| {
            let mut covered = vec![false; placements.len()];
            for (index, section) in obj.sections.iter().enumerate() {
                if section.sh_type == SHT_ARM_EXIDX
                    && placements[index].out_sec.output_section().is_some()
                    && let Some(flag) = covered.get_mut(section.sh_link as usize)
                {
                    // GNU inserts coverage for an undescribed section prefix.
                    // PREL31 addends are normalized by input parsing.
                    *flag |= lld
                        || obj
                            .relas_for(index)
                            .ok()
                            .and_then(|rows| {
                                rows.iter()
                                    .find(|rela| rela.r_offset == 0 && rela.rtype() == bald_elf_arm::R_ARM_PREL31)
                            })
                            .is_none_or(|rela| {
                                obj.symbols
                                    .get(rela.sym() as usize)
                                    .is_none_or(|symbol| symbol.st_value.wrapping_add_signed(rela.r_addend) & !1 == 0)
                            });
                }
            }
            placements
                .iter()
                .enumerate()
                .filter_map(move |(index, placement)| {
                    if folded.is_some_and(|folded| folded.contains(&InputSectionId::from_usize_unchecked(file, index)))
                    {
                        return None;
                    }
                    let output = placement.out_sec.output_section()?.index();
                    let code = outsecs[output].flags & (SHF_ALLOC | SHF_EXECINSTR) == SHF_ALLOC | SHF_EXECINSTR;
                    (code
                        && obj.sections[index].sh_type != SHT_ARM_EXIDX
                        && !covered[index]
                        && obj.section_geometry(index).0 != 0)
                        .then(|| {
                            (
                                output,
                                order
                                    .get(&InputSectionId::from_usize_unchecked(file, index))
                                    .copied()
                                    .unwrap_or(placement.offset),
                            )
                        })
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// What an entry's second word says, as ld's merging walk compares it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Description {
    CantUnwind,
    Inline(u32),
    Table,
}

fn unwind_kind(word: u32, table_reference: bool) -> Description {
    match word {
        _ if table_reference => Description::Table,
        EXIDX_CANTUNWIND => Description::CantUnwind,
        inline if inline & 0x8000_0000 != 0 => Description::Inline(inline),
        _ => Description::Table,
    }
}

/// GNU ld's elision (`elf32_arm_fix_exidx_coverage`), one entry at a time.
struct Walk {
    last: Option<Description>,
    merge: bool,
}

impl Walk {
    fn keeps(&mut self, unwind: Description) -> bool {
        let elide = match unwind {
            Description::CantUnwind => self.last == Some(Description::CantUnwind),
            Description::Inline(_) => self.merge && self.last == Some(unwind),
            Description::Table => false,
        };
        self.last = Some(unwind);
        !elide
    }
}

/// Grow `table` by `bytes` of entries the link adds. A script body lays the
/// table out afresh at its final address, so the room goes there too,
/// after its last unwind input: what the body assigns after those inputs,
/// `__exidx_end = .` included, then covers the added entries, as in GNU ld
/// and ld.lld.
#[expect(clippy::wildcard_enum_match_arm)]
fn grow(files: &[FileRef], plans: &mut [ScriptSecPlan], outsecs: &mut [OutputSection], table: usize, bytes: u64) {
    outsecs[table].size += bytes;
    let plan = plans.iter_mut().find(|plan| plan.out_sec.index() == table);
    let last = (plan.into_iter().flat_map(|plan| plan.items.iter_mut()))
        .filter_map(|item| match item {
            ScriptItem::Input { section, advance, .. }
                if files[section.file().index()].sections[section.section().index()].sh_type == SHT_ARM_EXIDX =>
            {
                Some(advance)
            }
            _ => None,
        })
        .last();
    if let Some(advance) = last {
        *advance += bytes;
    }
}

/// Per table: (output section, offset, entry order, what it says) for
/// every entry the table will hold, in no order. Synthetic coverage has
/// order zero; inputs and used thunks have one-based order.
type Entries = Vec<(usize, u64, usize, Description)>;

/// Each table's entries, with how many its inputs bring, and which table
/// takes the entries the link adds; none when the link has no table.
#[expect(clippy::wildcard_enum_match_arm)]
fn table_entries(
    files: &[FileRef],
    placements: &[&mut [Placement]],
    outsecs: &[OutputSection],
    plans: &[ScriptSecPlan],
    lld: bool,
    embedded: Option<usize>,
) -> Option<(usize, Vec<(Entries, u64)>)> {
    let exidx = embedded.or_else(|| script_table(files, placements, outsecs, plans)).filter(|_| arm(files))?;
    let order: FxHashMap<_, _> = plans
        .iter()
        .flat_map(|plan| plan.items.iter().enumerate())
        .filter_map(|(at, item)| match item {
            ScriptItem::Input { section, .. } => Some((*section, at as u64)),
            _ => None,
        })
        .collect();
    let mut tables: Vec<(Entries, u64)> = vec![(Vec::new(), 0); outsecs.len()];
    tables[exidx].0 = uncovered(files, placements, outsecs, &order, None, lld)
        .into_iter()
        .map(|(output, offset)| (output, offset, 0, Description::CantUnwind))
        .collect();
    for (file, index, table) in inputs(files, placements, outsecs) {
        let (obj, placements) = (&files[file], &placements[file]);
        let count = (obj.sections[index].sh_size / 8) as usize;
        tables[table].1 += count as u64;
        let text = placements.get(obj.sections[index].sh_link as usize);
        let Some((output, offset)) = text.and_then(|placement| {
            Some((
                placement.out_sec.output_section()?.index(),
                order
                    .get(&InputSectionId::from_usize_unchecked(file, obj.sections[index].sh_link as usize))
                    .copied()
                    .unwrap_or(placement.offset),
            ))
        }) else {
            continue;
        };
        let bytes = obj.section_bytes(index).unwrap_or_default();
        let references = table_references(
            count,
            obj.relas_for(index).into_iter().flat_map(|rows| rows.iter()).map(|rela| rela.r_offset),
        );
        for (entry, referenced) in references.into_iter().enumerate() {
            let at = entry * 8 + 4;
            let word = bytes.get(at..at + 4).map_or(0, |b| {
                let b = b.try_into().unwrap();
                if obj.big_endian { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }
            });
            let kind = unwind_kind(word, referenced);
            tables[table].0.push((output, offset, entry + 1, kind));
        }
    }
    Some((exidx, tables))
}

// Whether each entry's unwind word has an extab relocation. Offsets may be
// unsorted, duplicated, or refer to a different field.
fn table_references(count: usize, offsets: impl Iterator<Item = u64>) -> Vec<bool> {
    let mut references = vec![false; count];
    for offset in offsets {
        if offset % 8 == 4
            && let Ok(entry) = usize::try_from(offset / 8)
            && let Some(referenced) = references.get_mut(entry)
        {
            *referenced = true;
        }
    }
    references
}

/// The entries a table needs room for: those ld's walk keeps within each
/// output section of code, and the terminating CANTUNWIND in the table
/// that takes it, but never less than the inputs' own entries, which are
/// placed in the table at their offsets. Merging can only spare added
/// entries. Before the first input or used thunk the unwinder already
/// has no program, so synthetic prefix coverage needs no added room.
fn room(entries: &mut Entries, copied: u64, terminated: bool, merge: bool) -> u64 {
    // Stable, so an entry listed first stays first at its offset.
    entries.sort_by_key(|&(output, offset, entry, _)| (output, offset, entry));
    let mut kept = u64::from(terminated);
    let mut walk = Walk { last: None, merge };
    let mut run = None;
    let mut described = false;
    for &(output, _, order, kind) in entries.iter() {
        if run != Some(output) {
            run = Some(output);
            walk.last = None;
        }
        described |= order != 0;
        kept += u64::from(described && walk.keeps(kind));
    }
    kept.max(copied)
}

/// Grow each table by the entries the link adds to it — for the first, a
/// CANTUNWIND for each piece of undescribed code and the terminating one —
/// less those ld's walk drops within each output section of code.
pub fn reserve(
    files: &[FileRef],
    placements: &[&mut [Placement]],
    outsecs: &mut [OutputSection],
    plans: &mut [ScriptSecPlan],
    merge: bool,
    lld: bool,
) {
    let Some((exidx, tables)) = table_entries(files, placements, outsecs, plans, lld, None) else {
        return;
    };
    for (table, (mut entries, copied)) in tables.into_iter().enumerate() {
        if table != exidx && copied == 0 {
            continue;
        }
        let bytes = (room(&mut entries, copied, table == exidx, merge) - copied) * 8;
        grow(files, plans, outsecs, table, bytes);
    }
}

/// Grow the table by the entries the thunk groups at `groups` (output
/// section, offset before the thunks go in) add: [`finish`] says no thunk
/// can be unwound through, and ld's walk drops that CANTUNWIND after
/// another, as for a group after code no input describes. A group can also
/// keep an entry merging dropped, so the room is the walk's count with the
/// groups less that without, under either merging, as [`reserve`] counts.
pub fn reserve_thunks(files: &[FileRef], bin: &mut Bin<'_>, groups: &[(OutputSectionId, u64)], lld: bool) {
    if groups.is_empty() {
        return;
    }
    let outsecs = &bin.outsecs.secs;
    let embedded = script_table(files, &bin.placements, outsecs, &bin.script_plans);
    let Some((exidx, mut tables)) = table_entries(files, &bin.placements, outsecs, &[], lld, embedded) else {
        return;
    };
    let (entries, copied) = std::mem::take(&mut tables[exidx]);
    // A group goes before the input section at its offset.
    let thunks = groups.iter().map(|&(output, offset)| (output.index(), offset, 1, Description::CantUnwind));
    let with: Entries = thunks.chain(entries.iter().copied()).collect();
    let bytes = [false, true]
        .into_iter()
        .map(|merge| {
            room(&mut with.clone(), copied, true, merge).saturating_sub(room(&mut entries.clone(), copied, true, merge))
        })
        .max()
        .unwrap_or(0)
        * 8;
    grow(files, &mut bin.script_plans, &mut bin.outsecs.secs, exidx, bytes);
}

/// ARM's PREL31 field is a signed 31-bit displacement in the 32-bit address space.
fn in_prel31(target: u64, place: u64) -> bool {
    let delta = i64::from(target.wrapping_sub(place) as i32);
    (-0x4000_0000..0x4000_0000).contains(&delta)
}

fn text_end(outsecs: &[OutputSection], table: Option<u64>) -> Option<u64> {
    outsecs
        .iter()
        .filter(|s| s.flags & (SHF_ALLOC | SHF_EXECINSTR) == SHF_ALLOC | SHF_EXECINSTR)
        .map(|s| s.addr + s.size)
        .filter(|&end| table.is_none_or(|at| in_prel31(end, at)))
        .max()
}

/// LLD excludes distant undescribed code from its unwind table. Addresses
/// are now known; shrink its synthetic reservation and replay the script.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn refine(
    files: &[FileRef],
    placements: &[&mut [Placement]],
    outsecs: &mut [OutputSection],
    plans: &mut [ScriptSecPlan],
    merge: bool,
) -> bool {
    let Some(exidx) = script_table(files, placements, outsecs, plans) else {
        return false;
    };
    let table = outsecs[exidx].addr;
    if outsecs
        .iter()
        .filter(|s| s.flags & (SHF_ALLOC | SHF_EXECINSTR) == SHF_ALLOC | SHF_EXECINSTR)
        .all(|s| in_prel31(s.addr, table) && in_prel31(s.addr + s.size, table))
    {
        return false;
    }
    let Some((_, mut tables)) = table_entries(files, placements, outsecs, &[], true, Some(exidx)) else {
        return false;
    };
    let distant: FxHashSet<_> = uncovered(files, placements, outsecs, &FxHashMap::default(), None, true)
        .into_iter()
        .filter(|&(output, offset)| !in_prel31(outsecs[output].addr + offset, table))
        .collect();
    let terminated = text_end(outsecs, Some(table)).is_some();
    if distant.is_empty() && terminated {
        return false;
    }
    let (entries, copied) = &mut tables[exidx];
    let old = room(entries, *copied, true, merge);
    entries.retain(|&(output, offset, _, _)| !distant.contains(&(output, offset)));
    let new = room(entries, *copied, terminated, merge);
    let bytes = old.saturating_sub(new) * 8;
    if bytes == 0 {
        return false;
    }
    outsecs[exidx].size -= bytes;
    if let Some(advance) = plans.iter_mut().find(|p| p.out_sec.index() == exidx).and_then(|plan| {
        plan.items.iter_mut().rev().find_map(|item| match item {
            ScriptItem::Input { section, advance, .. }
                if files[section.file().index()].sections[section.section().index()].sh_type == SHT_ARM_EXIDX =>
            {
                Some(advance)
            }
            _ => None,
        })
    }) {
        *advance -= bytes;
    }
    true
}

fn prel31(word: u32, at: u64) -> u64 {
    at.wrapping_add((((word << 1) as i32) >> 1) as i64 as u64)
}

/// Rewrite the relocated tables in `out` (indexed by file offset) sorted by
/// address and completed with the entries [`reserve`] and
/// [`reserve_thunks`] made room for, CANTUNWIND for `thunks` (their
/// addresses) among them. Their words are data, big-endian (`big`) in an
/// armeb image.
#[expect(clippy::too_many_arguments)]
pub fn finish(
    out: &mut [u8],
    (files, folded): (&[FileRef], &FoldedSections),
    placements: &[&mut [Placement]],
    outsecs: &[OutputSection],
    spans: &[(OutputSectionId, u64, u64)],
    thunks: &[u64],
    (big, merge, lld): (bool, bool, bool),
    track: bool,
) -> Result<RelocationOffsets> {
    let word = |bytes: &[u8]| {
        let bytes = bytes[..4].try_into().unwrap();
        if big { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) }
    };
    let Some(exidx) = exidx_section(outsecs)
        .or_else(|| {
            spans
                .iter()
                .find_map(|(section, _, _)| (outsecs[*section].flags & SHF_ALLOC != 0).then_some(section.index()))
        })
        .filter(|_| arm(files))
    else {
        return Ok(Vec::new());
    };
    let mut originals = Vec::new();
    let mut written = Vec::new();
    // (function, unwind word, extab address, an input's own entry) per
    // table: an extab reference is kept absolute until its final position
    // is known.
    type Entry = (u64, u32, Option<u64>, bool);
    let mut tables: Vec<Vec<Entry>> = vec![Vec::new(); outsecs.len()];
    for (file, index, table) in inputs(files, placements, outsecs) {
        let section = &outsecs[table];
        let offset = placements[file][index].offset;
        let size = files[file].sections[index].sh_size / 8 * 8;
        let start = (section.offset + offset).get() as usize;
        let entries = out
            .get(start..start + size as usize)
            .filter(|_| offset + size <= section.size)
            .ok_or_else(|| bald_error::internal(".ARM.exidx input is outside its table"))?;
        tables[table].extend(entries.as_chunks::<8>().0.iter().enumerate().map(|(i, entry)| {
            let at = section.addr + offset + i as u64 * 8;
            let function = prel31(word(&entry[..4]), at);
            let unwind = word(&entry[4..]);
            let inline = unwind == EXIDX_CANTUNWIND || unwind & 0x8000_0000 != 0;
            let extab = (!inline).then(|| prel31(unwind, at + 4));
            if track {
                originals.push((at, function, unwind, extab));
            }
            (function, unwind, extab, true)
        }));
    }
    let table_address = lld.then_some(outsecs[exidx].addr);
    tables[exidx].extend(
        uncovered(files, placements, outsecs, &FxHashMap::default(), (!folded.is_empty()).then_some(folded), lld)
            .iter()
            .map(|&(output, offset)| (outsecs[output].addr + offset, EXIDX_CANTUNWIND, None, false))
            .chain((thunks.iter()).map(|&thunk| (thunk & !1, EXIDX_CANTUNWIND, None, true)))
            .filter(|&(function, ..)| table_address.is_none_or(|at| in_prel31(function, at))),
    );
    let text_end = text_end(outsecs, table_address);
    for (table, mut entries) in tables.into_iter().enumerate() {
        if entries.is_empty() && table != exidx {
            continue;
        }
        // Stable, so an input's own entry precedes a gap entry at the same
        // place.
        entries.sort_by_key(|&(function, ..)| function);
        if table == exidx
            && let Some(end) = text_end
        {
            entries.push((end, EXIDX_CANTUNWIND, None, false));
        }
        // A zero-length function can end exactly where the next starts.
        // Its earlier unwind program must not describe the next function.
        // Keep reserved slots as identical zero-length coverage entries.
        let mut start = 0;
        while start < entries.len() {
            let end = start + entries[start..].partition_point(|e| e.0 == entries[start].0);
            let winner = entries[start..end].iter().rfind(|e| e.3).copied().unwrap_or(entries[end - 1]);
            entries[start..end].fill(winner);
            start = end;
        }
        let mut ranges: Vec<_> = spans.iter().filter(|s| s.0.index() == table).map(|s| (s.1, s.2)).collect();
        ranges.sort_unstable_by_key(|r| r.0);
        write_table(out, &outsecs[table], &ranges, entries, big, merge, track.then_some(&mut written))?;
    }
    written.sort_by_key(|e: &(u64, u64, u32, Option<u64>)| e.0);
    let mut offsets = Vec::with_capacity(originals.len() * 2);
    for (old, function, unwind, extab) in originals {
        let index = written.partition_point(|e| e.0 <= function);
        let entry = index.checked_sub(1).and_then(|i| written.get(i));
        offsets.push((old, entry.map(|e| e.1)));
        offsets.push((old + 4, entry.filter(|e| e.2 == unwind && e.3 == extab).map(|e| e.1 + 4)));
    }
    offsets.sort_unstable_by_key(|e| e.0);
    Ok(offsets)
}

/// Write sorted entries only over the unwind inputs and their reservation;
/// other inputs and script data sharing the output retain their contents.
fn write_table(
    out: &mut [u8],
    section: &OutputSection,
    ranges: &[(u64, u64)],
    mut entries: Vec<(u64, u32, Option<u64>, bool)>,
    big: bool,
    merge: bool,
    mut written: Option<&mut Written>,
) -> Result<()> {
    let start = section.offset.get() as usize;
    let table = out
        .get_mut(start..start + section.size as usize)
        .ok_or_else(|| bald_error::internal(".ARM.exidx is outside the output"))?;
    let mut walk = Walk { last: None, merge };
    let mut described = false;
    let mut first = None;
    let mut kept = 0;
    let mut previous = None;
    for (index, entry) in entries.iter_mut().enumerate() {
        if entry.3 {
            first.get_or_insert((index, *entry));
        }
        described |= entry.3;
        // After coverage selection the ownership bit records a required entry.
        let unique = previous != Some(entry.0);
        previous = Some(entry.0);
        entry.3 = described && unique && walk.keeps(unwind_kind(entry.1, entry.2.is_some()));
        kept += usize::from(entry.3);
    }
    let slots =
        if ranges.is_empty() { table.len() / 8 } else { ranges.iter().map(|&(_, size)| size as usize / 8).sum() };
    if kept > slots {
        return Err(bald_error::internal(".ARM.exidx outgrew its reservation"));
    }
    if entries.len() < slots {
        return Err(bald_error::internal(".ARM.exidx reservation has no distinct coverage entries"));
    }
    let mut spare = slots - kept;
    // Prefer actual later coverage boundaries over repeating the first
    // descriptor at an unused leading slot. Keep those leading slots only
    // when the inputs' physical storage cannot otherwise be filled.
    let leading = first.map_or(0, |(index, _)| index);
    let mut leading_spare = spare.saturating_sub(entries.len() - leading - kept);
    let first = first.map(|(_, entry)| entry);
    let mut i = 0;
    let mut range = 0;
    let mut within = 0;
    for (function, unwind, extab, required) in entries {
        if first.is_some_and(|entry| function < entry.0) {
            if leading_spare == 0 {
                continue;
            }
            leading_spare -= 1;
        }
        // No unwind program precedes the first input/used thunk. Spare slots
        // there repeat that real descriptor, as GNU does for zero-length code.
        let (function, unwind, extab, _) =
            first.filter(|entry| !required && function < entry.0).unwrap_or((function, unwind, extab, required));
        if !required {
            if spare == 0 {
                continue;
            }
            spare -= 1;
        }
        let offset = if ranges.is_empty() {
            i * 8
        } else {
            while within >= ranges[range].1 as usize {
                within -= ranges[range].1 as usize;
                range += 1;
            }
            ranges[range].0 as usize + within
        };
        let at = section.addr + offset as u64;
        if !in_prel31(function, at) || extab.is_some_and(|address| !in_prel31(address, at + 4)) {
            anyhow::bail!(".ARM.exidx PREL31 entry at {at:#x} is out of range");
        }
        if let Some(written) = written.as_deref_mut() {
            written.push((function, at, unwind, extab));
        }
        let word0 = (function.wrapping_sub(at) as u32) & 0x7fff_ffff;
        let word1 = match extab {
            Some(extab) => (extab.wrapping_sub(at + 4) as u32) & 0x7fff_ffff,
            None => unwind,
        };
        let put = |v: u32| {
            if big { v.to_be_bytes() } else { v.to_le_bytes() }
        };
        table[offset..offset + 4].copy_from_slice(&put(word0));
        table[offset + 4..offset + 8].copy_from_slice(&put(word1));
        i += 1;
        within += 8;
    }
    Ok(())
}

/// Preserve exactly the unwind inputs' storage, including their added entries.
pub fn spans(
    files: &[FileRef],
    placements: &[&mut [Placement]],
    plans: &[ScriptSecPlan],
) -> Vec<(OutputSectionId, u64, u64)> {
    plans
        .iter()
        .flat_map(|plan| {
            plan.items.iter().filter_map(|item| {
                let ScriptItem::Input { section, advance, .. } = item else {
                    return None;
                };
                (files[section.file().index()].sections[section.section().index()].sh_type == SHT_ARM_EXIDX).then(
                    || (plan.out_sec, placements[section.file().index()][section.section().index()].offset, *advance),
                )
            })
        })
        .collect()
}

/// The address range the loader's PT_ARM_EXIDX names.
pub fn segment(outsecs: &[OutputSection]) -> Option<&OutputSection> {
    exidx_section(outsecs).map(|index| &outsecs[index])
}
