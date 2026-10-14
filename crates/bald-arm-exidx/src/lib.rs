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
//! [`finish`] rewrites it sorted, complete and merged, repeating its last
//! (CANTUNWIND) entry in any room left over, which a binary search reads as
//! the one entry: the unwinder sees what ld's table says, in a table that
//! may be longer. Should a script split the inputs over several output
//! sections, each is sorted in place, and the first takes the added entries.

use anyhow::Result;
use bald_elf_arm::{EXIDX_CANTUNWIND, SHT_ARM_EXIDX};
use bald_elf_types::{EM_ARM, SHF_ALLOC, SHF_EXECINSTR};
use bald_input_types::FileRef;
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::Placement;
use bald_layout_script_types::{ScriptItem, ScriptSecPlan};
use rayon::prelude::*;

const NAME: &[u8] = b".ARM.exidx";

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
    Some(
        tables
            .find(|(_, section)| &*section.name == NAME)
            .map_or(first, |(index, _)| index),
    )
}

/// Each `SHT_ARM_EXIDX` input placed in a table, as (file, section index,
/// output section).
fn inputs<'a>(
    files: &'a [FileRef],
    placements: &'a [&mut [Placement]],
    outsecs: &'a [OutputSection],
) -> impl Iterator<Item = (usize, usize, usize)> + 'a {
    files
        .iter()
        .zip(placements)
        .enumerate()
        .flat_map(move |(file, (obj, placements))| {
            (obj.sections.iter().enumerate()).filter_map(move |(index, section)| {
                let output = placements[index].out_sec.output_section()?.index();
                (section.sh_type == SHT_ARM_EXIDX && is_table(&outsecs[output]))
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
) -> Vec<(usize, u64)> {
    files
        .par_iter()
        .zip(placements)
        .flat_map_iter(|(obj, placements)| {
            let mut covered = vec![false; placements.len()];
            for (index, section) in obj.sections.iter().enumerate() {
                if section.sh_type == SHT_ARM_EXIDX
                    && placements[index].out_sec.output_section().is_some()
                    && let Some(flag) = covered.get_mut(section.sh_link as usize)
                {
                    *flag = true;
                }
            }
            placements
                .iter()
                .enumerate()
                .filter_map(move |(index, placement)| {
                    let output = placement.out_sec.output_section()?.index();
                    let code = outsecs[output].flags & (SHF_ALLOC | SHF_EXECINSTR)
                        == SHF_ALLOC | SHF_EXECINSTR;
                    (code && !covered[index] && obj.section_geometry(index).0 != 0)
                        .then_some((output, placement.offset))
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
/// after its last input: what the body assigns after the inputs,
/// `__exidx_end = .` included, then covers the added entries, as in GNU ld
/// and ld.lld.
fn grow(
    placements: &[&mut [Placement]],
    plans: &mut [ScriptSecPlan],
    outsecs: &mut [OutputSection],
    table: usize,
    bytes: u64,
) {
    outsecs[table].size += bytes;
    let plan = plans.iter_mut().find(|plan| plan.out_sec.index() == table);
    let last = (plan.into_iter().flat_map(|plan| plan.items.iter_mut()))
        .filter_map(|item| match item {
            ScriptItem::Input {
                section, advance, ..
            } => {
                let placement = &placements[section.file().index()][section.section().index()];
                Some((placement.offset, advance))
            }
            _ => None,
        })
        .max_by_key(|&(offset, _)| offset);
    if let Some((_, advance)) = last {
        *advance += bytes;
    }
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
) {
    let Some(exidx) = exidx_section(outsecs).filter(|_| arm(files)) else {
        return;
    };
    // Per table: (output section, offset, entry index, what it says) for
    // every entry, and how many its inputs bring.
    type Entries = Vec<(usize, u64, usize, Description)>;
    let mut tables: Vec<(Entries, u64)> = vec![(Vec::new(), 0); outsecs.len()];
    tables[exidx].0 = uncovered(files, placements, outsecs)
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
                placement.offset,
            ))
        }) else {
            continue;
        };
        let bytes = obj.section_bytes(index).unwrap_or_default();
        let references: Vec<u64> = obj
            .relas_for(index)
            .unwrap_or_default()
            .iter()
            .map(|rela| rela.r_offset)
            .collect();
        for entry in 0..count {
            let at = entry * 8 + 4;
            let word = bytes.get(at..at + 4).map_or(0, |b| {
                let b = b.try_into().unwrap();
                if obj.big_endian {
                    u32::from_be_bytes(b)
                } else {
                    u32::from_le_bytes(b)
                }
            });
            let kind = unwind_kind(word, references.contains(&(at as u64)));
            tables[table].0.push((output, offset, entry, kind));
        }
    }
    for (table, (mut entries, copied)) in tables.into_iter().enumerate() {
        if table != exidx && copied == 0 {
            continue;
        }
        entries.sort_by_key(|&(output, offset, entry, _)| (output, offset, entry));
        let mut kept = u64::from(table == exidx);
        let mut walk = Walk { last: None, merge };
        let mut run = None;
        for &(output, _, _, kind) in &entries {
            if run != Some(output) {
                run = Some(output);
                walk.last = None;
            }
            kept += u64::from(walk.keeps(kind));
        }
        // The inputs' own entries are placed in the table at their offsets,
        // so it keeps at least their room; merging can only spare added
        // entries.
        let bytes = kept.saturating_sub(copied) * 8;
        grow(placements, plans, outsecs, table, bytes);
    }
}

/// Grow the table by an entry for each of `groups` groups of thunks the
/// link inserts between the code: [`finish`] says no thunk can be unwound
/// through, which takes at most one entry a group.
pub fn reserve_thunks(files: &[FileRef], bin: &mut Bin<'_>, groups: usize) {
    let outsecs = &mut bin.outsecs.secs;
    if let Some(exidx) = exidx_section(outsecs).filter(|_| arm(files)) {
        let plans = &mut bin.script_plans;
        grow(&bin.placements, plans, outsecs, exidx, groups as u64 * 8);
    }
}

fn prel31(word: u32, at: u64) -> u64 {
    at.wrapping_add((((word << 1) as i32) >> 1) as i64 as u64)
}

/// Rewrite the relocated tables in `out` (indexed by file offset) sorted by
/// address and completed with the entries [`reserve`] and
/// [`reserve_thunks`] made room for, CANTUNWIND for `thunks` (their
/// addresses) among them. Their words are data, big-endian (`big`) in an
/// armeb image.
pub fn finish(
    out: &mut [u8],
    files: &[FileRef],
    placements: &[&mut [Placement]],
    outsecs: &[OutputSection],
    thunks: &[u64],
    big: bool,
    merge: bool,
) -> Result<()> {
    let word = |bytes: &[u8]| {
        let bytes = bytes[..4].try_into().unwrap();
        if big {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    };
    let Some(exidx) = exidx_section(outsecs).filter(|_| arm(files)) else {
        return Ok(());
    };
    // (function, unwind word, extab address, an input's own entry) per
    // table: an extab reference is kept absolute until its final position
    // is known.
    type Entry = (u64, u32, Option<u64>, bool);
    let mut tables: Vec<Vec<Entry>> = vec![Vec::new(); outsecs.len()];
    for (file, index, table) in inputs(files, placements, outsecs) {
        let section = &outsecs[table];
        let offset = placements[file][index].offset;
        let size = files[file].sections[index].sh_size / 8 * 8;
        let start = (section.offset + offset) as usize;
        let entries = out
            .get(start..start + size as usize)
            .filter(|_| offset + size <= section.size)
            .ok_or_else(|| bald_error::internal(".ARM.exidx input is outside its table"))?;
        tables[table].extend(
            entries
                .as_chunks::<8>()
                .0
                .iter()
                .enumerate()
                .map(|(i, entry)| {
                    let at = section.addr + offset + i as u64 * 8;
                    let function = prel31(word(&entry[..4]), at);
                    let unwind = word(&entry[4..]);
                    let inline = unwind == EXIDX_CANTUNWIND || unwind & 0x8000_0000 != 0;
                    (
                        function,
                        unwind,
                        (!inline).then(|| prel31(unwind, at + 4)),
                        true,
                    )
                }),
        );
    }
    tables[exidx].extend(
        uncovered(files, placements, outsecs)
            .iter()
            .map(|&(output, offset)| (outsecs[output].addr + offset, EXIDX_CANTUNWIND, None, false))
            .chain((thunks.iter()).map(|&thunk| (thunk & !1, EXIDX_CANTUNWIND, None, false))),
    );
    let text_end = outsecs
        .iter()
        .filter(|s| s.flags & (SHF_ALLOC | SHF_EXECINSTR) == SHF_ALLOC | SHF_EXECINSTR)
        .map(|s| s.addr + s.size)
        .max()
        .unwrap_or(0);
    for (table, mut entries) in tables.into_iter().enumerate() {
        if entries.is_empty() && table != exidx {
            continue;
        }
        // Stable, so an input's own entry precedes a gap entry at the same
        // place.
        entries.sort_by_key(|&(function, ..)| function);
        if table == exidx {
            entries.push((text_end, EXIDX_CANTUNWIND, None, false));
        }
        write_table(out, &outsecs[table], entries, big, merge)?;
    }
    Ok(())
}

/// Write one table's sorted `entries`, merged by ld's walk, over the whole
/// of `section`.
fn write_table(
    out: &mut [u8],
    section: &OutputSection,
    entries: Vec<(u64, u32, Option<u64>, bool)>,
    big: bool,
    merge: bool,
) -> Result<()> {
    let start = section.offset as usize;
    let table = out
        .get_mut(start..start + section.size as usize)
        .ok_or_else(|| bald_error::internal(".ARM.exidx is outside the output"))?;
    // ld's walk: no CANTUNWIND for code before the first described function,
    // and nothing an entry repeats from the one before.
    let mut walk = Walk { last: None, merge };
    let mut described = false;
    let kept: Vec<(u64, u32, Option<u64>)> = entries
        .into_iter()
        .filter(|&(_, unwind, extab, own)| {
            described |= own;
            described && walk.keeps(unwind_kind(unwind, extab.is_some()))
        })
        .map(|(function, unwind, extab, _)| (function, unwind, extab))
        .collect();
    let slots = table.len() / 8;
    if kept.len() > slots {
        return Err(bald_error::internal(".ARM.exidx outgrew its reservation"));
    }
    let last = kept.last().copied();
    let entries = kept
        .into_iter()
        .chain(std::iter::repeat_n(last, slots).flatten());
    for (i, (function, unwind, extab)) in entries.take(slots).enumerate() {
        let at = section.addr + i as u64 * 8;
        let word0 = (function.wrapping_sub(at) as u32) & 0x7fff_ffff;
        let word1 = match extab {
            Some(extab) => (extab.wrapping_sub(at + 4) as u32) & 0x7fff_ffff,
            None => unwind,
        };
        let put = |v: u32| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        table[i * 8..i * 8 + 4].copy_from_slice(&put(word0));
        table[i * 8 + 4..i * 8 + 8].copy_from_slice(&put(word1));
    }
    Ok(())
}

/// The address range the loader's PT_ARM_EXIDX names.
pub fn segment(outsecs: &[OutputSection]) -> Option<&OutputSection> {
    exidx_section(outsecs).map(|index| &outsecs[index])
}
