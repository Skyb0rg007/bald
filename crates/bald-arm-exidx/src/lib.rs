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
//! Layout reserves the room ([`reserve`], [`reserve_thunks`]) before
//! addresses are known, and
//! the inputs' entries are copied into the table where layout placed them,
//! so the table keeps at least their room. Once they are relocated,
//! [`finish`] rewrites it sorted, complete and merged, repeating its last
//! (CANTUNWIND) entry in any room left over, which a binary search reads as
//! the one entry: the unwinder sees what ld's table says, in a table that
//! may be longer.

use anyhow::Result;
use bald_elf_arm::{EXIDX_CANTUNWIND, SHT_ARM_EXIDX};
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR};
use bald_input_types::FileRef;
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::Placement;
use rayon::prelude::*;

const NAME: &[u8] = b".ARM.exidx";

fn exidx_section(outsecs: &[OutputSection]) -> Option<usize> {
    outsecs
        .iter()
        .position(|s| &*s.name == NAME && s.sh_type == SHT_ARM_EXIDX && s.flags & SHF_ALLOC != 0)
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

/// Grow `.ARM.exidx` by the entries the link adds — a CANTUNWIND for each
/// piece of undescribed code, and the terminating one — less those ld's
/// walk drops within each output section.
pub fn reserve(
    files: &[FileRef],
    placements: &[&mut [Placement]],
    outsecs: &mut [OutputSection],
    merge: bool,
) {
    let Some(exidx) = exidx_section(outsecs) else {
        return;
    };
    // (output section, offset, entry index, what it says) for every entry.
    let mut entries: Vec<(usize, u64, usize, Description)> = uncovered(files, placements, outsecs)
        .into_iter()
        .map(|(output, offset)| (output, offset, 0, Description::CantUnwind))
        .collect();
    let mut copied = 0;
    for (obj, placements) in files.iter().zip(placements) {
        for (index, section) in obj.sections.iter().enumerate() {
            if section.sh_type != SHT_ARM_EXIDX
                || placements[index].out_sec.output_section().is_none()
            {
                continue;
            }
            let count = (section.sh_size / 8) as usize;
            copied += count as u64;
            let text = placements.get(section.sh_link as usize);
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
                entries.push((output, offset, entry, kind));
            }
        }
    }
    entries.sort_by_key(|&(output, offset, entry, _)| (output, offset, entry));
    let mut kept = 0u64;
    let mut walk = Walk { last: None, merge };
    let mut run = None;
    for &(output, _, _, kind) in &entries {
        if run != Some(output) {
            run = Some(output);
            walk.last = None;
        }
        kept += u64::from(walk.keeps(kind));
    }
    // The inputs' own entries are placed in the table at their offsets, so
    // it keeps at least their room; merging can only spare added entries.
    outsecs[exidx].size += (kept + 1).saturating_sub(copied) * 8;
}

/// Grow the table by an entry for each of `groups` groups of thunks the
/// link inserts between the code: [`finish`] says no thunk can be unwound
/// through, which takes at most one entry a group.
pub fn reserve_thunks(outsecs: &mut [OutputSection], groups: usize) {
    if let Some(exidx) = exidx_section(outsecs) {
        outsecs[exidx].size += groups as u64 * 8;
    }
}

fn prel31(word: u32, at: u64) -> u64 {
    at.wrapping_add((((word << 1) as i32) >> 1) as i64 as u64)
}

/// Rewrite the relocated table in `out` (indexed by file offset) sorted by
/// address and completed with the entries [`reserve`] and
/// [`reserve_thunks`] made room for, CANTUNWIND for `thunks` (their
/// addresses) among them. Its words are data, big-endian (`big`) in an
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
    let Some(exidx) = exidx_section(outsecs) else {
        return Ok(());
    };
    let section = &outsecs[exidx];
    let start = section.offset as usize;
    let table = out
        .get_mut(start..start + section.size as usize)
        .ok_or_else(|| bald_error::internal(".ARM.exidx is outside the output"))?;
    // The relocated input entries lead the table, as many as the inputs had.
    let copied: usize = files
        .iter()
        .zip(placements)
        .flat_map(|(obj, placements)| {
            obj.sections.iter().enumerate().filter(|&(index, section)| {
                section.sh_type == SHT_ARM_EXIDX
                    && placements[index].out_sec.output_section().is_some()
            })
        })
        .map(|(_, section)| (section.sh_size / 8) as usize)
        .sum();
    // (function, unwind word, extab address, an input's own entry): an
    // extab reference is kept absolute until its final position is known.
    let mut entries: Vec<(u64, u32, Option<u64>, bool)> = table
        .get(..copied * 8)
        .ok_or_else(|| bald_error::internal(".ARM.exidx is smaller than its inputs"))?
        .as_chunks::<8>()
        .0
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let at = section.addr + i as u64 * 8;
            let function = prel31(word(&entry[..4]), at);
            let unwind = word(&entry[4..]);
            let inline = unwind == EXIDX_CANTUNWIND || unwind & 0x8000_0000 != 0;
            (
                function,
                unwind,
                (!inline).then(|| prel31(unwind, at + 4)),
                true,
            )
        })
        .collect();
    entries.extend(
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
    // Stable, so an input's own entry precedes a gap entry at the same place.
    entries.sort_by_key(|&(function, ..)| function);
    entries.push((text_end, EXIDX_CANTUNWIND, None, false));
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
