//! 32-bit ARM's `.ARM.exidx`: the table the EHABI unwinder binary-searches
//! for the function containing a PC.
//!
//! Each entry is two words: a PREL31 offset to the first function it covers
//! (up to the next entry's), and either `EXIDX_CANTUNWIND`, an inline
//! unwind description (bit 31 set) or a PREL31 offset to the function's
//! `.ARM.extab` record. The search needs the entries sorted by address and
//! believes an entry covers everything up to the next one, so, as GNU ld
//! does, the link adds a CANTUNWIND entry for every piece of code no input
//! describes (hand-written assembly, mostly) and one after the end of the
//! text; without them a PC in such code would be unwound with its
//! neighbour's instructions.
//!
//! Layout reserves the room ([`reserve`]); once the input entries are
//! copied and relocated, [`finish`] rewrites the table sorted and complete.

use anyhow::Result;
use bald_elf::{SHF_ALLOC, SHF_EXECINSTR};
use bald_elf_arm::{EXIDX_CANTUNWIND, SHT_ARM_EXIDX};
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

/// Grow `.ARM.exidx` by the entries the link adds: a CANTUNWIND for each
/// piece of undescribed code, and the terminating one.
pub fn reserve(files: &[FileRef], placements: &[&mut [Placement]], outsecs: &mut [OutputSection]) {
    let Some(exidx) = exidx_section(outsecs) else {
        return;
    };
    let added = uncovered(files, placements, outsecs).len() as u64 + 1;
    outsecs[exidx].size += added * 8;
}

fn prel31(word: u32, at: u64) -> u64 {
    at.wrapping_add((((word << 1) as i32) >> 1) as i64 as u64)
}

/// Rewrite the relocated table in `out` (indexed by file offset) sorted by
/// address and completed with the entries [`reserve`] made room for. Its
/// words are data, big-endian (`big`) in an armeb image.
pub fn finish(
    out: &mut [u8],
    files: &[FileRef],
    placements: &[&mut [Placement]],
    outsecs: &[OutputSection],
    big: bool,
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
    let gaps = uncovered(files, placements, outsecs);
    let section = &outsecs[exidx];
    let added = (gaps.len() as u64 + 1) * 8;
    let copied = section
        .size
        .checked_sub(added)
        .ok_or_else(|| bald_error::internal(".ARM.exidx is smaller than its reservation"))?;
    let start = section.offset as usize;
    let table = out
        .get_mut(start..start + section.size as usize)
        .ok_or_else(|| bald_error::internal(".ARM.exidx is outside the output"))?;
    // (function, unwind word, extab address): an extab reference is kept
    // absolute until the entry's final position is known.
    let mut entries: Vec<(u64, u32, Option<u64>)> = table[..copied as usize]
        .as_chunks::<8>()
        .0
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let at = section.addr + i as u64 * 8;
            let function = prel31(word(&entry[..4]), at);
            let unwind = word(&entry[4..]);
            let inline = unwind == EXIDX_CANTUNWIND || unwind & 0x8000_0000 != 0;
            (function, unwind, (!inline).then(|| prel31(unwind, at + 4)))
        })
        .collect();
    entries.extend(
        gaps.iter()
            .map(|&(output, offset)| (outsecs[output].addr + offset, EXIDX_CANTUNWIND, None)),
    );
    let text_end = outsecs
        .iter()
        .filter(|s| s.flags & (SHF_ALLOC | SHF_EXECINSTR) == SHF_ALLOC | SHF_EXECINSTR)
        .map(|s| s.addr + s.size)
        .max()
        .unwrap_or(0);
    // Stable, so an input's own entry precedes a gap entry at the same place.
    entries.sort_by_key(|&(function, _, _)| function);
    entries.push((text_end, EXIDX_CANTUNWIND, None));
    for (i, (function, unwind, extab)) in entries.into_iter().enumerate() {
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
