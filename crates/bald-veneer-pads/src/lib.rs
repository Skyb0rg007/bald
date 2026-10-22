//! BTI landing pads for aarch64 range-extension veneers.
//!
//! A veneer reaches its target with `br x16`, which in a BTI image must land
//! on a landing pad (`bti c`, `paciasp`, ...). Compilers leave the pad off
//! functions only ever called directly (static functions, and the many that
//! LTO internalizes), so a veneer to one would fault. As lld does, such a veneer
//! branches instead to a pad, `bti c; b target`, in a group placed just
//! before the target's input section, where the `b` reaches.
//!
//! Pads are planned with the veneers, pessimistically, for the target of
//! every branch that may need a veneer, and are kept as island-free offsets
//! so they survive relayout; routing then keeps the ones veneers use.

use anyhow::Result;
use bald_aarch64_encoding::is_landing_pad;
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR};
use bald_input_types::FileRef;
use bald_layout_merge_types::OutputSectionId;
use bald_veneer_calls::VeneerLayout;
use rayon::prelude::*;

/// A pad's slot: `bti c; b target`, then two `nop`s, like a veneer's.
pub const PAD_SIZE: u64 = 16;
/// Set in a `Veneer`'s target to say the stub is a pad (`bti c; b target`)
/// rather than a veneer; aarch64 code addresses keep it clear.
pub const PAD_TAG: u64 = 1;

/// One output section's pad groups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PadSection {
    pub output: OutputSectionId,
    /// Island-free offsets of the input sections the groups precede,
    /// ascending.
    positions: Vec<u64>,
    /// Each group's targets as island-free offsets, ascending: one pad each.
    targets: Vec<Vec<u64>>,
    /// Pad bytes of the groups before each, then the total.
    prefix: Vec<u64>,
}

impl PadSection {
    fn new(output: OutputSectionId, groups: Vec<(u64, Vec<u64>)>) -> Self {
        let mut prefix = vec![0];
        for (_, targets) in &groups {
            prefix.push(prefix.last().unwrap() + targets.len() as u64 * PAD_SIZE);
        }
        let (positions, targets) = groups.into_iter().unzip();
        Self {
            output,
            positions,
            targets,
            prefix,
        }
    }

    /// Pad bytes in groups at or before `offset` (`inclusive`), or strictly
    /// before it.
    pub fn shift(&self, offset: u64, inclusive: bool) -> u64 {
        let groups = self
            .positions
            .partition_point(|&position| position < offset || (inclusive && position == offset));
        self.prefix[groups]
    }

    pub fn total(&self) -> u64 {
        *self.prefix.last().unwrap()
    }

    /// Each group's position and size in bytes.
    pub fn groups(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        let sizes = self.prefix.windows(2).map(|pair| pair[1] - pair[0]);
        self.positions.iter().copied().zip(sizes)
    }

    /// Each pad as (group position, its offset from the first pad group's
    /// start ignoring other islands, target offset).
    pub fn pads(&self) -> impl Iterator<Item = (u64, u64, u64)> + '_ {
        self.positions
            .iter()
            .zip(&self.targets)
            .zip(&self.prefix)
            .flat_map(|((&position, targets), &before)| {
                (targets.iter().enumerate())
                    .map(move |(k, &target)| (position, before + k as u64 * PAD_SIZE, target))
            })
    }
}

/// The pads of every output section, ordered by output section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pads {
    sections: Vec<PadSection>,
}

impl Pads {
    pub fn sections(&self) -> &[PadSection] {
        &self.sections
    }

    pub fn section(&self, output: OutputSectionId) -> Option<&PadSection> {
        let at = self
            .sections
            .binary_search_by_key(&output, |s| s.output)
            .ok()?;
        Some(&self.sections[at])
    }

    /// [`PadSection::shift`] of `output`'s pads; zero without any.
    pub fn shift(&self, output: OutputSectionId, offset: u64, inclusive: bool) -> u64 {
        self.section(output)
            .map_or(0, |section| section.shift(offset, inclusive))
    }

    pub fn count(&self) -> usize {
        let pads = self.sections.iter().flat_map(|s| &s.targets);
        pads.map(Vec::len).sum()
    }

    /// The pads whose (output section, target offset) `keep` accepts.
    pub fn retain(&self, keep: impl Fn(OutputSectionId, u64) -> bool) -> Self {
        let sections = self.sections.iter().filter_map(|section| {
            let groups: Vec<(u64, Vec<u64>)> = (section.positions.iter())
                .zip(&section.targets)
                .map(|(&position, targets)| {
                    let kept = targets.iter().copied();
                    (
                        position,
                        kept.filter(|&t| keep(section.output, t)).collect(),
                    )
                })
                .filter(|(_, targets): &(u64, Vec<u64>)| !targets.is_empty())
                .collect();
            (!groups.is_empty()).then(|| PadSection::new(section.output, groups))
        });
        Self {
            sections: sections.collect(),
        }
    }

    /// Pads for those of `targets` (addresses in the island-free `layout`)
    /// whose first instruction is not a landing pad. Targets outside every
    /// input section (PLT entries and other linker-made code, which carry
    /// their own pads) need none.
    pub fn plan(
        files: &[FileRef],
        layout: VeneerLayout<'_, '_>,
        mut targets: Vec<u64>,
    ) -> Result<Self> {
        targets.par_sort_unstable();
        targets.dedup();
        let code_flags = SHF_ALLOC | SHF_EXECINSTR;
        let mut code: Vec<(u64, u64, OutputSectionId)> = (layout.outsecs.iter().enumerate())
            .filter(|(_, s)| s.flags & code_flags == code_flags && !s.is_nobits() && s.size > 0)
            .map(|(i, s)| {
                (
                    s.addr,
                    s.addr + s.size,
                    OutputSectionId::from_usize_unchecked(i),
                )
            })
            .collect();
        code.sort_unstable_by_key(|&(start, ..)| start);
        let located: Vec<(OutputSectionId, u64)> = (targets.iter())
            .filter_map(|&target| {
                let at = code
                    .partition_point(|&(start, ..)| start <= target)
                    .checked_sub(1)?;
                let (start, end, output) = code[at];
                (target < end).then_some((output, target - start))
            })
            .collect();
        if located.is_empty() {
            return Ok(Self::default());
        }
        let mut wanted = vec![false; layout.outsecs.len()];
        for &(output, _) in &located {
            wanted[output.index()] = true;
        }
        // The nonempty input sections of those output sections, by offset.
        let wanted = &wanted;
        let mut inputs: Vec<(OutputSectionId, u64, u32, u32)> = (layout.placements.par_iter())
            .enumerate()
            .flat_map_iter(|(file, placements)| {
                placements
                    .iter()
                    .enumerate()
                    .filter_map(move |(shndx, placement)| {
                        let output = placement.out_sec.output_section()?;
                        let size = files[file].section_geometry(shndx).0;
                        (wanted[output.index()] && size > 0).then_some((
                            output,
                            placement.offset,
                            file as u32,
                            shndx as u32,
                        ))
                    })
            })
            .collect();
        inputs.par_sort_unstable();
        let found = located
            .par_iter()
            .map(
                |&(output, target)| -> Result<Option<(OutputSectionId, u64, u64)>> {
                    let at =
                        inputs.partition_point(|&(o, offset, ..)| (o, offset) <= (output, target));
                    let Some(&(o, start, file, shndx)) = at.checked_sub(1).map(|at| &inputs[at])
                    else {
                        return Ok(None);
                    };
                    let bytes = files[file as usize].section_bytes(shndx as usize)?;
                    let at = (target - start) as usize;
                    // Past its section's end the target is linker-made code.
                    let Some(word) = bytes.get(at..at + 4).filter(|_| o == output) else {
                        return Ok(None);
                    };
                    let instruction = u32::from_le_bytes(word.try_into().unwrap());
                    Ok((!is_landing_pad(instruction)).then_some((output, start, target)))
                },
            )
            .collect::<Result<Vec<_>>>()?;
        let mut found: Vec<_> = found.into_iter().flatten().collect();
        found.sort_unstable();
        let mut sections: Vec<PadSection> = Vec::new();
        let mut groups: Vec<(u64, Vec<u64>)> = Vec::new();
        for (at, &(output, start, target)) in found.iter().enumerate() {
            match groups.last_mut() {
                Some((position, targets)) if *position == start => targets.push(target),
                _ => groups.push((start, vec![target])),
            }
            if found.get(at + 1).is_none_or(|&(next, ..)| next != output) {
                sections.push(PadSection::new(output, std::mem::take(&mut groups)));
            }
        }
        Ok(Self { sections })
    }
}

/// A pad's words: `bti c; b target; nop; nop`, the branch from `address + 4`.
pub fn pad_code(address: u64, target: u64) -> [u32; 4] {
    let delta = target.wrapping_sub(address).wrapping_sub(4) as i64 >> 2;
    let branch = bald_aarch64_encoding::patch_field(0x1400_0000, 0, 26, delta as u32);
    let nop = bald_aarch64_encoding::NOP;
    [bald_aarch64_encoding::BTI_C, branch, nop, nop]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(groups: Vec<(u64, Vec<u64>)>) -> PadSection {
        PadSection::new(OutputSectionId::from_u32(3), groups)
    }

    #[test]
    fn shifts_count_groups_at_or_before_an_offset() {
        let pads = section(vec![(0x100, vec![0x100, 0x140]), (0x400, vec![0x480])]);
        assert_eq!(pads.shift(0xff, true), 0);
        assert_eq!(pads.shift(0x100, false), 0);
        assert_eq!(pads.shift(0x100, true), 32);
        assert_eq!(pads.shift(0x400, false), 32);
        assert_eq!(pads.shift(0x400, true), 48);
        assert_eq!(pads.total(), 48);
        let all: Vec<_> = pads.pads().collect();
        assert_eq!(
            all,
            [(0x100, 0, 0x100), (0x100, 16, 0x140), (0x400, 32, 0x480)]
        );
    }

    #[test]
    fn retain_drops_unused_pads_and_empty_groups() {
        let pads = Pads {
            sections: vec![section(vec![
                (0x100, vec![0x100, 0x140]),
                (0x400, vec![0x480]),
            ])],
        };
        let kept = pads.retain(|_, target| target == 0x140);
        assert_eq!(kept.count(), 1);
        assert_eq!(
            kept.sections()[0].pads().collect::<Vec<_>>(),
            [(0x100, 0, 0x140)]
        );
        assert_eq!(pads.retain(|_, _| false), Pads::default());
    }

    #[test]
    fn pad_code_branches_from_its_second_word() {
        assert_eq!(
            pad_code(0x1000, 0x1100),
            [0xd503_245f, 0x1400_003f, 0xd503_201f, 0xd503_201f]
        );
        // Backward: b #-0x104 from 0x1104.
        assert_eq!(pad_code(0x1100, 0x1000)[1], 0x17ff_ffbf);
        // Across the top of the address space the distance wraps, as in a
        // release build, instead of overflowing.
        assert_eq!(pad_code(u64::MAX - 3, 0)[1], 0x1400_0000);
        assert_eq!(pad_code(0, u64::MAX - 3)[1], 0x17ff_fffe);
    }
}
