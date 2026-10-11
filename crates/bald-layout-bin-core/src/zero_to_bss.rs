//! `--zero-to-bss`: move converted sections out of their data section.

use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::SHT_NOBITS;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_types::BinCore;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::Deletions;

/// Output sections are found by name, so a data section that became BSS
/// still joins its name's PROGBITS output section, where it is a hole the
/// file has to store. Give such contributions a NOBITS output section of the
/// same name instead — the (name, type) keying mold bins by — and pack the
/// PROGBITS part again without them.
///
/// A section named like a C identifier keeps its contributions together:
/// `__start_NAME`/`__stop_NAME` bracket one output section, and splitting it
/// would leave half the array outside the bounds a program walks.
pub(super) fn split_nobits(core: &mut BinCore<'_>, files: &[FileRef<'_>], deletions: &Deletions) {
    let secs = &mut core.outsecs.secs;
    // Each placed input section with the NOBITS-ness of its input header.
    let placed = || {
        files.iter().enumerate().flat_map(|(file, obj)| {
            core.placements[file]
                .iter()
                .enumerate()
                .filter_map(move |(shndx, placement)| {
                    let out = placement.out_sec.output_section()?;
                    let nobits = obj.sections[shndx].sh_type == SHT_NOBITS;
                    Some((out, placement.offset, file, shndx, nobits))
                })
        })
    };
    let mut mixed = vec![false; secs.len()];
    for (out, _, _, _, nobits) in placed() {
        let sec = &secs[out.index()];
        if nobits && !sec.is_nobits() && !is_c_identifier(&sec.name) {
            mixed[out.index()] = true;
        }
    }
    if !mixed.contains(&true) {
        return;
    }
    let mut members: Vec<_> = placed().filter(|member| mixed[member.0.index()]).collect();
    // Contribution order is placement order; equal offsets (empty sections)
    // keep the file and section order binning walked them in.
    members.sort_unstable_by_key(|&(out, offset, file, shndx, _)| (out, offset, file, shndx));
    let mut nobits_twin: Vec<Option<OutputSectionId>> = vec![None; secs.len()];
    for (index, is_mixed) in mixed.iter().enumerate() {
        if *is_mixed {
            secs[index].size = 0;
        }
    }
    for (out, _, file, shndx, nobits) in members {
        let (size, align) = files[file].section_geometry(shndx);
        let size = size - deletions.total(InputSectionId::from_usize_unchecked(file, shndx));
        let target = if nobits {
            *nobits_twin[out.index()].get_or_insert_with(|| {
                let mut twin = secs[out.index()].clone();
                twin.sh_type = SHT_NOBITS;
                twin.size = 0;
                twin.align = 1;
                secs.push(twin);
                OutputSectionId::from_usize_unchecked(secs.len() - 1)
            })
        } else {
            out
        };
        let sec = &mut secs[target.index()];
        sec.align = sec.align.max(align);
        sec.size = align_up(sec.size, align);
        let placement = &mut core.placements[file][shndx];
        placement.out_sec = target.into();
        placement.offset = sec.size;
        sec.size += size;
    }
}

fn is_c_identifier(name: &[u8]) -> bool {
    name.first().is_some_and(|b| !b.is_ascii_digit())
        && name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}
