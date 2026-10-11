//! x86-64 GOT loads relaxed out of reach.
//!
//! The scan turns a GOT load of a target bound in the image (`mov
//! sym@GOTPCREL(%rip)`, `call *sym@GOTPCREL(%rip)`) into a PC-relative
//! `lea`/direct call and leaves out the target's slot before any address is
//! known. In an image over 2 GiB the target can be out of reach of the
//! site; GNU ld then uses `mov $imm32` (no PIC) and lld keeps the GOT load.
//! After a layout this walk finds the targets some relaxed site cannot
//! reach either way, and the layout runs again with slots for them, until
//! no new one turns up. The apply pass decides each site again with the
//! final addresses ([`bald_reloc_scan::gotpcrel_reach`]) and finds the slot
//! wherever it needs one.
#![forbid(unsafe_code)]

use anyhow::Result;
use bald_elf_types::{
    Arch, R_X86_64_CODE_4_GOTPCRELX, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX,
    SHF_ALLOC, SHF_EXECINSTR,
};
use bald_input_types::{FileId, FileRef, InputSymbolId, SymbolId};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC};
use bald_layout_types::{GotTarget, Layout};
use bald_reloc_scan::{
    GotReach, GotUse, absolute_global, classify_gotpcrel, gotpcrel_reach, gotpcrel_relaxable,
    target_of,
};
use bald_resolve_types::Resolution;
use rayon::prelude::*;
use rustc_hash::FxHashSet;

/// How far inside the 32-bit range a relaxed site must stay here. The slots
/// the next layout adds, and the merge-section symbols this walk does not
/// place exactly, move addresses by less.
const MARGIN: i64 = 16 << 20;

/// Add to `far` the targets of `layout`'s relaxed GOT loads that their sites
/// cannot reach; whether any was new. Only an image spanning nearly 2 GiB
/// can have one (absolute targets keep their slots from the scan), so for
/// every other link this is one pass over the output sections.
pub fn extend_far_targets(
    files: &[FileRef],
    resolution: &Resolution,
    layout: &Layout,
    relax: bool,
    far: &mut FxHashSet<GotTarget>,
) -> Result<bool> {
    if layout.target.arch != Arch::X86_64 || !relax || !long_image(layout) {
        return Ok(false);
    }
    let pic = layout.image.pie || layout.dynamic.shared;
    let found: Vec<Vec<GotTarget>> = files
        .par_iter()
        .enumerate()
        .map(|(file, obj)| file_far_targets(resolution, layout, pic, file, obj))
        .collect::<Result<_>>()?;
    let before = far.len();
    far.extend(found.into_iter().flatten());
    Ok(far.len() > before)
}

/// Whether the allocated sections span far enough for a PC-relative
/// reference between them to leave the 32-bit range.
fn long_image(layout: &Layout) -> bool {
    let (low, high) = layout
        .sections
        .outsecs
        .iter()
        .filter(|section| section.flags & SHF_ALLOC != 0 && section.size != 0)
        .fold((u64::MAX, 0u64), |(low, high), section| {
            (
                low.min(section.addr),
                high.max(section.addr.saturating_add(section.size)),
            )
        });
    high.saturating_sub(low) >= (1u64 << 31) - MARGIN as u64
}

fn file_far_targets(
    resolution: &Resolution,
    layout: &Layout,
    pic: bool,
    file: usize,
    obj: &FileRef,
) -> Result<Vec<GotTarget>> {
    let mut far = Vec::new();
    let values = &layout.symbols.values[file];
    let merge = &layout.symbols.merge_sym[file];
    let globals = &resolution.file_globals[file];
    for (shndx, placement) in layout.sections.placements[file].iter().enumerate() {
        if placement.out_sec == DROPPED
            || placement.out_sec == MERGE_SEC
            || placement.out_sec == EH_FRAME_SEC
        {
            continue;
        }
        let Some(out_sec) = placement.out_sec.output_section() else {
            continue;
        };
        let osec = &layout.sections.outsecs[out_sec.index()];
        if osec.flags & SHF_ALLOC == 0 {
            continue;
        }
        let relas = obj.relas_for(shndx)?;
        if !relas.iter().any(|rela| gotpcrel(rela.rtype())) {
            continue;
        }
        let bytes = obj.section_bytes(shndx)?;
        let executable = obj.sections[shndx].sh_flags & SHF_EXECINSTR != 0;
        let base = osec.addr + placement.offset;
        for rela in relas.iter().filter(|rela| gotpcrel(rela.rtype())) {
            let sym = rela.sym() as usize;
            let Some(symbol) = obj.symbols.get(sym) else {
                continue;
            };
            let gidx = sym
                .checked_sub(obj.first_global)
                .and_then(|index| globals.get(index).copied());
            let flags = gidx.map(|g| layout.relocations.global_flags[g.index()]);
            if (sym >= obj.first_global && gidx.is_none())
                || !gotpcrel_relaxable(flags, symbol, pic)
                || flags.map_or_else(|| symbol.is_abs(), absolute_global)
            {
                continue;
            }
            let kind = classify_gotpcrel(
                rela.rtype(),
                bytes,
                rela.r_offset,
                rela.r_addend,
                executable,
            );
            if kind == GotUse::Slot {
                continue;
            }
            let target = target_of(
                gidx,
                InputSymbolId::new(
                    FileId::from_usize_unchecked(file),
                    SymbolId::from_usize_unchecked(sym),
                ),
            );
            // A merge-section symbol's address is its fragment's, which this
            // walk does not look up: give it the slot.
            let value = (!merge.get(sym).copied().unwrap_or(true))
                .then(|| values.get(sym).and_then(|value| value.get()))
                .flatten();
            let reach = value.map_or(GotReach::Slot, |value| {
                let place = base.wrapping_add(rela.r_offset) as i64;
                gotpcrel_reach(
                    kind,
                    pic,
                    false,
                    (value as i64, rela.r_addend, place),
                    MARGIN,
                )
            });
            if reach == GotReach::Slot {
                far.push(target);
            }
        }
    }
    Ok(far)
}

/// The GOT loads the scan may relax.
fn gotpcrel(rtype: u32) -> bool {
    matches!(
        rtype,
        R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX | R_X86_64_CODE_4_GOTPCRELX
    )
}
