//! GOT loads relaxed out of reach.
//!
//! The scan turns a GOT load of a target bound in the image into a
//! PC-relative form and leaves out the target's slot before any address is
//! known: on x86-64 `mov sym@GOTPCREL(%rip)` and `call *sym@GOTPCREL(%rip)`
//! become a `lea`/direct call, on AArch64 `adrp`/`ldr` becomes `adrp`/`add`
//! (bald-aarch64-got-relax). In an image over 2 GiB (x86-64) or 4 GiB
//! (AArch64's ADRP) the target can be out of reach of the site; GNU ld then
//! uses `mov $imm32` on x86-64 (no PIC), and lld keeps the GOT load. After a
//! layout this walk finds the targets some relaxed site cannot reach either
//! way, and the layout runs again with slots for them, until no new one
//! turns up. The x86-64 apply pass decides each site again with the final
//! addresses ([`bald_x86_got_relax::gotpcrel_reach`]) and finds the slot
//! wherever it needs one; the AArch64 one relaxes exactly the loads whose
//! target has no slot.
#![forbid(unsafe_code)]
use bald_got_types::{GotEntry, GotTarget};
use bald_x86_got_relax::{GotReach, GotUse, classify_gotpcrel_for, gotpcrel_reach};

use anyhow::Result;
use bald_elf_types::{
    Arch, R_AARCH64_ADR_GOT_PAGE, R_X86_64_CODE_4_GOTPCRELX, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX,
    R_X86_64_REX_GOTPCRELX, SHF_ALLOC, SHF_EXECINSTR,
};
use bald_input_types::{FileId, FileRef, InputSymbolId, SymbolId};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC};
use bald_layout_types::Layout;
use bald_reloc_scan::{absolute_global, gotpcrel_relaxable, target_of};
use bald_resolve_types::Resolution;
use rayon::prelude::*;
use rustc_hash::FxHashSet;

/// How far inside the range a relaxed site must stay here. The slots the
/// next layout adds, and the merge-section symbols this walk does not place
/// exactly, move addresses by less.
const MARGIN: i64 = 16 << 20;

/// Add to `far` the targets of `layout`'s relaxed GOT loads that their sites
/// cannot reach; whether any was new. Small positive x86 images with only
/// small symbol values cannot overflow a signed PC displacement. A spare
/// symbol-flag bit records large values (including tagged section aliases)
/// during assignment, so the common case scans bytes rather than relocations.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn extend_far_targets(
    files: &[FileRef],
    resolution: &Resolution,
    layout: &Layout,
    script: Option<&bald_script_sections::Sections>,
    relax: bool,
    far: &mut FxHashSet<GotTarget>,
) -> Result<bool> {
    let reach = match layout.target.arch {
        Arch::X86_64 => 1i64 << 31,
        Arch::Aarch64 | Arch::Aarch64Be => 1i64 << 32,
        _ => return Ok(false),
    };
    // Script values do not appear in any input symbol's st_value. Check
    // only these assigned names, retaining the object-only fast path.
    let script_wide = relax
        && layout.target.arch.is_aarch64()
        && script.is_some_and(|script| {
            script.effective_assignments().any(|assignment| {
                resolution.lookup(assignment.name.as_bytes()).is_some_and(|global| {
                    global.value.resolved_value() >= bald_input_types::symbol_flags::SMALL_ADDRESS_LIMIT
                })
            })
        });
    if !relax
        || layout.target.arch == Arch::X86_64 && layout.synthetic.got.no_relaxable_addresses
        || !long_image(layout, reach)
            && !(layout.target.arch == Arch::X86_64
                && layout.symbols.symbol_flags.par_iter().any(|flags| wide_addresses(flags)))
            // HWASan section aliases carry their tag in st_value, even in a
            // small image. Reuse parsing's per-object fact; ordinary A64
            // objects need neither symbol marking nor a relocation walk.
            && !script_wide
            && !(layout.target.arch.is_aarch64() && files.iter().any(|file| file.symbol_features.has_large_offset()))
    {
        return Ok(false);
    }
    let pic = layout.image.pie || layout.dynamic.shared;
    // In a short A64 image only a large symbol value leaves ADRP's reach.
    // When every such value is a local (assembler constants such as
    // compiler-rt's FEAT_SME2_MASK), only its own file can load it.
    let only_large = layout.target.arch.is_aarch64()
        && !script_wide
        && !long_image(layout, reach)
        && files.iter().filter(|file| file.symbol_features.has_large_offset()).all(|file| {
            file.symbols
                .get(file.first_global..)
                .is_some_and(|globals| globals.iter().all(|symbol| symbol.st_value < (1u64 << 31) - (16 << 20)))
        });
    let found: Vec<Vec<GotTarget>> = files
        .par_iter()
        .enumerate()
        .map(|(file, obj)| {
            if only_large && !obj.symbol_features.has_large_offset() {
                return Ok(Vec::new());
            }
            file_far_targets(resolution, layout, pic, file, obj, reach)
        })
        .collect::<Result<_>>()?;
    let before = far.len();
    far.extend(found.into_iter().flatten());
    Ok(far.len() > before)
}

// A full relocation walk is unnecessary when all values and places are in
// [0, 2GiB - MARGIN). Standard -4 addends then remain in signed range too.
// Inspect eight existing metadata bytes per load, with no extra allocation.
fn wide_addresses(flags: &[u8]) -> bool {
    let (words, tail) = flags.as_chunks::<8>();
    let wide = bald_input_types::symbol_flags::WIDE_ADDRESS;
    words.iter().any(|word| u64::from_ne_bytes(*word) & u64::from_ne_bytes([wide; 8]) != 0)
        || tail.iter().any(|flag| flag & wide != 0)
}

/// Whether allocated addresses need a reach walk independently of known
/// large input values: a wide span or a high image with low absolute targets.
fn long_image(layout: &Layout, reach: i64) -> bool {
    let (low, high) = layout
        .sections
        .outsecs
        .iter()
        // An empty allocated section can still export an address-bearing
        // marker. Its labels constrain GOT relaxation just like its bytes.
        .filter(|section| section.flags & SHF_ALLOC != 0)
        .fold((u64::MAX, 0u64), |(low, high), section| {
            (low.min(section.addr), high.max(section.addr.saturating_add(section.size)))
        });
    high.saturating_sub(low) >= (reach - MARGIN) as u64
        // Low absolute globals (or weak zero) can be far from a high
        // image even when its sections span only a few bytes. The local-
        // only shortcut also relies on a small positive image address.
        || high >= bald_input_types::symbol_flags::SMALL_ADDRESS_LIMIT
}

fn file_far_targets(
    resolution: &Resolution,
    layout: &Layout,
    pic: bool,
    file: usize,
    obj: &FileRef,
    reach: i64,
) -> Result<Vec<GotTarget>> {
    let aarch64 = layout.target.arch != Arch::X86_64;
    let relaxable = |rtype| {
        if aarch64 { rtype == R_AARCH64_ADR_GOT_PAGE } else { gotpcrel(rtype) }
    };
    let got = &layout.synthetic.got;
    let mut far = Vec::new();
    let values = &layout.symbols.values[file];
    let merge = &layout.symbols.symbol_flags[file];
    let globals = &resolution.file_globals[file];
    for (shndx, placement) in layout.sections.placements[file].iter().enumerate() {
        if placement.out_sec == DROPPED || placement.out_sec == MERGE_SEC || placement.out_sec == EH_FRAME_SEC {
            continue;
        }
        let Some(out_sec) = placement.out_sec.output_section() else {
            continue;
        };
        let osec = &layout.sections.outsecs[out_sec];
        if osec.flags & SHF_ALLOC == 0 {
            continue;
        }
        let relas = obj.relas_for(shndx)?;
        if !relas.iter().any(|rela| relaxable(rela.rtype())) {
            continue;
        }
        let bytes = obj.section_bytes(shndx)?;
        let executable = obj.sections[shndx].sh_flags & SHF_EXECINSTR != 0;
        let base = osec.addr + placement.offset;
        for rela in relas.iter().filter(|rela| relaxable(rela.rtype())) {
            let sym = rela.sym() as usize;
            let Some(symbol) = obj.symbols.get(sym) else {
                continue;
            };
            let gidx = sym.checked_sub(obj.first_global).and_then(|index| globals.get(index).copied());
            if sym >= obj.first_global && gidx.is_none() {
                continue;
            }
            let target = target_of(
                gidx,
                InputSymbolId::new(FileId::from_usize_unchecked(file), SymbolId::from_usize_unchecked(sym)),
            );
            // A merge-section symbol's address is its fragment's, which this
            // walk does not look up: give it the slot.
            let value = (merge.get(sym).is_some_and(|flags| flags & bald_input_types::symbol_flags::MERGE == 0))
                .then(|| values.get(sym).and_then(|value| value.get(merge[sym])))
                .flatten();
            let place = base.wrapping_add(rela.r_offset) as i64;
            let in_reach = if aarch64 {
                // The scan relaxed exactly the loads whose target it gave
                // no slot. ADRP reaches the target's page from the site's.
                if got.get(&GotEntry::Addr(target)).is_some() {
                    continue;
                }
                value.is_some_and(|value| aarch64_in_reach(value, place, reach))
            } else {
                let flags = gidx.map(|g| layout.relocations.global_flags[g.index()]);
                if !gotpcrel_relaxable(flags, symbol, pic, !layout.synthetic.iplt.keys.is_empty()) {
                    continue;
                }
                let kind = classify_gotpcrel_for(
                    rela.rtype(),
                    bytes,
                    rela.r_offset,
                    rela.r_addend,
                    executable,
                    layout.target.lld,
                );
                let absolute = flags.map_or_else(|| symbol.is_abs(), absolute_global);
                // A PIC image never relaxes an ALU use to an immediate, so the
                // scan gave it a slot already, wherever its target lands.
                // Counting it far laid the whole link out again only to
                // reorder its slots (ClickHouse debug: 1,508 targets).
                if pic && matches!(kind, GotUse::RelaxAluToImmediate | GotUse::RelaxAlu32ToImmediate) {
                    continue;
                }
                if kind == GotUse::Slot
                    || absolute && !matches!(kind, GotUse::RelaxAluToImmediate | GotUse::RelaxAlu32ToImmediate)
                {
                    continue;
                }
                value.is_some_and(|value| {
                    let site = (value as i64, rela.r_addend, place);
                    gotpcrel_reach(kind, pic, absolute, site, MARGIN) != GotReach::Slot
                })
            };
            if !in_reach {
                far.push(target);
            }
        }
    }
    Ok(far)
}

/// The GOT loads the scan may relax.
fn gotpcrel(rtype: u32) -> bool {
    matches!(rtype, R_X86_64_GOTPCREL | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX | R_X86_64_CODE_4_GOTPCRELX)
}

#[inline]
fn aarch64_in_reach(value: u64, place: i64, reach: i64) -> bool {
    let pages = (value as i64 & !0xfff).wrapping_sub(place & !0xfff);
    pages.unsigned_abs() < (reach - MARGIN) as u64
}

#[cfg(test)]
mod tests {
    #[test]
    fn tagged_aliases_keep_slots_without_signed_overflow() {
        let reach = 1i64 << 32;
        assert!(super::aarch64_in_reach(0x210000, 0x200000, reach));
        for tag in 1u64..=255 {
            assert!(!super::aarch64_in_reach((tag << 56) | 0x210000, 0x200000, reach));
        }
        assert!(super::aarch64_in_reach(u64::MAX - 0xfff, 0x1000, reach));
        let edge = (reach - super::MARGIN) as u64;
        assert!(super::aarch64_in_reach(edge - 0x1000, 0, reach));
        assert!(!super::aarch64_in_reach(edge, 0, reach));
    }
}
