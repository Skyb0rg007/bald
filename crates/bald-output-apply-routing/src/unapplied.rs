//! Clear places emitted by deferred dynamic-relocation routing.
use anyhow::Result;
use bald_elf_types::{Arch, R_X86_64_32, R_X86_64_SIZE32};
use bald_input_types::ObjectFile;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_resolve_types::Resolution;

/// `--no-apply-dynamic-relocs`: zero the words of this section that a RELA
/// dynamic relocation fills, as soon as the section is written, so the
/// build-id digest can still take it while the image is being copied.
/// Exactly the sites `bald_output_dyn` writes a record for: base-relative
/// ones in a PIE or library unless RELR takes them, and those bound to an
/// interposable symbol.
#[cold]
pub fn clear_dynamic_places(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    unapplied: bald_output_apply_types::UnappliedPlaces<'_>,
) -> Result<()> {
    let Some(dynamic) = &layout.dynamic else {
        return Ok(());
    };
    let (file, section) = (job.section.file(), job.section.section());
    let sites = &unapplied.abs64_sites[file.index()];
    let first = sites.partition_point(|site| site.section() < section);
    let mut sites = sites[first..]
        .iter()
        .take_while(|site| site.section() == section)
        .peekable();
    if sites.peek().is_none() {
        return Ok(());
    }
    let relas = obj.relas_for(section.index())?;
    let placement = layout.placements[file.index()][section.index()];
    let output = &layout.outsecs[placement.out_sec.output_index()];
    let align =
        bald_reloc::relr_input_alignment(output, obj.sections[section.index()].sh_addralign);
    let deleted = layout.deletions.section(job.section);
    for site in sites {
        let rela = &relas.at(site.relocation().index());
        let offset = deleted.map_or(rela.r_offset, |deleted| deleted.remap(rela.r_offset));
        let target = bald_input_types::InputSymbolId::new(
            file,
            bald_input_types::SymbolId::from_u32(rela.sym()),
        );
        let recorded = if bald_reloc::base_relative_site(
            obj,
            resolution,
            layout.global_flags,
            target,
            layout.arch,
            (rela.rtype(), rela.r_addend),
        ) {
            layout.pie
                && !(unapplied.relr
                    && bald_reloc::relr_packable(align, offset, layout.arch.word_size()))
        } else {
            bald_reloc::interposable_gidx(obj, resolution, dynamic.preemptible, target).is_some()
                || (layout.pie
                    && layout.arch == Arch::X86_64
                    && bald_reloc::irelative_site(obj, resolution, layout.global_flags, target)
                        .is_some())
        };
        // `-z noreloc-overflow`'s R_X86_64_32 and R_X86_64_SIZE32 are the
        // narrower words, and LoongArch's TLS_DTPREL32.
        let width = if layout.arch == Arch::X86_64
            && matches!(rela.rtype(), R_X86_64_32 | R_X86_64_SIZE32)
            || layout.arch.is_loongarch()
                && rela.rtype() == bald_elf_loongarch::R_LARCH_TLS_DTPREL32
        {
            4
        } else {
            layout.arch.word_size() as usize
        };
        let at = offset as usize;
        if recorded && let Some(place) = dst.get_mut(at..at + width) {
            place.fill(0);
        }
    }
    Ok(())
}
