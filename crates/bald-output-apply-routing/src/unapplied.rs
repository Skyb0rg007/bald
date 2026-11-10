//! Clear places emitted by deferred dynamic-relocation routing.
use anyhow::Result;
use bald_elf_types::{Arch, R_X86_64_32, R_X86_64_SIZE32};
use bald_input_types::ObjectFile;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_resolve_types::Resolution;
#[cold]
#[expect(clippy::wildcard_enum_match_arm)]
pub fn clear_dynamic_places(
    job: &Job,
    dst: &mut [u8],
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    unapplied: bald_output_apply_types::UnappliedPlaces<'_>,
) -> Result<()> {
    match layout.arch {
        Arch::Sparc64 => clear::<true, false>(job, dst, obj, resolution, layout, unapplied),
        Arch::M68k => clear::<false, true>(job, dst, obj, resolution, layout, unapplied),
        _ => clear::<false, false>(job, dst, obj, resolution, layout, unapplied),
    }
}
#[cold]
fn clear<const SPARC: bool, const M68K: bool>(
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
    let mut sites = sites[first..].iter().take_while(|site| site.section() == section).peekable();
    if sites.peek().is_none() {
        return Ok(());
    }
    let relas = obj.relas_for(section.index())?;
    let placement = layout.placements[file.index()][section.index()];
    let output = &layout.outsecs[placement.out_sec.output_index()];
    let deleted = layout.deletions.section(job.section);
    for site in sites {
        let rela = &relas.at(site.relocation().index());
        let offset = deleted.map_or(rela.r_offset, |deleted| deleted.remap(rela.r_offset));
        let address = output.addr
            + placement.offset
            + bald_layout_placement::legacy::offset(obj, section.index(), &output.name, offset, layout.lld)?;
        let target = bald_input_types::InputSymbolId::new(file, bald_input_types::SymbolId::from_u32(rela.sym()));
        let recorded = if unapplied.apply_relative {
            !bald_reloc::base_relative_target_cached(obj, resolution, layout.global_flags, target)
                && bald_reloc::symbolic_word_gidx(
                    obj,
                    resolution,
                    (dynamic.preemptible, layout.global_flags),
                    section.index(),
                    target,
                    layout.pie || bald_reloc_scan::nopie_weak_words(layout.arch, layout.lld),
                )
                .is_some()
        } else if bald_reloc::base_relative_site(
            obj,
            resolution,
            (layout.global_flags, Some(layout.iplt)),
            target,
            layout.arch,
            (rela.rtype(), rela.r_addend),
        ) {
            layout.pie
                && !(unapplied.relr
                    && bald_reloc::relr_word_site(layout.arch, rela.rtype())
                    && !bald_reloc::unaligned_dynamic_word(layout.arch, layout.lld, address)
                    && bald_reloc::relr_input_packable(
                        output,
                        obj.sections[section.index()].sh_addralign,
                        offset | address,
                        layout.arch.word_size(),
                    ))
        } else {
            bald_reloc::symbolic_word_gidx(
                obj,
                resolution,
                (dynamic.preemptible, layout.global_flags),
                section.index(),
                target,
                layout.pie || bald_reloc_scan::nopie_weak_words(layout.arch, layout.lld),
            )
            .is_some()
                || layout.pie && bald_reloc_scan::tp_word(layout.arch, rela.rtype())
                || (layout.pie
                    && layout.arch == Arch::X86_64
                    && bald_reloc::irelative_site(obj, resolution, (layout.global_flags, Some(layout.iplt)), target)
                        .is_some())
        };
        if recorded
            && SPARC
            && !matches!(
                bald_elf_sparc64::r_type(rela.rtype()),
                bald_elf_sparc64::R_SPARC_64 | bald_elf_sparc64::R_SPARC_UA64 | bald_elf_sparc64::R_SPARC_REGISTER
            )
        {
            let (width, keep) = bald_elf_sparc64::icf_field(rela.rtype());
            if let Some(place) = dst.get_mut(offset as usize..offset as usize + width) {
                let mut word = [0u8; 8];
                word[8 - width..].copy_from_slice(place);
                let value = u64::from_be_bytes(word) & keep;
                place.copy_from_slice(&value.to_be_bytes()[8 - width..]);
            }
            continue;
        }
        // `-z noreloc-overflow`'s R_X86_64_32 and R_X86_64_SIZE32 are the
        // narrower words, and LoongArch's TLS_DTPREL32.
        if recorded && layout.arch.is_ppc64() && bald_elf_ppc64::halfword_field(rela.rtype()) {
            // Apply already encoded the addend into this halfword. The loader
            // overwrites that field, preserving neighboring opcode/DS bits.
            continue;
        }
        let width = if M68K {
            match rela.rtype() {
                bald_elf_m68k::R_68K_8 => 1,
                bald_elf_m68k::R_68K_16 => 2,
                _ => 4,
            }
        } else if SPARC {
            8
        } else if layout.arch == Arch::X86_64 && matches!(rela.rtype(), R_X86_64_32 | R_X86_64_SIZE32)
            || layout.arch.is_loongarch() && rela.rtype() == bald_elf_loongarch::R_LARCH_TLS_DTPREL32
            || layout.arch.is_ppc64() && rela.rtype() == bald_elf_ppc64::R_PPC64_REL32
            || layout.arch == Arch::S390x && rela.rtype() == bald_elf_s390x::R_390_PC32
        {
            4
        } else {
            layout.arch.word_size() as usize
        };
        let at = offset as usize;
        if recorded && let Some(place) = dst.get_mut(at..at + width) {
            if unapplied.apply_relative {
                place.copy_from_slice(&rela.r_addend.to_le_bytes()[..width]);
                if layout.arch.big_endian() {
                    place.reverse();
                }
            } else {
                place.fill(0);
            }
        }
    }
    Ok(())
}
