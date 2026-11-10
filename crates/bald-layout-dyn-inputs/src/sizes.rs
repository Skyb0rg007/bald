//! SIZE references settle only after as-needed library selection.
use anyhow::Result;
use bald_elf_types::Arch;
use bald_input_types::{FileRef, GlobalId, SectionRelocationId};
use bald_layout_dyn_select::{DynamicSelection, ImportFlags};
use bald_reloc_scan::GF_STATIC_SIZE;
use bald_resolve_types::Resolution;
pub fn settle(
    arch: Arch,
    files: &[FileRef],
    resolution: &Resolution,
    selection: &DynamicSelection,
    imports: (&ImportFlags, &mut Vec<GlobalId>),
    flags: &mut [u8],
    sites: &mut [Vec<SectionRelocationId>],
) -> Result<()> {
    // Other targets use the high flag bits for their own ABI metadata.
    if !matches!(arch, Arch::X86_64 | Arch::X86) || selection.effective_dynamic.is_empty() {
        return Ok(());
    }
    let mut changed = false;
    for (&global, metadata) in &selection.effective_dynamic {
        if metadata.source.dso().is_none() && imports.0.contains_key(&global) && imports.0[&global].size() {
            flags[global.index()] |= GF_STATIC_SIZE;
            changed = true;
        }
    }
    if !changed {
        return Ok(());
    }
    imports.1.retain(|g| flags[g.index()] & GF_STATIC_SIZE == 0 || !imports.0[g].size_only());
    for (file, sites) in sites.iter_mut().enumerate() {
        let object = files[file];
        let mut kept = Vec::with_capacity(sites.len());
        for &site in sites.iter() {
            let relocation = object.relas_for(site.section().index())?.at(site.relocation().index());
            let global = (relocation.sym() as usize)
                .checked_sub(object.first_global)
                .and_then(|i| resolution.file_globals[file].get(i));
            if !(bald_reloc::size_site(arch, relocation.rtype())
                && global.is_some_and(|g| flags[g.index()] & GF_STATIC_SIZE != 0))
            {
                kept.push(site);
            }
        }
        *sites = kept;
    }
    Ok(())
}
/// A COPY or canonical PLT fixes SIZE fields and PC-relative references locally.
pub fn local_definitions(
    arch: Arch,
    files: &[FileRef],
    resolution: &Resolution,
    flags: &[u8],
    sites: &mut [Vec<SectionRelocationId>],
) -> Result<()> {
    if !matches!(arch, Arch::X86_64 | Arch::X86 | Arch::S390x) {
        return Ok(());
    }
    for (file, sites) in sites.iter_mut().enumerate() {
        let object = files[file];
        let mut kept = 0;
        for i in 0..sites.len() {
            let site = sites[i];
            let relocation = object.relas_for(site.section().index())?.at(site.relocation().index());
            let local_size = (bald_reloc::size_site(arch, relocation.rtype())
                || match arch {
                    Arch::X86_64 => {
                        matches!(relocation.rtype(), bald_elf_types::R_X86_64_PC32 | bald_elf_types::R_X86_64_PC64)
                    }
                    Arch::X86 => relocation.rtype() == bald_elf_types::R_386_PC32,
                    Arch::S390x => {
                        matches!(relocation.rtype(), bald_elf_s390x::R_390_PC32 | bald_elf_s390x::R_390_PC64)
                    }
                    Arch::Aarch64
                    | Arch::Aarch64Be
                    | Arch::Riscv64
                    | Arch::Riscv64Be
                    | Arch::Riscv32
                    | Arch::Riscv32Be
                    | Arch::Sh4
                    | Arch::Sh4Be
                    | Arch::Arm
                    | Arch::ArmBe
                    | Arch::LoongArch64
                    | Arch::LoongArch32
                    | Arch::Ppc64
                    | Arch::Ppc64Be
                    | Arch::Ppc64V1
                    | Arch::Ppc32
                    | Arch::Sparc64
                    | Arch::M68k => false,
                })
                && (relocation.sym() as usize)
                    .checked_sub(object.first_global)
                    .and_then(|i| resolution.file_globals[file].get(i))
                    .is_some_and(|global| flags[global.index()] & bald_reloc_scan::GF_BASE_REL != 0);
            if !local_size {
                sites[kept] = site;
                kept += 1;
            }
        }
        sites.truncate(kept);
    }
    Ok(())
}

/// LLD's default text policy settles read-only COPY/canonical PLT words.
/// Under -z notext the caller must retain these sites: their addresses slide
/// with the PIE and need the ordinary dynamic relocation count/emission.
pub fn readonly_imports(
    files: &[FileRef],
    resolution: &Resolution,
    flags: &[u8],
    sites: &mut [Vec<SectionRelocationId>],
) -> Result<()> {
    let bound = bald_reloc_scan::GF_BASE_REL | bald_reloc_scan::GF_DYNAMIC;
    for (file, sites) in sites.iter_mut().enumerate() {
        let object = files[file];
        let mut kept = 0;
        for i in 0..sites.len() {
            let site = sites[i];
            let section = site.section().index();
            let fixed = if object.sections[section].sh_flags & bald_elf_types::SHF_WRITE == 0 {
                let relocation = object.relas_for(section)?.at(site.relocation().index());
                (relocation.sym() as usize)
                    .checked_sub(object.first_global)
                    .and_then(|i| resolution.file_globals[file].get(i))
                    .is_some_and(|global| flags[global.index()] & bound == bound)
            } else {
                false
            };
            if !fixed {
                sites[kept] = site;
                kept += 1;
            }
        }
        sites.truncate(kept);
    }
    Ok(())
}
