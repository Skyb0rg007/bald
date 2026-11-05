use anyhow::Result;
use bald_elf_types::SHT_NOBITS;
use bald_input_types::{FileId, FileRef, InputSymbolId, SymbolId};
use bald_reloc_scan::ScanResult;
use bald_resolve_types::Resolution;
use bald_script_sections::Sections;

use crate::ScanOptions;

pub(super) fn filter_sites(
    result: &mut ScanResult,
    script: Option<&Sections>,
    files: &[FileRef],
    resolution: &Resolution,
    (flags, ifunc_exports): (&[u8], &[InputSymbolId]),
    file: FileId,
    options: ScanOptions<'_>,
) -> Result<()> {
    let object = files[file.index()];
    let mut last = None;
    let mut written = 0;
    for index in 0..result.absolute_sites.len() {
        let site = result.absolute_sites[index];
        let section = site.section().index();
        if last.is_none_or(|(previous, _)| previous != section) {
            let header = &object.sections[section];
            last = Some((
                section,
                header.sh_type == SHT_NOBITS
                    || script.is_some_and(|script| {
                        bald_layout_script_flags::input_relocations_discarded(
                            script,
                            object.origin.source(object.name),
                            object.section_name(header),
                            header.sh_flags,
                        )
                    }),
            ));
        }
        let mut retain = !last.unwrap().1;
        // GNU ld's packing pass preserves base-relative NOLOAD sites. Such
        // targets cannot carry in-place RELR addends and remain RELA records.
        if !retain && options.pack_relative_relocs {
            let relocation = &object.relas_for(section)?.at(site.relocation().index());
            let resolver = if options.arch.is_arm() && relocation.r_addend == 0 && !ifunc_exports.is_empty() {
                let target = InputSymbolId::new(file, SymbolId::from_u32(relocation.sym()));
                let origin = if target.sym.index() < object.first_global {
                    let sym = &object.symbols[target.sym.index()];
                    (sym.sym_type() == bald_elf_types::STT_GNU_IFUNC && !sym.is_undef()).then_some(target)
                } else {
                    let id = resolution.file_globals[file.index()][target.sym.index() - object.first_global];
                    let local = bald_reloc_scan::GF_IFUNC | bald_reloc_scan::GF_BASE_REL;
                    if flags[id.index()] & (local | bald_reloc_scan::GF_INTERPOSABLE) != local {
                        None
                    } else {
                        match resolution.globals[id.index()].def {
                            bald_resolve_types::Definition::Section(origin) => Some(origin),
                            bald_resolve_types::Definition::Common { .. }
                            | bald_resolve_types::Definition::DiscardedCommon { .. }
                            | bald_resolve_types::Definition::LinkerDefined
                            | bald_resolve_types::Definition::Absolute { .. }
                            | bald_resolve_types::Definition::WeakUndef
                            | bald_resolve_types::Definition::DeferredUndef
                            | bald_resolve_types::Definition::Dynamic { .. } => None,
                        }
                    }
                };
                let identity = |origin: InputSymbolId| {
                    let obj = files[origin.file.index()];
                    (origin.file, obj.sym_real_section(origin.sym.index()), obj.symbols[origin.sym.index()].st_value)
                };
                origin.is_some_and(|origin| ifunc_exports.iter().any(|&export| identity(export) == identity(origin)))
            } else {
                false
            };
            retain = !resolver
                && bald_reloc::base_relative_site(
                    object,
                    resolution,
                    (flags, None),
                    InputSymbolId::new(file, SymbolId::from_u32(relocation.sym())),
                    options.arch,
                    (relocation.rtype(), relocation.r_addend),
                );
        }
        if retain {
            result.absolute_sites[written] = site;
            written += 1;
        }
    }
    result.absolute_sites.truncate(written);
    Ok(())
}
