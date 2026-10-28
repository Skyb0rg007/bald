use anyhow::Result;
use bald_elf_types::SHT_NOBITS;
use bald_input_types::{FileId, InputSymbolId, ObjectFile, SymbolId};
use bald_reloc_scan::ScanResult;
use bald_resolve_types::Resolution;
use bald_script_sections::Sections;

use crate::ScanOptions;

pub(super) fn filter_sites(
    result: &mut ScanResult,
    script: Option<&Sections>,
    object: &ObjectFile,
    resolution: &Resolution,
    flags: &[u8],
    file: FileId,
    options: ScanOptions<'_>,
) -> Result<()> {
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
            retain = bald_reloc::base_relative_site(
                object,
                resolution,
                flags,
                InputSymbolId::new(file, SymbolId::from_u32(relocation.sym())),
                (options.arch, None),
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
