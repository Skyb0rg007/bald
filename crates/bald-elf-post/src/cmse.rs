use bald_args_elf::LinkArgs;

/// Finish the ARMv8-M Secure Gateway import library from its generated veneers.
pub fn import_library(
    output: &std::path::Path,
    args: &LinkArgs<'_, '_>,
    files: &[bald_input_types::FileRef<'_>],
    resolution: &bald_resolve_types::Resolution<'_>,
    layout: &bald_layout_types::Layout<'_>,
) -> anyhow::Result<()> {
    if !args.elf.linking.cmse_implib {
        if let Some(path) = &args.elf.linking.out_implib {
            return crate::implib::write(output, path);
        }
        return Ok(());
    }
    let veneers = bald_arm_cmse::linked_entries(
        files,
        |file, index| {
            layout
                .symbols
                .values
                .get(file)?
                .get(index)?
                .get(layout.symbols.symbol_flags[file][index])
        },
        |name| match resolution.lookup(name).map(|global| global.def) {
            Some(bald_resolve_types::Definition::Section(id)) => {
                files[id.file.index()].symbols[id.sym.index()].st_info >> 4
            }
            _ => bald_elf_types::STB_GLOBAL,
        },
    )?;
    let linked = bald_arm_cmse::Linked {
        veneers,
        section: (layout.sections.outsecs.iter())
            .find(|section| &*section.name == b".gnu.sgstubs")
            .map(|section| section.addr),
        flags: layout.target.e_flags,
    };
    let linking = &args.elf.linking;
    let library = bald_arm_cmse::finish(
        &linked,
        linking.in_implib.as_deref(),
        linking.out_implib.as_deref(),
    )?;
    if let (Some(path), Some(library)) = (&linking.out_implib, library) {
        std::fs::write(path, library)
            .map_err(|error| anyhow::anyhow!("cannot write {}: {error}", path.display()))?;
    }
    Ok(())
}
