//! Diagnostics for dynamically generated input relocation records.
use anyhow::Result;
use bald_input_types::{FileRef, SectionRelocationId};
/// Refuse a dynamic relocation aimed at read-only bytes, as `-z text` (the
/// default) asks. The wording follows ld.lld's.
pub fn refuse_textrel(
    files: &[FileRef],
    first_textrel: Option<(usize, SectionRelocationId)>,
    arch: bald_elf_types::Arch,
) -> Result<()> {
    let Some((file_idx, site)) = first_textrel else {
        return Ok(());
    };
    let object = &files[file_idx];
    let section = &object.sections[site.section().index()];
    let (offset, rtype, target) = match object.relas_for(site.section().index()) {
        Ok(relas) => {
            let rela = &relas.at(site.relocation().index());
            let symbol = &object.symbols[rela.sym() as usize];
            let name = String::from_utf8_lossy(object.sym_name(symbol)).into_owned();
            let target = if symbol.binding() != bald_elf_types::STB_LOCAL {
                format!("symbol `{name}'")
            } else if symbol.sym_type() == bald_elf_types::STT_SECTION || name.is_empty() {
                "local symbol".to_owned()
            } else {
                format!("local symbol `{name}'")
            };
            (rela.r_offset, bald_elf_reloc_names::rtype_name(arch, rela.rtype()), target)
        }
        Err(_) => (0, String::from("a relocation"), String::from("a symbol")),
    };
    anyhow::bail!(
        "{}:({}+{offset:#x}): relocation {rtype} cannot be used against {target} in read-only section; recompile with -fPIC, or pass -z notext to allow DT_TEXTREL",
        object.name,
        String::from_utf8_lossy(object.section_name(section)),
    )
}
