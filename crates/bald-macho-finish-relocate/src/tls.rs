use anyhow::{Result, bail};
use bald_macho_core::{Arch, Def, Placement, is_tlvp_reloc};
use bald_macho_ids::{InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_reloc::RelocContext;
use bald_macho_types::S_THREAD_LOCAL_VARIABLES;

pub fn check(context: &RelocContext<'_>, jobs: &[(ObjectId, InputSectionId, Placement)], arch: Arch) -> Result<()> {
    if context.imports.tlv.is_empty()
        && !context.out_secs.iter().any(|s| s.flags & bald_macho_types::SECTION_TYPE == S_THREAD_LOCAL_VARIABLES)
    {
        return Ok(());
    }
    for &(object_id, section_id, _) in jobs {
        let object = &context.objects[object_id.index()];
        for relocation in &object.sections[section_id.index()].relocs {
            if is_tlvp_reloc(arch, relocation.r_type())
                || (arch == Arch::Arm64 && relocation.r_type() == bald_macho_types::ARM64_RELOC_ADDEND)
            {
                continue;
            }
            if !relocation.is_extern() {
                if let Some(section) =
                    relocation.symbolnum().checked_sub(1).and_then(|i| object.sections.get(i as usize))
                    && section.sect_type() == S_THREAD_LOCAL_VARIABLES
                {
                    bail!("{}: non-TLV relocation cannot address a thread-local descriptor", object.name);
                }
                continue;
            }
            let symbol_id = SymbolId::from_raw(relocation.symbolnum());
            let symbol = &object.symbols[symbol_id.index()];
            let own = symbol.is_defined_sect().then_some(Def::Section {
                obj: object_id,
                sect: object.sym_sect[symbol_id.index()],
                value: symbol.n_value,
            });
            let name = context.object_names.get(InputSymbolId::new(object_id, symbol_id));
            if context.imports.names.contains(&name) && context.imports.tlv.contains_key(&name) {
                bail!("{}: non-TLV relocation cannot address a thread-local import", object.name);
            }
            let definition = if symbol.is_ext() { context.globals.get(&name).copied().or(own) } else { own };
            if let Some(Def::Section { obj, sect, .. }) = definition
                && context.objects[obj.index()].sections[sect.index()].sect_type() == S_THREAD_LOCAL_VARIABLES
            {
                // A GOT load of a local definition takes no slot, so this
                // is where it meets the variable: worded as lld's GOT_LOAD.
                use bald_macho_types::{ARM64_RELOC_GOT_LOAD_PAGE21, ARM64_RELOC_GOT_LOAD_PAGEOFF12};
                let got = arch == Arch::Arm64
                    && matches!(relocation.r_type(), ARM64_RELOC_GOT_LOAD_PAGE21 | ARM64_RELOC_GOT_LOAD_PAGEOFF12);
                bail!(
                    "{}: {} relocation requires that symbol {} not be thread-local",
                    object.name,
                    if got { "GOT" } else { "non-TLV" },
                    String::from_utf8_lossy(object.sym_name(symbol))
                );
            }
        }
    }
    Ok(())
}
