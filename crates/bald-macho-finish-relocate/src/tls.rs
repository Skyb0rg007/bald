use anyhow::{Result, bail};
use bald_macho_core::{Arch, Def, Placement, is_tlvp_reloc};
use bald_macho_ids::{InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_names::NameId;
use bald_macho_reloc::RelocContext;
use bald_macho_types::S_THREAD_LOCAL_VARIABLES;
use rustc_hash::FxHashSet;

struct Scan {
    arch: Arch,
    tlv_imports: bool,
    /// The globals defined in a thread-local descriptor section: a handful,
    /// where `globals` holds every name of the link.
    tlv_globals: FxHashSet<NameId>,
}

/// Reject non-TLV relocations that reach a thread-local descriptor, import or
/// definition. Every relocation of the link is visited, so the jobs run in
/// parallel, and an external symbol consults the few thread-local globals
/// rather than every global. The error reported is the earliest job's, as a
/// serial walk finds.
pub fn check(context: &RelocContext<'_>, jobs: &[(ObjectId, InputSectionId, Placement)], arch: Arch) -> Result<()> {
    use rayon::prelude::*;
    let tlv_imports = !context.imports.tlv.is_empty();
    if !tlv_imports
        && !context.out_secs.iter().any(|s| s.flags & bald_macho_types::SECTION_TYPE == S_THREAD_LOCAL_VARIABLES)
    {
        return Ok(());
    }
    let tlv_globals = context
        .globals
        .iter()
        .filter(|&(_, &definition)| is_tlv(context, Some(definition)))
        .map(|(&name, _)| name)
        .collect();
    let scan = Scan { arch, tlv_imports, tlv_globals };
    match jobs
        .par_iter()
        .find_map_first(|&(object_id, section_id, _)| check_section(context, &scan, object_id, section_id).err())
    {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn is_tlv(context: &RelocContext<'_>, definition: Option<Def>) -> bool {
    matches!(definition, Some(Def::Section { obj, sect, .. })
        if context.objects[obj.index()].sections[sect.index()].sect_type() == S_THREAD_LOCAL_VARIABLES)
}

fn check_section(
    context: &RelocContext<'_>,
    scan: &Scan,
    object_id: ObjectId,
    section_id: InputSectionId,
) -> Result<()> {
    let Scan { arch, tlv_imports, ref tlv_globals } = *scan;
    let object = &context.objects[object_id.index()];
    for relocation in &object.sections[section_id.index()].relocs {
        if is_tlvp_reloc(arch, relocation.r_type())
            || (arch == Arch::Arm64 && relocation.r_type() == bald_macho_types::ARM64_RELOC_ADDEND)
        {
            continue;
        }
        if !relocation.is_extern() {
            if let Some(section) = relocation.symbolnum().checked_sub(1).and_then(|i| object.sections.get(i as usize))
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
        let own_tlv = is_tlv(context, own);
        let external = symbol.is_ext();
        let name = (tlv_imports || (external && (own_tlv || !tlv_globals.is_empty())))
            .then(|| context.object_names.get(InputSymbolId::new(object_id, symbol_id)));
        if let Some(name) = name
            && tlv_imports
            && context.imports.tlv.contains_key(&name)
            && context.imports.names.contains(&name)
        {
            bail!("{}: non-TLV relocation cannot address a thread-local import", object.name);
        }
        // An external symbol resolves to its global definition, else its own.
        let thread_local = match name {
            Some(name) if external && own_tlv => is_tlv(context, context.globals.get(&name).copied().or(own)),
            Some(name) if external => tlv_globals.contains(&name),
            _ => !external && own_tlv,
        };
        if thread_local {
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
    Ok(())
}
