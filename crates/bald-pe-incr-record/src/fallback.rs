//! Retain legacy contribution proofs only where they can add capabilities.
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_REL32, IMAGE_SYM_CLASS_WEAK_EXTERNAL,
};
use bald_pe_write_plan::PeOptions;
use bald_pe_write_prepare::Prepared;
use rustc_hash::FxHashSet;

/// Plain PE32 objects need only the re-placing state. The legacy proof fixes
/// their names, bindings, section kinds and relocation graph, and permits byte
/// edits or growth within their slots: the re-placing engine covers these.
/// Keep the legacy path for maps, header-owned data, weak aliases,
/// selection-sensitive COMDATs and every other special section. A later edit
/// introducing such metadata cannot pass the old plain object's shape proof.
pub fn inputs(
    objects: &[CoffObject<'_>],
    prepared: &Prepared<'_>,
    opts: &PeOptions,
    replacing: bool,
) -> Option<FxHashSet<String>> {
    if !replacing
        || opts.machine != IMAGE_FILE_MACHINE_I386
        || !bald_env::pe_replace()
        || opts.map_names.is_some()
        || opts.base_file
        || opts.guard_cf
        || opts.gnu_symbols
        || !prepared.alternate_by_source.is_empty()
        || !prepared.coff_weak_by_source.is_empty()
    {
        return None;
    }
    Some(
        objects
            .iter()
            .enumerate()
            .filter(|(oi, object)| {
                opts.incremental_inputs
                    .as_ref()
                    .is_none_or(|hot| hot.contains(&object.name))
                    && needs_legacy(object, &prepared.comdats[*oi])
            })
            .map(|(_, object)| object.name.clone())
            .collect(),
    )
}
fn needs_legacy(object: &CoffObject<'_>, roles: &[Option<bald_pe_comdat::Comdat<'_>>]) -> bool {
    if object.symbols.iter().any(|symbol| {
        symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
            || (symbol.section_number == 0 && symbol.value != 0)
            || matches!(
                object.symbol_name(symbol),
                b"_load_config_used" | b"__load_config_used" | b"_tls_used" | b"__tls_used"
            )
    }) {
        return true;
    }
    for (index, role) in roles.iter().enumerate() {
        if matches!(role, Some(bald_pe_comdat::Comdat::Leader { selection, .. })
            if !matches!(*selection, bald_coff_types::IMAGE_COMDAT_SELECT_ANY | bald_coff_types::IMAGE_COMDAT_SELECT_NODUPLICATES))
        {
            return true;
        }
        // Legacy replay permits a non-call REL32 addend to change without
        // relocating its external target. Re-placing may need an interior
        // address proof which that old object did not record.
        let data = object.section_data(&object.sections[index]);
        if object.relocs(index).any(|relocation| {
            relocation.rtype == IMAGE_REL_I386_REL32
                && (object.sections[index].characteristics & bald_coff_types::IMAGE_SCN_CNT_CODE
                    == 0
                    || relocation
                        .virtual_address
                        .checked_sub(1)
                        .and_then(|at| data.get(at as usize))
                        .is_none_or(|byte| !matches!(byte, 0xe8 | 0xe9)))
        }) {
            return true;
        }
        let name = object.section_name_at(index);
        // C13 and ordinary type records use the same PDB rebuilding engine
        // in both paths. Precompiled/server and other debug sections retain
        // their legacy proofs.
        if matches!(
            name,
            b".llvm_addrsig" | b".debug$S" | b".debug$T" | b".debug$H"
        ) {
            continue;
        }
        if ![b".text".as_slice(), b".data", b".rdata", b".bss"]
            .into_iter()
            .any(|prefix| {
                name == prefix
                    || name
                        .strip_prefix(prefix)
                        .is_some_and(|tail| tail.starts_with(b"$"))
            })
        {
            return true;
        }
    }
    false
}
