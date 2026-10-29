pub mod symbols;
use anyhow::{Context, Result};
use bald_codeview_types as types;
use bald_error::implementation::integer_context as int_context;
use bald_pdb_model::{
    Module, ModuleStream, begin_symbol_record, finish_symbol_record, push32, put16, put32,
};
use rustc_hash::FxHashMap;
pub fn build_module_stream(
    module: &Module<'_>,
    name_ids: &FxHashMap<&str, u32>,
    type_map: &types::Map,
    ids: &types::Records,
) -> Result<ModuleStream> {
    let mut bytes = build_module_symbols(module)?;
    let capacity = module
        .codeview_symbols
        .iter()
        .try_fold(module.c13.len(), |size, chunk| {
            size.checked_add(chunk.len())
                .context("PDB module size overflow")
        })?
        .checked_add(4)
        .context("PDB module size overflow")?;
    bytes.reserve(capacity);
    let mut globals = Vec::new();
    symbols::append(&mut bytes, &mut globals, module, name_ids, type_map, ids)?;
    let symbols_size = u32::try_from(bytes.len())
        .map_err(|e| int_context(e, "PDB module symbols are too large"))?;
    let c13_size = u32::try_from(module.c13.len())
        .map_err(|e| int_context(e, "PDB module lines are too large"))?;
    let extra = module
        .c13
        .len()
        .checked_add(4)
        .context("PDB module stream size overflows usize")?;
    bytes.reserve(extra);
    let c13_start = bytes.len();
    bytes.extend_from_slice(&module.c13);
    for &offset in &module.inlinee_indices {
        let value = types::u32_at(&module.c13, offset)?;
        put32(
            &mut bytes,
            c13_start + offset,
            type_map.remap(value, types::Space::Id)?,
        );
    }
    for (at, name) in &module.checksum_names {
        let id = *name_ids
            .get(name.as_str())
            .with_context(|| format!("source file `{name}` is absent from the PDB name table"))?;
        let dst = c13_start
            .checked_add(*at)
            .and_then(|start| bytes.get_mut(start..start.checked_add(4)?))
            .with_context(|| format!("bad checksum-name patch in module `{}`", module.name))?;
        dst.copy_from_slice(&id.to_le_bytes());
    }
    // Global-reference byte count; the writer lists `globals` here once
    // their offsets in the global symbol stream are known.
    bytes.extend_from_slice(&0u32.to_le_bytes());
    Ok(ModuleStream {
        bytes,
        symbols_size,
        c13_size,
        globals,
    })
}

fn build_module_symbols(module: &Module<'_>) -> Result<Vec<u8>> {
    // Public symbols belong to the shared symbol-record stream and PSI,
    // emitted by index::build. Duplicating them in every module bloats the
    // PDB and forces the global-index pass to scan them a second time.
    let capacity = module
        .name
        .len()
        .checked_add(16)
        .context("PDB module symbol capacity overflows usize")?;
    let mut out = Vec::with_capacity(capacity);
    push32(&mut out, 4); // CV_SIGNATURE_C13

    // An object's own S_OBJNAME, which `symbols::append` copies, names it
    // as lld-link and GNU ld do; one without is named by its path.
    if !symbols::has_object_name(module) {
        let record = begin_symbol_record(&mut out, 0x1101); // S_OBJNAME
        push32(&mut out, 0); // signature
        out.extend_from_slice(&bald_input_file_name::restore(module.name.as_bytes()));
        out.push(0);
        finish_symbol_record(&mut out, record)?;
    }

    Ok(out)
}
