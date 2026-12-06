//! LLD's defined-symbol wrapping creates the wrapper reference before binding.
pub mod roots;
use bald_resolve_types::{Definition, Global, RANK_WEAK, NameIndex, StrongReference, intern_extra, lookup_gidx};
pub fn intern<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    keys: &bald_input_name::NameHashKeys,
    shards: &mut NameIndex<'_>,
    globals: &mut Vec<Global<'link>>,
    wrap: &[String],
    strong_ir: &[Vec<u8>],
) {
    storage.with_arena(|arena| {
        for name in wrap {
            let Some(real) = lookup_gidx(shards, keys, name.as_bytes()) else {
                continue;
            };
            let global = &globals[real.index()];
            let reference = match global.def {
                Definition::Section(symbol) => global.strong_reference().or(Some(StrongReference::File(symbol.file))),
                Definition::WeakUndef | Definition::DeferredUndef | Definition::Dynamic { .. } => {
                    continue;
                }
                Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::DiscardedCommon { .. } => global.strong_reference(),
            };
            // LLD transfers the resolved original binding, even when a strong
            // reference selected a weak definition. Direct wrapper demands stay.
            // ThinLTO may weaken a strong IR definition. Wrapping preceded
            // codegen, so retain its original demand without changing the
            // generated definition's binding.
            let preserved = strong_ir.iter().any(|original| original.as_slice() == name.as_bytes());
            let reference = if global.rank == RANK_WEAK && !preserved { None } else { reference };
            let name = arena.aligned_copy(format!("__wrap_{name}").as_bytes());
            let wrapper = intern_extra(shards, globals, keys, name);
            let merged = globals[wrapper.index()].strong_ref().or(reference);
            globals[wrapper.index()].set_strong_ref(merged);
        }
    });
}

#[cfg(test)]
mod tests;
