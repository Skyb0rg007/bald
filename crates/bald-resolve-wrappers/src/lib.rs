//! LLD's defined-symbol wrapping creates the wrapper reference before binding.
pub mod roots;
use bald_resolve_types::{
    Definition, Global, RANK_WEAK, Shard, StrongReference, intern_extra, lookup_gidx,
};
pub fn intern<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    keys: &bald_input_name::NameHashKeys,
    shards: &mut [Shard],
    globals: &mut Vec<Global<'link>>,
    wrap: &[String],
) {
    storage.with_arena(|arena| {
        for name in wrap {
            let Some(real) = lookup_gidx(shards, keys, name.as_bytes()) else {
                continue;
            };
            let global = &globals[real.index()];
            let reference = match global.def {
                Definition::Section(symbol) => global
                    .strong_reference()
                    .or(Some(StrongReference::File(symbol.file))),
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
            let reference = if global.rank == RANK_WEAK {
                None
            } else {
                reference
            };
            let name = arena.aligned_copy(format!("__wrap_{name}").as_bytes());
            let wrapper = intern_extra(shards, globals, keys, name);
            globals[wrapper.index()].strong_ref = globals[wrapper.index()].strong_ref.or(reference);
        }
    });
}

#[cfg(test)]
mod tests;
