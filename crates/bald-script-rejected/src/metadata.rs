//! Metadata BFD preserves when a linker assignment replaces an input symbol.
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashMap;

pub fn redefined(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    lld: bool,
) -> Option<Box<FxHashMap<GlobalId, (u8, u64)>>> {
    if resolution.original_script_defs.is_empty() {
        return None;
    }
    if lld {
        return None;
    }
    let metadata = |definition: Definition| match definition {
        Definition::Section(reference) => {
            let symbol = &files[reference.file.index()].symbols[reference.sym.index()];
            Some((symbol.sym_type(), symbol.st_size))
        }
        Definition::Common { size, .. } | Definition::DiscardedCommon { size } => {
            Some((bald_elf_types::STT_OBJECT, size))
        }
        Definition::Absolute { sym_type, size, .. }
        | Definition::Dynamic { sym_type, size, .. } => Some((sym_type, size)),
        Definition::WeakUndef | Definition::DeferredUndef | Definition::LinkerDefined => None,
    };
    let mut result = FxHashMap::default();
    for (&id, &definition) in &resolution.original_script_defs {
        if let Some(value) = metadata(definition) {
            result.insert(id, value);
        }
    }
    for symbol in &resolution.script_symbols {
        if !matches!(
            resolution.original_script_defs.get(&symbol.global),
            Some(Definition::Dynamic { .. })
        ) && let Some(value) = result.get_mut(&symbol.global)
        {
            value.0 = symbol.sym_type;
        }
    }
    // GNU keeps the destination's original size, including bare aliases.
    // Only the type follows the RHS; fresh aliases still have size zero.
    for &(alias, target) in &resolution.linker_aliases {
        if let Some(id) = resolution.lookup_idx(alias)
            && result.contains_key(&id)
            && !matches!(
                resolution.original_script_defs.get(&id),
                Some(Definition::Dynamic { .. })
            )
            && let Some(target) = resolution.lookup_idx(target)
            && let Some((kind, _)) = result
                .get(&target)
                .copied()
                .or_else(|| metadata(resolution.globals[target.index()].def))
        {
            result.get_mut(&id).unwrap().0 = kind;
        }
    }
    (!result.is_empty()).then(|| Box::new(result))
}
