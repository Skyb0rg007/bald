//! LLD parses binding/visibility under original names before wrapping references.
use bald_input_name::NameHashKeys;
use bald_input_types::{FileId, FileRef, GlobalId};
use bald_resolve_types::{
    Global, RANK_STRONG, RANK_UNDEF, RANK_WEAK, Shard, StrongReference, lookup_gidx,
    merge_visibility,
};

pub fn apply(
    files: &[FileRef],
    file_globals: &[&mut [GlobalId]],
    shards: &[Shard],
    keys: &NameHashKeys,
    globals: &mut [Global],
) {
    let mut demands: Vec<(GlobalId, bool, usize)> = Vec::new();
    let mut direct = Vec::new();
    for (file_index, file) in files.iter().enumerate() {
        for (offset, symbol) in file.symbols[file.first_global..].iter().enumerate() {
            if !symbol.is_undef() {
                continue;
            }
            let target = file_globals[file_index][offset];
            let original_name = file.sym_name(symbol);
            if globals[target.index()].name == original_name {
                if symbol.binding() != 2 {
                    direct.push(target);
                }
                continue;
            }
            if original_name.starts_with(b"__real_") && symbol.binding() != 2 {
                globals[target.index()].rank = RANK_STRONG;
            }
            let Some(original) = lookup_gidx(shards, keys, original_name) else {
                continue;
            };
            let visibility = symbol.st_other & 3;
            if visibility != 0 {
                globals[original.index()].visibility =
                    merge_visibility(globals[original.index()].visibility, visibility);
            }
            if globals[target.index()].name.strip_prefix(b"__wrap_") != Some(original_name) {
                continue;
            }
            let original = &globals[original.index()];
            let strong = original.rank > RANK_WEAK
                || (original.rank == RANK_UNDEF && original.strong_ref.is_some());
            if let Some((_, binding, _)) = demands.iter_mut().find(|(id, _, _)| *id == target) {
                *binding |= strong;
            } else {
                demands.push((target, strong, file_index));
            }
        }
    }
    for (target, strong, file) in demands {
        let global = &mut globals[target.index()];
        if global.rank != RANK_UNDEF
            || direct.contains(&target)
            || matches!(global.strong_ref, Some(StrongReference::Forced))
        {
            continue;
        }
        global.strong_ref =
            strong.then(|| StrongReference::File(FileId::from_usize_unchecked(file)));
    }
}

/// LLD transfers the binding of a real-name reference before merging definitions.
pub fn real_bindings(files: &[FileRef], wrap: &[String]) -> rustc_hash::FxHashMap<Vec<u8>, bool> {
    let mut bindings = rustc_hash::FxHashMap::default();
    if wrap.is_empty() {
        return bindings;
    }
    let wrapped: rustc_hash::FxHashSet<&[u8]> = wrap.iter().map(|n| n.as_bytes()).collect();
    for file in files {
        for sym in &file.symbols[file.first_global..] {
            if sym.is_undef()
                && let Some(original) = file.sym_name(sym).strip_prefix(b"__real_")
                && wrapped.contains(original)
            {
                *bindings.entry(original.to_vec()).or_insert(false) |=
                    sym.binding() != bald_elf_types::STB_WEAK;
            }
        }
    }
    bindings
}
