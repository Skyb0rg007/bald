//! LLD parses binding/visibility under original names before wrapping references.
use bald_input_name::NameHashKeys;
use bald_input_types::{FileId, FileRef, GlobalId};
use bald_resolve_types::{
    Global, RANK_STRONG, RANK_UNDEF, RANK_WEAK, Shard, StrongReference, intern_extra, lookup_gidx,
    merge_visibility,
};

pub fn apply<'link>(
    files: &[FileRef<'link>],
    wrap: &[String],
    file_globals: &[&mut [GlobalId]],
    shards: &mut [Shard],
    keys: &NameHashKeys,
    globals: &mut Vec<Global<'link>>,
) {
    let wrapped: rustc_hash::FxHashSet<_> = wrap.iter().map(|n| n.as_bytes()).collect();
    let mut original_bindings = rustc_hash::FxHashMap::default();
    for (file_index, file) in files.iter().enumerate() {
        for symbol in &file.symbols[file.first_global..] {
            if symbol.is_undef() && wrapped.contains(file.sym_name(symbol)) {
                let id = intern_extra(shards, globals, keys, file.sym_name(symbol));
                if symbol.binding() != 2 && globals[id.index()].rank == RANK_UNDEF {
                    globals[id.index()].strong_ref = Some(StrongReference::File(
                        FileId::from_usize_unchecked(file_index),
                    ));
                }
                *original_bindings
                    .entry(file.sym_name(symbol))
                    .or_insert(false) |= symbol.binding() != 2;
            }
        }
    }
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
                let global = &mut globals[target.index()];
                if global.rank == RANK_UNDEF {
                    global.strong_ref = Some(StrongReference::File(FileId::from_usize_unchecked(
                        file_index,
                    )));
                }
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
            let strong = if original.rank == RANK_UNDEF {
                original_bindings
                    .get(original_name)
                    .copied()
                    .unwrap_or(false)
                    || matches!(original.strong_ref, Some(StrongReference::Forced))
            } else {
                original.rank > RANK_WEAK
            };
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

/// Copy real-alias binding only after option roots have been installed.
pub fn transfer<'a>(
    files: &[FileRef],
    shared_references: impl Iterator<Item = (&'a [u8], bool)>,
    wrap: &[String],
    shards: &[Shard],
    keys: &NameHashKeys,
    globals: &mut [Global],
) {
    let wrapped: rustc_hash::FxHashSet<_> = wrap.iter().map(|n| n.as_bytes()).collect();
    let mut references = rustc_hash::FxHashMap::default();
    for (index, file) in files.iter().enumerate() {
        for sym in &file.symbols[file.first_global..] {
            if sym.is_undef()
                && let Some(name) = file.sym_name(sym).strip_prefix(b"__real_")
                && wrapped.contains(name)
            {
                let reference = references.entry(name).or_insert(None);
                if sym.binding() != 2 {
                    *reference = Some(StrongReference::File(FileId::from_usize_unchecked(index)));
                }
            }
        }
    }
    let mut shared_strong = rustc_hash::FxHashSet::default();
    for (name, strong) in shared_references {
        if let Some(original) = name.strip_prefix(b"__real_")
            && wrapped.contains(original)
        {
            references.entry(original).or_insert(None);
            if strong {
                shared_strong.insert(original);
            }
        }
    }
    for name in &wrapped {
        if !references.contains_key(name)
            && let Some(id) = lookup_gidx(shards, keys, name)
            && globals[id.index()].rank == RANK_UNDEF
        {
            globals[id.index()].strong_ref = None;
        }
    }
    for (name, reference) in references {
        if let Some(id) = lookup_gidx(shards, keys, name) {
            let global = &mut globals[id.index()];
            global.strong_ref = reference;
            if matches!(global.rank, RANK_STRONG | RANK_WEAK) {
                global.rank = if reference.is_some() || shared_strong.contains(name) {
                    RANK_STRONG
                } else {
                    RANK_WEAK
                };
            }
        }
    }
}

/// Capture real-name binding for LLD duplicate diagnostics.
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
