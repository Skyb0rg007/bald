//! Native object demand: which interest names an object references or defines.
use bald_elf_types::STB_WEAK;
use bald_input_name::{NameHashKeys, name_confirm};
use bald_input_types::ObjectFile;
use bald_resolve_demand_state::catalog::Names;
use bald_resolve_extract_types::demand::Kind as DemandKind;
use rustc_hash::FxHashMap;

/// Wrapped names' (hash, length) identities, from the reference to its target.
pub type Renames = FxHashMap<(u64, usize), (u64, usize)>;

/// Scan `object`'s globals against `names`, recording each match's kind.
pub fn scan_object(
    name_hash_keys: &NameHashKeys,
    object: &ObjectFile<'_>,
    (names, renames): (&Names, &Renames),
    hits: &mut Vec<(usize, DemandKind)>,
) {
    let first_global = object.first_global.min(object.symbols.len());
    let globals = object.symbols.len() - first_global;
    let metadata = object.gsym_meta_all();
    let mut note = |index: usize, slot: usize| {
        let symbol = &object.symbols[index];
        let kind = if symbol.is_undef() {
            if symbol.st_other & 3 != 0 {
                // This name already requires a regular provider at this read.
                DemandKind::StrongDefinition
            } else if symbol.binding() == STB_WEAK {
                if !names.track_weak {
                    return;
                }
                DemandKind::WeakReference
            } else {
                DemandKind::Reference
            }
        } else if symbol.is_common() {
            if symbol.st_other & 3 != 0 { DemandKind::StrongDefinition } else { DemandKind::Common }
        } else if symbol.binding() == STB_WEAK {
            DemandKind::WeakDefinition
        } else {
            DemandKind::StrongDefinition
        };
        hits.push((slot, kind));
    };
    if object.versioned_globals {
        for index in first_global..object.symbols.len() {
            if object.symbols[index].is_undef() || object.symbols[index].is_common() {
                continue;
            }
            let name = object.sym_name(&object.symbols[index]);
            if let Some(at) = name.windows(2).position(|pair| pair == b"@@")
                && let Some(slot) = names.find(name_confirm(name_hash_keys, &name[..at]), at)
            {
                note(index, slot);
            }
        }
    }
    if metadata.len() >= globals {
        for (offset, meta) in metadata[..globals].iter().enumerate() {
            let raw = (meta.c, meta.len as usize);
            let (confirm, len) = if !renames.is_empty() && object.symbols[first_global + offset].is_undef() {
                renames.get(&raw).copied().unwrap_or(raw)
            } else {
                raw
            };
            if names.may_contain(confirm)
                && let Some(slot) = names.find(confirm, len)
            {
                note(first_global + offset, slot);
            }
        }
        return;
    }
    for index in first_global..object.symbols.len() {
        let (name, _, confirm) = object.sym_name_hashed2_at(name_hash_keys, index);
        let (confirm, len) = if object.symbols[index].is_undef() {
            renames.get(&(confirm, name.len())).copied().unwrap_or((confirm, name.len()))
        } else {
            (confirm, name.len())
        };
        if let Some(slot) = names.find(confirm, len) {
            note(index, slot);
        }
    }
}
