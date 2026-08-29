use rustc_hash::FxHashMap;

use bald_args_elf::HashStyle;
use bald_elf::STT_OBJECT;
use bald_input_types::{DsoId, GlobalId};
use bald_layout_dyn_common::{dynamic_symbol_hashes, is_version_lookup_key, split_symver};
use bald_layout_dyn_select::EffectiveDynamic;
use bald_layout_types::{CopyAlias, CopyRelocationId, DynInfo, DynStringOffset};
use bald_resolve_types::Resolution;

use crate::base::dynamic_metadata;

pub(super) fn build_copy_aliases<'link>(
    info: &mut DynInfo,
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    hash_style: HashStyle,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    cache_hashes: bool,
) -> Vec<Option<(DsoId, &'link [u8])>> {
    let mut versions = Vec::new();
    for copy_index in 0..info.copies.len() {
        let global_index = info.copies[copy_index].global;
        let global = &resolution.globals[global_index.index()];
        let Some(metadata) = dynamic_metadata(global_index.get(), resolution, effective) else {
            continue;
        };
        let Some(dso) = metadata.source.dso() else {
            continue;
        };
        let source = &dsos[dso.index()];
        let Some(original) = source.defs.get(global.name) else {
            continue;
        };
        let (copy_base, explicit_version) = split_symver(global.name);
        for (name, symbol) in &source.defs {
            let explicit_base = *name == copy_base
                && explicit_version.is_some_and(|(version, _)| symbol.version == Some(version));
            if symbol.value != original.value
                || *name == global.name
                || symbol.sym_type != STT_OBJECT
                || is_version_lookup_key(name, symbol.version)
                || explicit_base
            {
                continue;
            }
            let offset = DynStringOffset::from_usize(info.dynstr.len());
            if cache_hashes {
                info.dynsym_hashes
                    .push(dynamic_symbol_hashes(name, hash_style));
            }
            info.dynstr.extend_from_slice(name);
            info.dynstr.push(0);
            info.copy_aliases.push(CopyAlias {
                name: offset,
                copy: CopyRelocationId::from_usize(copy_index),
                sym_type: symbol.sym_type,
                size: symbol.size,
            });
            versions.push(symbol.version.map(|version| (dso, version)));
        }
    }
    versions
}
