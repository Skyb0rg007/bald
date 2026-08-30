use anyhow::Result;
use rustc_hash::FxHashMap;

use bald_args_elf::HashStyle;
use bald_elf::STT_OBJECT;
use bald_input_types::{DsoId, GlobalId};
use bald_layout_dyn_common::{dynamic_symbol_hashes, is_version_lookup_key, split_symver};
use bald_layout_dyn_select::EffectiveDynamic;
use bald_layout_types::{
    CopyAlias, CopyRelocation, CopyRelocationId, DynStringOffset, DynamicSymbolHash,
};
use bald_resolve_types::Resolution;

use crate::base::dynamic_metadata;

pub(super) struct Aliases<'link> {
    pub records: Vec<CopyAlias>,
    pub versions: Vec<Option<(DsoId, &'link [u8])>>,
}

pub(super) struct AliasTables<'a> {
    pub dynstr: &'a mut Vec<u8>,
    pub hashes: &'a mut Vec<DynamicSymbolHash>,
}

#[derive(Clone, Copy)]
pub(super) struct AliasPolicy {
    pub hash_style: HashStyle,
    pub cache_hashes: bool,
}

pub(super) fn build_copy_aliases<'link>(
    copies: &[CopyRelocation],
    tables: AliasTables<'_>,
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    policy: AliasPolicy,
) -> Result<Aliases<'link>> {
    // Discover aliases once. Some DSOs have very large definition maps, so a
    // separate capacity-only discovery pass would make COPY handling scan the
    // entire map twice.
    let mut pending = Vec::new();
    for (copy_index, copy) in copies.iter().enumerate() {
        let global = &resolution.globals[copy.global.index()];
        let Some(metadata) = dynamic_metadata(copy.global, resolution, effective) else {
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
            if symbol.value == original.value
                && *name != global.name
                && symbol.sym_type == STT_OBJECT
                && !is_version_lookup_key(name, symbol.version)
                && !explicit_base
            {
                pending.push((
                    *name,
                    copy_index,
                    symbol.sym_type,
                    symbol.size,
                    symbol.version.map(|version| (dso, version)),
                ));
            }
        }
    }
    crate::base::validate_dynstr_growth(
        tables.dynstr.len(),
        pending.iter().map(|(name, ..)| name.len()),
        "COPY alias",
    )?;
    let mut records = Vec::with_capacity(pending.len());
    let mut versions = Vec::with_capacity(pending.len());
    for (name, copy_index, sym_type, size, version) in pending {
        let offset = DynStringOffset::from_usize_unchecked(tables.dynstr.len());
        if policy.cache_hashes {
            tables
                .hashes
                .push(dynamic_symbol_hashes(name, policy.hash_style).into());
        }
        tables.dynstr.extend_from_slice(name);
        tables.dynstr.push(0);
        records.push(CopyAlias {
            name: offset,
            copy: CopyRelocationId::from_usize_unchecked(copy_index),
            sym_type,
            size,
        });
        versions.push(version);
    }
    Ok(Aliases { records, versions })
}
