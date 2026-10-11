use anyhow::Result;
use rustc_hash::FxHashMap;

use bald_args_elf::HashStyle;
use bald_elf_types::STT_OBJECT;
use bald_input_types::{DsoId, DynamicSymbolId, GlobalId};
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
    // Index only addresses which need copies. Scanning a DSO's full definition
    // map separately for every COPY relocation is quadratic on data-heavy
    // imports. Retain its iteration order within each address bucket so alias
    // emission remains byte-identical to the per-copy scan.
    type AddressAliases<'link> = FxHashMap<u64, Vec<(&'link [u8], bald_dynamic::DsoSym<'link>)>>;
    let mut by_dso: FxHashMap<DsoId, AddressAliases<'link>> = FxHashMap::default();
    let mut sources = Vec::new();
    // Copies of one library address (`environ`, `__environ`) share a slot:
    // the first one's aliases are the address's other names, and the later
    // ones add none, so every name is exported once.
    let mut copied_names: FxHashMap<(DsoId, u64), Vec<&'link [u8]>> = FxHashMap::default();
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
        if original.protected {
            anyhow::bail!(
                "copy relocation against non-copyable protected symbol `{}' in {}",
                String::from_utf8_lossy(global.name),
                source.name
            );
        }
        let names = copied_names.entry((dso, original.value)).or_default();
        names.push(split_symver(global.name).0);
        if names.len() == 1 {
            sources.push((copy_index, dso, global.name, original.value));
        }
        by_dso
            .entry(dso)
            .or_default()
            .entry(original.value)
            .or_default();
    }
    for (&dso, addresses) in &mut by_dso {
        for (&name, &&symbol) in &dsos[dso.index()].defs {
            if symbol.sym_type == STT_OBJECT
                && let Some(aliases) = addresses.get_mut(&symbol.value)
                && !is_version_lookup_key(name, symbol.version)
            {
                aliases.push((name, symbol));
            }
        }
    }
    let mut pending = Vec::new();
    for (copy_index, dso, copy_name, address) in sources {
        let (copy_base, explicit_version) = split_symver(copy_name);
        let copied = &copied_names[&(dso, address)];
        for &(name, symbol) in &by_dso[&dso][&address] {
            let explicit_base = name == copy_base
                && explicit_version.is_some_and(|(version, _)| symbol.version == Some(version));
            if name != copy_name && !explicit_base && !copied.contains(&name) {
                pending.push((
                    name,
                    copy_index,
                    symbol.sym_type,
                    symbol.weak,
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
    for (name, copy_index, sym_type, weak, size, version) in pending {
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
            // Numbered once `.dynsym`'s order is final.
            index: DynamicSymbolId::from_u32(0),
            sym_type,
            weak,
            copy_record: false,
            size,
        });
        versions.push(version);
    }
    Ok(Aliases { records, versions })
}
