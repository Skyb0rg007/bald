use anyhow::Result;
use rustc_hash::{FxHashMap, FxHashSet};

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
pub(super) struct AliasPolicy<'a> {
    pub hash_style: HashStyle,
    pub lld: bool,
    pub allow_protected: bool,
    pub cache_hashes: bool,
    pub retained_dsos: &'a [DsoId],
    pub dso_name_globals: &'a [Option<GlobalId>],
    /// Copies of the executable's own COMMON: they lead no alias group.
    pub displaced: &'a FxHashSet<GlobalId>,
}

pub(super) fn build_copy_aliases<'link>(
    copies: &[CopyRelocation],
    tables: AliasTables<'_>,
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    policy: AliasPolicy<'_>,
) -> Result<Aliases<'link>> {
    if copies.is_empty() {
        return Ok(Aliases {
            records: Vec::new(),
            versions: Vec::new(),
        });
    }
    // Index only addresses which need copies. Scanning a DSO's full definition
    // map separately for every COPY relocation is quadratic on data-heavy
    // imports. Retain its iteration order within each address bucket so alias
    // emission remains byte-identical to the per-copy scan.
    type AliasRecord<'link> = (
        &'link [u8],
        &'link bald_dynamic::DsoSym<'link>,
        Option<Option<GlobalId>>,
    );
    // Keep copied spellings in the same bucket and borrow immutable descriptors:
    // discovery needs neither a second address index nor copies of DsoSym.
    #[derive(Default)]
    struct AddressAliases<'link> {
        copied_names: Vec<(&'link [u8], Option<&'link [u8]>)>,
        records: Vec<AliasRecord<'link>>,
        led: bool,
    }
    let mut by_dso: FxHashMap<DsoId, FxHashMap<u64, AddressAliases<'link>>> = FxHashMap::default();
    let mut sources = Vec::new();
    // Copies of one library address (`environ`, `__environ`) share a slot:
    // the first one's aliases are the address's other names, and the later
    // ones add none, so every name is exported once.
    for (copy_index, copy) in copies.iter().enumerate() {
        let global = &resolution.globals[copy.global.index()];
        let Some(metadata) = dynamic_metadata(copy.global, resolution, effective) else {
            continue;
        };
        let Some(dso) = metadata.source.dso() else {
            continue;
        };
        let source = &dsos[dso.index()];
        let Some(original) = source.definition(global.name) else {
            continue;
        };
        if original.protected && !policy.allow_protected {
            anyhow::bail!(
                "copy relocation against non-copyable protected symbol `{}' in {}",
                String::from_utf8_lossy(global.name),
                source.name
            );
        }
        let address = by_dso
            .entry(dso)
            .or_default()
            .entry(original.value)
            .or_default();
        // A displaced COMMON's name is still copied, so no group exports it.
        address
            .copied_names
            .push((split_symver(global.name).0, original.version));
        if !address.led && !policy.displaced.contains(&copy.global) {
            address.led = true;
            sources.push((copy_index, dso, global.name, original.value));
        }
    }
    // The export scan already looked up these names in this same map order.
    // Reuse its positive AND negative answers, including when GC supplied them.
    // Links with an explicit export policy did not make that scan and fall back
    // to individual lookups. No new name table or ordinary-input walk is needed.
    let mut offset = 0;
    for (index, source) in dsos.iter().enumerate() {
        let dso = DsoId::from_usize_unchecked(index);
        if let Some(addresses) = by_dso.get_mut(&dso) {
            for (ordinal, (&name, &symbol)) in source.defs.iter().enumerate() {
                if symbol.sym_type == STT_OBJECT
                // A protected name still denotes the DSO's own storage.
                && !symbol.protected
                && let Some(aliases) = addresses.get_mut(&symbol.value)
                && !is_version_lookup_key(name, symbol.version)
                && !aliases.copied_names.iter().any(|&(copied, version)|
                    copied == name && (!policy.lld || version == symbol.version))
                {
                    aliases.records.push((
                        name,
                        symbol,
                        policy.dso_name_globals.get(offset + ordinal).copied(),
                    ));
                }
            }
        }
        if !policy.dso_name_globals.is_empty() {
            offset += source.defs.len()
                + source
                    .refs
                    .iter()
                    .filter(|r| r.kind != bald_dynamic::DsoRefKind::Needed)
                    .count();
        }
    }
    let mut pending = Vec::new();
    for (copy_index, dso, copy_name, address) in sources {
        let (copy_base, explicit_version) = split_symver(copy_name);
        for &(name, symbol, cached) in &by_dso[&dso][&address].records {
            let explicit_base = name == copy_base
                && explicit_version.is_some_and(|(version, _)| symbol.version == Some(version));
            if name != copy_name
                && !explicit_base
                && alias_binds_to_copy(
                    name,
                    dso,
                    dsos,
                    resolution,
                    effective,
                    policy.retained_dsos,
                    cached,
                )
            {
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

/// A DSO's same-address name is an alias of this copy only if that definition
/// wins resolution. Otherwise exporting it would override a regular definition
/// (and duplicate its dynsym entry), or interpose an earlier library's storage.
fn alias_binds_to_copy(
    name: &[u8],
    source: DsoId,
    dsos: &[bald_dynamic::SharedObject<'_>],
    resolution: &Resolution<'_>,
    effective: &FxHashMap<GlobalId, EffectiveDynamic>,
    retained: &[DsoId],
    cached: Option<Option<GlobalId>>,
) -> bool {
    if let Some(global) = cached.unwrap_or_else(|| resolution.lookup_idx(name)) {
        return crate::base::dynamic_metadata(global, resolution, effective)
            .is_some_and(|metadata| metadata.source.dso() == Some(source));
    }
    // Unreferenced aliases have no global record. Check only the preceding
    // retained providers; discarded --as-needed inputs cannot shadow them.
    !retained
        .iter()
        .take_while(|&&provider| provider != source)
        .any(|provider| dsos[provider.index()].defs.contains_key(name))
}
