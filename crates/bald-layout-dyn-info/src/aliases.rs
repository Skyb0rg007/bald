use anyhow::Result;
use bald_dso_definitions::DsoSym;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_args_elf::HashStyle;
use bald_elf_types::STT_OBJECT;
use bald_input_types::{DsoId, DynamicSymbolId, GlobalId};
use bald_layout_dyn_common::{dynamic_symbol_hashes, is_version_lookup_key, split_symver};
use bald_layout_dyn_select::EffectiveDynamic;
use bald_layout_types::{CopyAlias, CopyRelocation, CopyRelocationId, DynStringOffset, DynamicSymbolHash};
use bald_resolve_types::Resolution;

use crate::base::dynamic_metadata;

pub(super) struct Aliases<'link> {
    pub weak_copies: bool,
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
        return Ok(Aliases { weak_copies: false, records: Vec::new(), versions: Vec::new() });
    }
    let mut weak_copies = false;
    type AliasRecord<'link> = (&'link [u8], &'link DsoSym<'link>, Option<Option<GlobalId>>);
    type CopiedName<'link> = (&'link [u8], Option<&'link [u8]>, &'link DsoSym<'link>);
    #[derive(Default)]
    struct AddressAliases<'link> {
        copied_names: Vec<CopiedName<'link>>,
        records: Vec<AliasRecord<'link>>,
        led: bool,
        strong: bool,
        weak: bool,
        strong_alias: Option<(&'link [u8], &'link DsoSym<'link>)>,
    }
    let mut by_dso: FxHashMap<DsoId, FxHashMap<u64, AddressAliases<'link>>> = FxHashMap::default();
    let mut sources = Vec::new();
    for (copy_index, copy) in copies.iter().enumerate() {
        let global = &resolution.globals[copy.global.index()];
        let Some(metadata) = dynamic_metadata(copy.global, resolution, effective) else {
            continue;
        };
        let Some(dso) = metadata.source.dso() else {
            continue;
        };
        let source = &dsos[dso.index()];
        let Some(original) = source.definition(global.name()) else {
            continue;
        };
        if !policy.lld && (original.is_absolute() || original.is_common()) {
            continue;
        }
        if original.protected
            && !policy.allow_protected
            && (policy.lld
                || policy
                    .retained_dsos
                    .iter()
                    .rev()
                    .filter_map(|d| dsos[d.index()].defs.get(global.name()))
                    .find(|s| s.version.is_some())
                    .is_none_or(|s| s.protected))
        {
            anyhow::bail!(
                "copy relocation against non-copyable protected symbol `{}' in {}",
                String::from_utf8_lossy(global.name()),
                source.name
            );
        }
        weak_copies |= original.weak;
        let address = by_dso.entry(dso).or_default().entry(original.value).or_default();
        address.strong |= !original.weak;
        address.weak |= original.weak;
        address.copied_names.push((split_symver(global.name()).0, original.version, original));
        if !address.led && !policy.displaced.contains(&copy.global) {
            address.led = true;
            sources.push((copy_index, dso, global.name(), original.value));
        }
    }
    let mut offset = 0;
    for (index, source) in dsos.iter().enumerate() {
        let dso = DsoId::from_usize_unchecked(index);
        if let Some(addresses) = by_dso.get_mut(&dso) {
            let consider = |addresses: &mut FxHashMap<u64, AddressAliases<'link>>,
                            ordinal: usize,
                            name: &'link [u8],
                            symbol: &'link DsoSym<'link>| {
                if symbol.sym_type != STT_OBJECT || is_version_lookup_key(name, symbol.version) {
                    return;
                }
                let Some(aliases) = addresses.get_mut(&symbol.value) else { return };
                if !policy.lld
                    && !symbol.weak
                    && aliases.weak
                    && aliases.copied_names.iter().any(|&(_, _, copied)| copied.weak && copied.same_location(*symbol))
                    && aliases.strong_alias.is_none_or(|(_, previous)| {
                        (symbol.size, source.definition_index(symbol))
                            >= (previous.size, source.definition_index(previous))
                    })
                {
                    aliases.strong_alias = Some((name, symbol));
                }
                if !symbol.protected
                    && !aliases
                        .copied_names
                        .iter()
                        .any(|&(copied, version, _)| copied == name && (!policy.lld || version == symbol.version))
                {
                    aliases.records.push((name, symbol, policy.dso_name_globals.get(offset + ordinal).copied()));
                }
            };
            // An exact library's walk tests each raw symbol first and fills
            // only the records of candidates, at the positions a full walk has.
            let keys = source.defs.key_count();
            if keys > 0 {
                let mut ordinal = 0;
                source.defs.for_each_key(0..keys, |name, index| {
                    let raw = source.defs.raw_symbol(index).expect("an exact library");
                    if raw.sym_type() == STT_OBJECT
                        && addresses.contains_key(&{ raw.st_value })
                        && let Some(&symbol) = source.defs.record(index)
                    {
                        consider(addresses, ordinal, name, symbol);
                    }
                    ordinal += 1;
                });
            } else {
                for (ordinal, (&name, &symbol)) in source.defs.iter().enumerate() {
                    consider(addresses, ordinal, name, symbol);
                }
            }
        }
        if !policy.dso_name_globals.is_empty() {
            offset +=
                source.defs.len() + source.refs.iter().filter(|r| r.kind != bald_dynamic::DsoRefKind::Needed).count();
        }
    }
    let mut pending = Vec::new();
    for (copy_index, dso, copy_name, address) in sources {
        let (copy_base, explicit_version) = split_symver(copy_name);
        let group = &by_dso[&dso][&address];
        if !policy.lld
            && !policy.allow_protected
            && let Some((name, symbol)) = group.strong_alias
            && symbol.protected
        {
            anyhow::bail!(
                "copy relocation against non-copyable protected symbol `{}' in {}",
                String::from_utf8_lossy(name),
                dsos[dso.index()].name
            );
        }
        let has_strong = group.strong || group.strong_alias.is_some() || group.records.iter().any(|(_, s, _)| !s.weak);
        let protected_alias = group
            .strong_alias
            .filter(|(_, symbol)| policy.allow_protected && symbol.protected)
            .map(|(name, symbol)| (name, symbol, None));
        for (name, symbol, cached) in group.records.iter().copied().chain(protected_alias) {
            let explicit_base =
                name == copy_base && explicit_version.is_some_and(|(version, _)| symbol.version == Some(version));
            if (policy.lld || symbol.weak && has_strong || !symbol.weak && dsos[dso.index()].defs[copy_name].weak)
                && name != copy_name
                && !explicit_base
                && alias_binds_to_copy(name, dso, dsos, resolution, effective, policy.retained_dsos, cached)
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
    if policy.lld && pending.len() > 1 {
        pending.sort_by_key(|(name, copy_index, ..)| {
            let dso = dynamic_metadata(copies[*copy_index].global, resolution, effective)
                .and_then(|metadata| metadata.source.dso())
                .unwrap();
            (dso.index(), dsos[dso.index()].definition_index(dsos[dso.index()].defs[name]))
        });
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
            tables.hashes.push(dynamic_symbol_hashes(name, policy.hash_style).into());
        }
        tables.dynstr.extend_from_slice(name);
        tables.dynstr.push(0);
        records.push(CopyAlias {
            name: offset,
            copy: CopyRelocationId::from_usize_unchecked(copy_index),
            index: DynamicSymbolId::from_u32(0),
            sym_type,
            weak,
            copy_record: false,
            size,
        });
        versions.push(version);
    }
    Ok(Aliases { records, versions, weak_copies })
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
    // retained providers; discarded --as-needed inputs cannot shadow them.
    !retained
        .iter()
        .take_while(|&&provider| provider != source)
        .any(|provider| dsos[provider.index()].defs.contains_key(name))
}
