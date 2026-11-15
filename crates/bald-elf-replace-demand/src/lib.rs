//! Reject lost archive demands before decoding old placements or fingerprints.
pub mod archive;
pub mod order;
use bald_elf_replace::Changed;
use bald_elf_replace_elf::{SYMBOL_SIZE, Symbol, string, symbol_tables};
use bald_elf_replace_inputs::{Shelf, Tables};
use bald_elf_replace_object::Object;
use bald_elf_replace_old::stable;
use bald_elf_replace_state::State;
use bald_elf_types::{SHN_UNDEF, STB_LOCAL, STB_WEAK};
use bald_fast_relink_plan::ForeignChanges;
use bald_input_name::{NameHashKeys, name_confirm};
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::OnceCell;

#[cfg(test)]
mod tests;

/// A previous patch already records its objects' undefined names. Inspect only
/// their current symbol tables for a lost demand, then use the ordinary archive
/// selection proof to reject it. Successful attempts still run every late proof.
pub fn preflight<'s>(
    state: Option<&State>,
    changes: &ForeignChanges,
    shelf: &'s Shelf<'_, '_, '_>,
    keys: &NameHashKeys,
    tables: &OnceCell<Tables<'s>>,
) -> Result<(), String> {
    let Some(state) = state.filter(|state| !state.objects.is_empty()) else {
        return Ok(());
    };
    let old: FxHashMap<&str, _> = state.objects.iter().map(|o| (o.key.as_str(), o)).collect();
    let archives = demanded_archives(state);
    let mut risky = FxHashSet::default();
    for input in &changes.files {
        if input.data.starts_with(b"!<arch>\n") {
            if !archive_may_lose_demand(&archives, &input.cache_path) {
                continue;
            }
            let Some(members) = bald_elf_archive_patch::regular_members(input.data) else {
                return Ok(());
            };
            for (name, data) in members {
                let key = stable(&format!("{}({name})", input.cache_path));
                if let Some(object) = old.get(key.as_str()) {
                    lost(object, data, keys, &mut risky);
                }
            }
        } else if let Some(object) = old.get(stable(&input.cache_path).as_str()) {
            lost(object, input.data, keys, &mut risky);
        }
    }
    if risky.is_empty() {
        return Ok(());
    }
    // These are precisely the current loose roots of the late selection proof;
    // removed codegen units add only empty objects and therefore no names.
    let roots = changes
        .files
        .iter()
        .filter(|input| !input.data.starts_with(b"!<arch>\n"))
        .map(|input| {
            Ok(Changed {
                key: stable(&input.cache_path),
                hash: 0,
                object: Object::parse(input.data)?,
                old: Default::default(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    shelf.check_archive_demand(&risky, &roots, tables, true)
}

/// Only a placed member with recorded undefined names can lose a demand.
fn demanded_archives(state: &State) -> FxHashSet<&str> {
    state
        .objects
        .iter()
        .filter(|object| !object.undefined.is_empty())
        .filter_map(|object| object.key.strip_suffix(')')?.split_once('(').map(|(archive, _)| archive))
        .collect()
}

fn archive_may_lose_demand(archives: &FxHashSet<&str>, path: &str) -> bool {
    // The existing stable member-key parser splits at the first '('. Keep
    // ambiguous archive paths on its ordinary scan rather than excluding them.
    path.contains('(') || archives.contains(bald_input_name::stable_input_name(path).as_ref())
}

fn lost(old: &bald_elf_replace_state::Object, data: &[u8], keys: &NameHashKeys, risky: &mut FxHashSet<u64>) {
    if old.undefined.is_empty() {
        return;
    }
    let Some((symbols, strings, first)) = symbol_tables(data) else {
        return;
    };
    let mut unchanged: FxHashSet<u64> = old.names.iter().map(|name| name_confirm(keys, &name.name)).collect();
    for at in (first * SYMBOL_SIZE..symbols.len()).step_by(SYMBOL_SIZE) {
        let Some(symbol) = Symbol::read(symbols, at) else {
            return;
        };
        if symbol.binding() != STB_LOCAL && symbol.binding() != STB_WEAK && symbol.shndx == u32::from(SHN_UNDEF) {
            let Some(name) = string(strings, symbol.name) else {
                return;
            };
            unchanged.insert(name_confirm(keys, name));
        }
    }
    let removed: Vec<_> =
        strong_requests(old).map(|name| name_confirm(keys, name)).filter(|hash| !unchanged.contains(hash)).collect();
    // The late proof skips a placed member with identical bytes altogether.
    // Only hash the rare candidate whose symbol table suggests a lost demand.
    if !removed.is_empty() && bald_input_fingerprint::probe_hash(data) != old.hash {
        risky.extend(removed);
    }
}

/// Strong requests, in symbol order: weak references cannot extract a member.
pub(crate) fn strong_requests(object: &bald_elf_replace_state::Object) -> impl Iterator<Item = &[u8]> {
    let weak: FxHashSet<&[u8]> = object.weak_undefined.iter().map(Vec::as_slice).collect();
    object.undefined.iter().map(Vec::as_slice).filter(move |name| !weak.contains(name))
}

/// Strong undefined names in the current symbol table, retaining order and duplicates.
pub(crate) fn requests<'a>(object: &'a Object<'_>) -> impl Iterator<Item = &'a [u8]> {
    object
        .symbols
        .iter()
        .enumerate()
        .filter(|&(_, symbol)| {
            symbol.binding() != STB_LOCAL && symbol.binding() != STB_WEAK && symbol.shndx == u32::from(SHN_UNDEF)
        })
        .map(|(i, _)| object.symbol_name(i))
}
