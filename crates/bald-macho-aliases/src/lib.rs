//! Alias symbol attributes shared by full and incremental Mach-O links.

use bald_macho_types::{N_EXT, N_PEXT, Nlist64};
use rustc_hash::{FxHashMap, FxHashSet};

/// Expand aliases of the supplied definitions, preserving intrinsic visibility
/// through chains before export lists filter each name independently. A patch
/// supplies only changed definitions; unrelated aliases produce no entries.
pub fn collect(
    aliases: &[(String, String)],
    definition: impl Fn(&[u8]) -> Option<Nlist64>,
    exported: impl Fn(&[u8]) -> bool,
    discard_locals: bool,
) -> Vec<(&[u8], Nlist64)> {
    let mut result = Vec::with_capacity(aliases.len());
    let mut generated: FxHashMap<&[u8], Nlist64> =
        FxHashMap::with_capacity_and_hasher(aliases.len(), Default::default());
    let mut pending: Vec<_> = aliases
        .iter()
        .map(|(real, alias)| (real.as_str(), alias.as_str()))
        .collect();
    while !pending.is_empty() {
        let mut next = Vec::new();
        let before = generated.len();
        for (real, alias) in pending {
            let Some(mut symbol) = generated
                .get(real.as_bytes())
                .copied()
                .or_else(|| definition(real.as_bytes()))
            else {
                next.push((real, alias));
                continue;
            };
            generated.insert(alias.as_bytes(), symbol);
            let hidden = symbol.n_type & N_PEXT != 0 || !exported(alias.as_bytes());
            if hidden && discard_locals {
                continue;
            }
            symbol.n_strx = 0;
            if hidden {
                symbol.n_type = (symbol.n_type & !N_EXT) | N_PEXT;
                symbol.n_desc = 0;
            }
            result.push((alias.as_bytes(), symbol));
        }
        if generated.len() == before {
            break;
        }
        pending = next;
    }
    result
}

/// Include every alias of a touched definition, regardless of chain order.
pub fn expand_names<'a>(names: &mut FxHashSet<&'a [u8]>, aliases: &'a [(String, String)]) {
    if names.is_empty() {
        return;
    }
    let mut unresolved = 0;
    // Ordinary forward chains finish in one scan; an unproductive scan also
    // proves closure. Keep these paths free of dependency-index allocations.
    for _ in 0..2 {
        let before = names.len();
        unresolved = 0;
        for (real, alias) in aliases {
            if names.contains(real.as_bytes()) {
                names.insert(alias.as_bytes());
            } else {
                unresolved += 1;
            }
        }
        if unresolved == 0 || names.len() == before {
            return;
        }
    }
    // After repeated productive scans, visit each remaining edge once instead
    // of rescanning the whole alias list for every link in a reversed chain.
    // Every still-missing target had an unresolved source in the last scan.
    // That count bounds both structures without another sizing pass.
    let mut dependents: FxHashMap<&[u8], usize> =
        FxHashMap::with_capacity_and_hasher(unresolved, Default::default());
    let mut edges = Vec::with_capacity(unresolved);
    for (real, alias) in aliases {
        if !names.contains(alias.as_bytes()) {
            let next = dependents.insert(real.as_bytes(), edges.len());
            edges.push((alias.as_bytes(), next.unwrap_or(usize::MAX)));
        }
    }
    let mut ready: Vec<_> = dependents
        .keys()
        .copied()
        .filter(|name| names.contains(name))
        .collect();
    while let Some(real) = ready.pop() {
        if let Some(mut edge) = dependents.remove(real) {
            while edge != usize::MAX {
                let (alias, next) = edges[edge];
                if names.insert(alias) {
                    ready.push(alias);
                }
                edge = next;
            }
        }
    }
}

pub mod resolve;

pub mod strength;
