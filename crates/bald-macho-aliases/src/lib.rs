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
    loop {
        let before = names.len();
        for (real, alias) in aliases {
            if names.contains(real.as_bytes()) {
                names.insert(alias.as_bytes());
            }
        }
        if names.len() == before {
            break;
        }
    }
}

pub mod resolve;
