//! Export lookup and ordered activation after ordinary input selection.
use anyhow::Result;
use bald_archive_extract::IdState;
use bald_pe_extract_types::{ArchiveSymbols, ExportRoots, ParsedCoff, names::ArchiveNames};
use bald_pe_write_types::{find_mangle_bytes as find_mangle, lld_decorated};
use rustc_hash::FxHashSet;
use std::{borrow::Cow, sync::Arc};

#[derive(Default)]
pub(super) struct Ordered {
    pub ordered: Vec<usize>,
    seen: FxHashSet<usize>,
}
impl Ordered {
    pub(super) fn insert(&mut self, id: usize) -> bool {
        if !self.seen.insert(id) {
            return false;
        }
        self.ordered.push(id);
        true
    }
}

pub(super) struct Candidates<'a, 'data> {
    pub names: &'a mut ArchiveNames<'data>,
    pub index: &'a [Option<(usize, u64)>],
    pub state: &'a mut IdState,
    pub claims: &'a FxHashSet<usize>,
    pub weak: &'a FxHashSet<usize>,
    pub aliases: &'a [(&'a [u8], &'a [u8])],
}
fn native(
    (root, target): (usize, &[u8]),
    options: ExportRoots<'_>,
    names: &mut ArchiveNames<'_>,
    known: impl Fn(usize) -> bool,
    missing: &mut FxHashSet<usize>,
    pending: &mut bool,
    symbol: &mut Vec<u8>,
) -> usize {
    if known(root) || options.i386 && options.msvc && lld_decorated(target, options.mingw) {
        return root;
    }
    symbol.clear();
    if options.i386 {
        symbol.push(b'_');
    }
    symbol.extend_from_slice(target);
    let prefix = if options.i386 {
        let id = names.intern(&symbol);
        if known(id) {
            return id;
        }
        missing.insert(id);
        id
    } else {
        root
    };
    if options.msvc || options.i386 && options.fixup {
        let mut definitions: Vec<_> = names.iter().filter(|&(id, _)| known(id)).collect();
        definitions.sort_unstable_by_key(|&(id, _)| id);
        if let Some(name) = find_mangle(&symbol, options.i386, !options.msvc, definitions.iter().map(|&(_, n)| n)) {
            return names.lookup(name).unwrap();
        }
        *pending = true;
    }
    if options.gnu { prefix } else { root }
}

pub(super) fn activate(
    roots: &[(usize, Cow<'_, [u8]>)],
    options: ExportRoots<'_>,
    candidates: Candidates<'_, '_>,
    missing: &mut FxHashSet<usize>,
    active: &mut Ordered,
    pending: &mut bool,
) -> Result<bool> {
    let Candidates { names, index, state, claims, weak, aliases } = candidates;
    let aliases: FxHashSet<_> = aliases.iter().map(|&(from, _)| names.intern(from)).collect();
    *pending = false;
    let mut added = false;
    let mut symbol = Vec::new();
    for &(root, ref target) in roots {
        let id = native(
            (root, target),
            options,
            names,
            |id| {
                state.is_defined(id)
                    || claims.contains(&id)
                    || index.get(id).is_some_and(Option::is_some)
                    || weak.contains(&id)
                    || aliases.contains(&id)
            },
            missing,
            pending,
            &mut symbol,
        );
        if state.is_defined(id) || claims.contains(&id) || weak.contains(&id) {
            continue;
        }
        if index.get(id).is_some_and(Option::is_some) {
            added |= active.insert(id);
        } else {
            // No lazy provider: let an export activate a directive alias in
            // this same round, after every export's native root was queued.
            state.reference(id)?;
            missing.insert(id);
        }
    }
    Ok(added)
}

/// Resolve GNU export spellings before its input-event walk, so even an
/// i386 decorated reference keeps the DEF file's original arrival position.
pub(super) fn gnu(
    roots: &[(usize, Cow<'_, [u8]>)],
    options: ExportRoots<'_>,
    names: &mut ArchiveNames<'_>,
    index: &[Option<(usize, u64)>],
    objects: &[ParsedCoff<'_>],
    summaries: &[Arc<ArchiveSymbols>],
    (missing, pending): (&mut FxHashSet<usize>, &mut bool),
) -> Vec<usize> {
    if !options.i386 {
        return roots.iter().map(|r| r.0).collect();
    }
    let mut definitions: FxHashSet<_> = summaries.iter().flat_map(|s| s.defined.iter().copied()).collect();
    for (object, symbols) in objects.iter().zip(summaries) {
        definitions.extend(symbols.weak_indices.iter().map(|&i| names.intern(object.symbol_name(&object.symbols[i]))));
    }
    let mut symbol = Vec::new();
    roots
        .iter()
        .map(|(root, target)| {
            native(
                (*root, target),
                options,
                names,
                |id| definitions.contains(&id) || index.get(id).is_some_and(Option::is_some),
                missing,
                pending,
                &mut symbol,
            )
        })
        .collect()
}
