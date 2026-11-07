//! Decorated export roots activated only after ordinary extraction stalls.
use bald_archive_extract::IdState;
use bald_pe_extract_types::{ExportRoots, names::ArchiveNames};
use bald_pe_write_types::{find_mangle_bytes as find_mangle, lld_decorated};
use rustc_hash::FxHashSet;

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
    pub state: &'a IdState,
    pub claims: &'a FxHashSet<usize>,
    pub weak: &'a FxHashSet<usize>,
    pub aliases: &'a [(&'a [u8], &'a [u8])],
}

pub(super) fn activate(
    roots: &[(usize, std::borrow::Cow<'_, [u8]>)],
    options: ExportRoots<'_>,
    candidates: Candidates<'_, '_>,
    missing: &mut FxHashSet<usize>,
    decorated: &mut Ordered,
    pending: &mut bool,
) -> bool {
    let Candidates { names, index, state, claims, weak, aliases } = candidates;
    let aliases: FxHashSet<_> = aliases.iter().map(|&(from, _)| names.intern(from)).collect();
    let known = |id| {
        state.is_defined(id)
            || claims.contains(&id)
            || index.get(id).is_some_and(Option::is_some)
            || weak.contains(&id)
            || aliases.contains(&id)
    };
    *pending = false;
    let mut added = false;
    let mut symbol = Vec::new();
    for (root, target) in roots {
        let root = *root;
        let target = target.as_ref();
        if !state.referenced_undefined(root) || known(root) {
            continue;
        }
        // lld-link looks a decorated name up as it is, and finds no other.
        if options.i386 && options.msvc && lld_decorated(target, options.mingw) {
            continue;
        }
        symbol.clear();
        if options.i386 {
            symbol.push(b'_');
        }
        symbol.extend_from_slice(target);
        let mut selected = None;
        if options.i386 {
            let id = names.intern(&symbol);
            // Most undecorated exports already have their C spelling in an
            // eager object. They need no extra root or fuzzy-name search.
            if state.is_defined(id) || claims.contains(&id) || weak.contains(&id) {
                continue;
            }
            if known(id) {
                selected = Some(id);
            } else {
                // Invalidate extraction reuse when a later library supplies it.
                missing.insert(id);
            }
        }
        if selected.is_none() && (options.msvc || options.fixup) {
            // Keep the archive index's first-interning order for ambiguous
            // decorated names, rather than hash-table iteration order.
            let mut definitions: Vec<_> = names.iter().filter(|&(id, _)| known(id)).collect();
            definitions.sort_unstable_by_key(|&(id, _)| id);
            if let Some(symbol) =
                find_mangle(&symbol, options.i386, !options.msvc, definitions.iter().map(|&(_, name)| name))
            {
                selected = names.lookup(symbol);
            } else {
                // No finite set of missing names covers every possible @N or
                // C++ spelling a subsequently discovered library could add.
                *pending = true;
            }
        }
        if let Some(id) = selected
            && !state.is_defined(id)
            && !claims.contains(&id)
            && !weak.contains(&id)
            && decorated.insert(id)
        {
            added = true;
        }
    }
    added
}
