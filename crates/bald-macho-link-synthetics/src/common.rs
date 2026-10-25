//! Visibility carried from tentative definitions through common allocation.

use bald_macho_core::matches_compiled_pattern;
use bald_macho_names::{NameId, NameTable};
use bald_macho_types::{N_EXT, N_PEXT, N_SECT, Nlist64};
use bald_symbol_pattern::bytes::BytePattern;
use rustc_hash::FxHashSet;

#[derive(Clone, Copy)]
pub struct Definition {
    pub size: u64,
    pub align: u32,
    /// A merged common is private only when every copy is private.
    pub private: bool,
    /// First declaring object, for ld64's per-object common allocation order.
    pub object: usize,
}

pub struct Symbol {
    pub name: NameId,
    pub address: u64,
    pub section: u8,
    pub private: bool,
}

impl Symbol {
    /// Intrinsic attributes, before export lists filter this name.
    #[inline]
    pub fn record(&self) -> Nlist64 {
        Nlist64 {
            n_strx: 0,
            n_type: N_SECT | N_EXT | if self.private { N_PEXT } else { 0 },
            n_sect: self.section,
            n_desc: 0,
            n_value: self.address,
        }
    }
}

pub struct Visibility<'a> {
    pub local: bool,
    pub discard_locals: bool,
    pub local_symbols: Option<(bool, &'a [BytePattern])>,
    pub exported: Option<&'a [BytePattern]>,
    pub unexported: Option<&'a [BytePattern]>,
}

#[inline]
pub fn is_exported(
    name: &[u8],
    exported: Option<&[BytePattern]>,
    unexported: Option<&[BytePattern]>,
) -> bool {
    unexported.is_none_or(|patterns| !matches_compiled_pattern(name, patterns))
        && exported.is_none_or(|patterns| matches_compiled_pattern(name, patterns))
}

/// The chosen phase's definitions, including stripped alias targets. The bool
/// says whether to emit a symbol-table entry as well as remembering its kind.
pub fn records<'a>(
    symbols: &'a [Symbol],
    names: &'a NameTable<'_>,
    options: Visibility<'a>,
) -> impl Iterator<Item = (&'a Symbol, bool)> + 'a {
    symbols.iter().filter_map(move |symbol| {
        let name = &names[symbol.name];
        let hidden = symbol.private || !is_exported(name, options.exported, options.unexported);
        if hidden != options.local {
            return None;
        }
        let emit = !hidden
            || (!options.discard_locals
                && options.local_symbols.is_none_or(|(keep, patterns)| {
                    matches_compiled_pattern(name, patterns) == keep
                }));
        Some((symbol, emit))
    })
}

/// Private common aliases cannot use the synthetic-header export fallback.
pub fn hidden_aliases<'a>(
    symbols: &[Symbol],
    names: &'a NameTable<'_>,
    aliases: &'a [(String, String)],
) -> FxHashSet<&'a [u8]> {
    let mut hidden: FxHashSet<_> = symbols
        .iter()
        .filter(|symbol| symbol.private)
        .map(|symbol| &names[symbol.name])
        .collect();
    if !hidden.is_empty() {
        loop {
            let before = hidden.len();
            for (real, alias) in aliases {
                if hidden.contains(real.as_bytes()) {
                    hidden.insert(alias.as_bytes());
                }
            }
            if hidden.len() == before {
                break;
            }
        }
    }
    hidden
}
