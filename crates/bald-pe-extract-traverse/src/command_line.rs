//! The members the command line itself queues, in the order it queues them.
//!
//! lld-link reads its inputs in command-line order. An object's reference to
//! a name a library read earlier provides queues that member at once, in
//! reference order. A library queues, as its symbol table is walked, the
//! member of every name still undefined when it is read: in name order for a
//! COFF library with a sorted second linker member, in index order otherwise.
//! GNU ld walks the first linker member's order. Queued members load first in
//! first out after the command line; a definition later on the command line
//! does not cancel a queued member.
use bald_pe_extract_types::{ArchiveSymbols, CachedArchive};
use rustc_hash::FxHashMap;
use std::sync::Arc;

/// What orders the names queued at the same input.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Key<'a> {
    Reference(usize),
    Rank(u32),
    Name(u64, &'a [u8]),
}

fn name_key(name: &[u8]) -> Key<'_> {
    let mut prefix = [0; 8];
    let length = name.len().min(prefix.len());
    prefix[..length].copy_from_slice(&name[..length]);
    Key::Name(u64::from_be_bytes(prefix), name)
}

pub(super) struct Inputs<'s, 'a> {
    pub summaries: &'s [Arc<ArchiveSymbols>],
    pub slots: &'s [usize],
    /// Each object's place for its definitions: its slot, or 0 for an object
    /// the link generated (LTO output, directives) rather than read.
    pub definition_slots: &'s [usize],
    pub definers: &'s [Option<(usize, u64)>],
    pub ranks: &'s [u32],
    pub archives: &'s FxHashMap<usize, CachedArchive<'a>>,
    pub symbol_count: usize,
    /// lld-link's walk of a sorted symbol table.
    pub by_name: bool,
}

/// Every name the eager objects reference, once, with whether a definition
/// later on the command line arrives after its member was queued. `keep_out`
/// names definitions that are not an object's (weak aliases, imports): they
/// keep their member out as before.
pub(super) fn roots(inputs: Inputs<'_, '_>, keep_out: impl Fn(usize) -> bool) -> Vec<(usize, bool)> {
    let Inputs { summaries, slots, definition_slots, definers, ranks, archives, symbol_count: count, by_name } = inputs;
    const NONE: usize = usize::MAX;
    let mut first_definition = vec![NONE; count];
    for (symbols, &slot) in summaries.iter().zip(definition_slots) {
        for &id in &symbols.defined {
            if first_definition[id] == NONE {
                first_definition[id] = slot;
            }
        }
    }
    let mut seen = vec![false; count];
    let mut queued = Vec::new();
    let mut rest = Vec::new();
    for (symbols, &slot) in summaries.iter().zip(slots) {
        for (at, &id) in symbols.undefined.iter().enumerate() {
            if std::mem::replace(&mut seen[id], true) {
                continue;
            }
            let Some((archive, _)) = definers.get(id).copied().flatten() else {
                rest.push((id, false));
                continue;
            };
            if !by_name && archive < slot {
                rest.push((id, false));
                continue;
            }
            let (time, key) = if archive > slot {
                let rank = ranks.get(id).copied().unwrap_or(u32::MAX);
                let name = archives
                    .get(&archive)
                    .filter(|archive| by_name && archive.sorted_index)
                    .and_then(|archive| archive.index.get(rank as usize));
                (archive, name.map_or(Key::Rank(rank), |&(name, _)| name_key(name)))
            } else {
                (slot, Key::Reference(at))
            };
            let defined = first_definition[id];
            if defined != NONE && defined <= time {
                // Already defined when its member would have been queued.
                rest.push((id, false));
                continue;
            }
            queued.push((time, key, id, defined != NONE && !keep_out(id)));
        }
    }
    queued.sort_unstable_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    queued.into_iter().map(|(_, _, id, pending)| (id, pending)).chain(rest).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn cached_name_prefix_preserves_full_byte_order() {
        let names = [
            b"".as_slice(),
            b"a",
            b"a\0",
            b"a\0b",
            b"abcdefgh",
            b"abcdefgh0",
            b"abcdefgh1",
            b"__imp_CommonFunctionAlpha",
            b"__imp_CommonFunctionBeta",
            b"\x80",
            b"\xff",
        ];
        for left in names {
            for right in names {
                assert_eq!(super::name_key(left).cmp(&super::name_key(right)), left.cmp(right));
            }
        }
    }
}
