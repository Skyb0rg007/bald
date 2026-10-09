//! The `.dynsym` order `.gnu.hash` needs: the hashed tail grouped by bucket.
//!
//! A GNU hash table's bucket names the first of a run of consecutive
//! dynamic symbols whose hashes fall in it, so with more than one bucket
//! the hashed tail (`symoffset` onward) must be ordered by bucket. lld
//! stable-sorts it that way; this does the same once every positional
//! table over `.dynsym` exists, and keeps them all in step.

use bald_elf_hash::{GnuHashShape, gnu_hash};
use bald_input_types::{DynamicSymbolId, GlobalId};
use bald_layout_types::{CopyAlias, DynStringOffset, DynamicSymbolHash, DynsymMap};

/// The positional tables over `.dynsym`, which index `i` reaches as
/// `dynsyms[i - 1]` for its first `dynsyms.len()` symbols and as an alias
/// after them, until this reorders the hashed tail.
pub struct DynsymTables<'a> {
    pub dynstr: &'a [u8],
    pub dynsyms: &'a mut Vec<GlobalId>,
    pub name_offsets: &'a mut Vec<DynStringOffset>,
    /// Empty, or one per symbol after the null one: globals, then aliases.
    pub hashes: &'a mut Vec<DynamicSymbolHash>,
    pub map: &'a mut DynsymMap,
    /// Copy aliases, whose `index` this assigns.
    pub aliases: &'a mut [CopyAlias],
    /// Empty, or one per symbol including the null one.
    pub versym: &'a mut Vec<u16>,
    /// The first hashed symbol.
    pub symoffset: DynamicSymbolId,
}

/// Number the copy aliases after the globals and, when `gnu_hash` is
/// emitted with more than one bucket, stable-sort the hashed tail by bucket.
pub fn order(tables: DynsymTables<'_>, gnu_hash_emitted: bool) {
    let DynsymTables {
        dynstr,
        dynsyms,
        name_offsets,
        hashes,
        map,
        aliases,
        versym,
        symoffset,
    } = tables;
    let globals = dynsyms.len();
    for (position, alias) in aliases.iter_mut().enumerate() {
        alias.index = DynamicSymbolId::from_usize_unchecked(globals + 1 + position);
    }
    let first = symoffset.index() - 1;
    let hashed = globals - first + aliases.len();
    let shape = GnuHashShape::new(hashed as u32, 32);
    if !gnu_hash_emitted || shape.nbucket == 1 {
        return;
    }
    let name_hash = |offset: DynStringOffset| {
        let name = &dynstr[offset.index()..];
        gnu_hash(&name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())])
    };
    let hash = |position: usize| {
        if let Some(hash) = hashes.get(first + position) {
            hash.gnu
        } else if position < globals - first {
            name_hash(name_offsets[first + position])
        } else {
            name_hash(aliases[position - (globals - first)].name)
        }
    };
    let mut entries: Vec<(u32, u32)> = (0..hashed)
        .map(|position| (hash(position) % shape.nbucket, position as u32))
        .collect();
    if entries.is_sorted_by_key(|&(bucket, _)| bucket) {
        return;
    }
    entries.sort_by_key(|&(bucket, _)| bucket);

    let tail_globals = globals - first;
    let old_globals = dynsyms.split_off(first);
    let old_names = name_offsets.split_off(first);
    let old_hashes = if hashes.is_empty() {
        Vec::new()
    } else {
        hashes.split_off(first)
    };
    let old_versym = if versym.is_empty() {
        Vec::new()
    } else {
        versym.split_off(first + 1)
    };
    let old_aliases = aliases.to_vec();
    let mut next_alias = 0;
    for (k, &(_, position)) in entries.iter().enumerate() {
        let position = position as usize;
        let index = DynamicSymbolId::from_usize_unchecked(first + 1 + k);
        if position < tail_globals {
            let global = old_globals[position];
            map.insert(global, index);
            dynsyms.push(global);
            name_offsets.push(old_names[position]);
        } else {
            let mut alias = old_aliases[position - tail_globals];
            alias.index = index;
            aliases[next_alias] = alias;
            next_alias += 1;
        }
        if !old_hashes.is_empty() {
            hashes.push(old_hashes[position]);
        }
        if !old_versym.is_empty() {
            versym.push(old_versym[position]);
        }
    }
}
