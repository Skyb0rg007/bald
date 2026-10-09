//! The `.dynsym` order `.gnu.hash` needs: the hashed tail grouped by bucket.
//!
//! A GNU hash table's bucket names the first of a run of consecutive
//! dynamic symbols whose hashes fall in it, so with more than one bucket
//! the hashed tail (`symoffset` onward) must be ordered by bucket. lld
//! stable-sorts it that way; this does the same once every positional
//! table over `.dynsym` exists, and keeps them all in step.

use bald_elf_hash::{GnuHashShape, elf_hash_cstr, gnu_hash_cstr};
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

/// Number the copy aliases after the globals and, when `.gnu.hash` is
/// emitted with more than one bucket, stable-sort the hashed tail by bucket.
/// Sorting hashes every name, so it leaves `hashes` filled for the hash
/// tables' writer (the SysV hash only if `.hash` is emitted too).
pub fn order(tables: DynsymTables<'_>, gnu_hash_emitted: bool, sysv_hash_emitted: bool) {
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
    if hashes.is_empty() {
        let name_hashes = |offset: DynStringOffset| {
            let name = &dynstr[offset.index()..];
            DynamicSymbolHash::from((
                if sysv_hash_emitted {
                    elf_hash_cstr(name)
                } else {
                    0
                },
                gnu_hash_cstr(name),
            ))
        };
        *hashes = (name_offsets.iter().copied())
            .chain(aliases.iter().map(|alias| alias.name))
            .map(name_hashes)
            .collect();
    }
    let buckets: Vec<u32> = (0..hashed)
        .map(|position| hashes[first + position].gnu % shape.nbucket)
        .collect();
    if buckets.is_sorted() {
        return;
    }
    // A counting sort by bucket: stable, and linear where a comparison
    // sort of a large export table cost more than the rest of this pass.
    let mut starts = vec![0u32; shape.nbucket as usize + 1];
    for &bucket in &buckets {
        starts[bucket as usize + 1] += 1;
    }
    for bucket in 0..shape.nbucket as usize {
        starts[bucket + 1] += starts[bucket];
    }
    let mut entries = vec![0u32; hashed];
    for (position, &bucket) in buckets.iter().enumerate() {
        let slot = &mut starts[bucket as usize];
        entries[*slot as usize] = position as u32;
        *slot += 1;
    }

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
    for (k, &position) in entries.iter().enumerate() {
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
