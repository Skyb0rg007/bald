//! Which archive members a full link of the relink's objects would select.

use crate::{Tables, name_hash};
use bald_elf_replace::Changed;
use bald_elf_types::{SHN_UNDEF, STB_LOCAL, STB_WEAK};
use rustc_hash::FxHashSet;

/// The indices into `tables` of the archive members a full link would
/// select now: those defining a name the objects (as they are now) leave
/// undefined, and what those leave undefined in turn. A shared library's
/// definitions count; its references select nothing.
pub fn selected(tables: &Tables<'_>, changed: &[Changed<'_>], provider_only: bool) -> Result<FxHashSet<usize>, String> {
    let lookup = tables.lookup();
    if !lookup.unreadable.is_empty() {
        return Err("an archive symbol table is unreadable".into());
    }
    let names = lookup.globals.iter().map(Vec::len).sum(); // sized once: a million names grew it twenty times
    let mut settled: FxHashSet<u64> = FxHashSet::with_capacity_and_hasher(names, Default::default());
    let mut wanted: Vec<u64> = Vec::new();
    for (k, table) in tables.tables.iter().enumerate() {
        if table.member.name.is_some() {
            continue;
        }
        let shared = table.member.data.get(16) == Some(&3);
        for global in &lookup.globals[k] {
            if global.defined {
                settled.insert(global.hash);
            } else if !global.weak && !shared && table.member.recorded.is_some() {
                wanted.push(global.hash);
            }
        }
    }
    // The changed objects that are no archive's members are in no table.
    for c in changed.iter().filter(|c| !c.key.ends_with(')')) {
        for (i, symbol) in c.object.symbols.iter().enumerate() {
            if symbol.binding() == STB_LOCAL {
                continue;
            }
            let hash = name_hash(c.object.symbol_name(i));
            if symbol.shndx != u32::from(SHN_UNDEF) {
                settled.insert(hash);
            } else if symbol.binding() != STB_WEAK {
                wanted.push(hash);
            }
        }
    }
    // A hash two names share can only make a member look unneeded: a full link.
    let provider = |hash| {
        if provider_only { lookup.provider(hash) } else { lookup.indexed_provider(hash) }
    };
    let mut selected = FxHashSet::default();
    while let Some(hash) = wanted.pop() {
        if settled.contains(&hash) {
            continue;
        }
        // The first member that defines it, in the tables' order.
        let Some(k) = provider(hash) else {
            // The fixed index cannot acquire a provider later in this walk.
            settled.insert(hash);
            continue;
        };
        if !selected.insert(k) {
            continue;
        }
        for global in &lookup.globals[k] {
            if global.defined {
                settled.insert(global.hash);
            } else if !global.weak {
                wanted.push(global.hash);
            }
        }
    }
    Ok(selected)
}
