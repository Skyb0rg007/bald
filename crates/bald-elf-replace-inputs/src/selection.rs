//! Which archive members a full link of the relink's objects would select.

use crate::Tables;
use bald_elf_replace::Changed;
use bald_elf_replace_elf::{SYMBOL_SIZE, Symbol, string};
use bald_elf_types::{SHN_UNDEF, STB_LOCAL, STB_WEAK};
use rustc_hash::{FxHashMap, FxHashSet};

/// A table's globals: each name, whether it is defined, and whether weak.
fn globals<'a>(
    symtab: &'a [u8],
    strtab: &'a [u8],
    first: usize,
) -> impl Iterator<Item = Option<(&'a [u8], bool, bool)>> + 'a {
    (first * SYMBOL_SIZE..symtab.len())
        .step_by(SYMBOL_SIZE)
        .filter_map(move |at| {
            let symbol = match Symbol::read(symtab, at) {
                Some(symbol) if symbol.binding() == STB_LOCAL => return None,
                Some(symbol) => symbol,
                None => return Some(None),
            };
            let name = string(strtab, symbol.name)?;
            let defined = symbol.shndx != u32::from(SHN_UNDEF);
            Some(Some((name, defined, symbol.binding() == STB_WEAK)))
        })
}

/// The indices into `tables` of the archive members a full link would
/// select now: those defining a name the objects (unchanged ones, and the
/// changed objects as they are now) leave undefined, and what those
/// members leave undefined in turn. A shared library's definitions count;
/// its references select nothing.
pub fn selected(tables: &Tables<'_>, changed: &[Changed<'_>]) -> Result<FxHashSet<usize>, String> {
    const UNREADABLE: &str = "an archive symbol table is unreadable";
    let mut defined: FxHashSet<&[u8]> = FxHashSet::default();
    let mut wanted: Vec<&[u8]> = Vec::new();
    let mut definers: FxHashMap<&[u8], usize> = FxHashMap::default();
    for (k, table) in tables.tables.iter().enumerate() {
        let shared = table.member.data.get(16) == Some(&3);
        let member = table.member.name.is_some();
        for global in globals(table.symtab, table.strtab, table.first_global) {
            let (name, is_defined, weak) = global.ok_or(UNREADABLE)?;
            match (member, is_defined) {
                (true, true) => {
                    definers.entry(name).or_insert(k);
                }
                (false, true) => {
                    defined.insert(name);
                }
                (false, false) if !weak && !shared && table.member.recorded.is_some() => {
                    wanted.push(name);
                }
                (true, false) | (false, false) => {}
            }
        }
    }
    // The changed objects that are no archive's members are in no table.
    for c in changed.iter().filter(|c| !c.key.ends_with(')')) {
        for (i, symbol) in c.object.symbols.iter().enumerate() {
            if symbol.binding() == STB_LOCAL {
                continue;
            }
            let name = c.object.symbol_name(i);
            if symbol.shndx != u32::from(SHN_UNDEF) {
                defined.insert(name);
            } else if symbol.binding() != STB_WEAK {
                wanted.push(name);
            }
        }
    }
    let mut selected = FxHashSet::default();
    while let Some(name) = wanted.pop() {
        if defined.contains(name) {
            continue;
        }
        let Some(&k) = definers.get(name) else {
            continue;
        };
        if !selected.insert(k) {
            continue;
        }
        let table = &tables.tables[k];
        for global in globals(table.symtab, table.strtab, table.first_global) {
            let (name, is_defined, weak) = global.ok_or(UNREADABLE)?;
            if is_defined {
                defined.insert(name);
            } else if !weak {
                wanted.push(name);
            }
        }
    }
    Ok(selected)
}
