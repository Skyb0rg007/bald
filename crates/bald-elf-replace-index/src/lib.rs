//! Relink symbol facts, with separate lazy name and archive-provider indices.
use bald_elf_replace_elf::{SYMBOL_SIZE, Symbol, string};
use bald_elf_types::{SHN_UNDEF, STB_LOCAL};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::cell::OnceCell;

/// One input's symbol table and whether it is an archive member.
pub struct Symbols<'a> {
    pub symtab: &'a [u8],
    pub strtab: &'a [u8],
    pub first_global: usize,
    pub archive: bool,
}

/// A global symbol of a table: its name's hash, its index, and whether it
/// is defined, and weak.
#[derive(Clone, Copy)]
pub struct Global {
    pub hash: u64,
    pub symbol: u32,
    pub defined: bool,
    pub weak: bool,
}

/// Every table's globals and the tables whose symbols could not all be read.
/// Selection alone needs first archive providers, not a sorted name index.
pub struct Lookup {
    pub globals: Vec<Vec<Global>>,
    pub unreadable: Vec<usize>,
    archives: Vec<bool>,
    index: OnceCell<Vec<(u64, u32, u32)>>,
    providers: OnceCell<FxHashMap<u64, usize>>,
}

impl Lookup {
    pub fn new<'a>(tables: impl IndexedParallelIterator<Item = Symbols<'a>>) -> Self {
        let read: Vec<_> = tables
            .map(|table| (table.archive, indexed(&table)))
            .collect();
        let mut globals = Vec::with_capacity(read.len());
        let mut archives = Vec::with_capacity(read.len());
        let mut unreadable = Vec::new();
        for (k, (archive, found)) in read.into_iter().enumerate() {
            archives.push(archive);
            if found.is_none() {
                unreadable.push(k);
            }
            globals.push(found.unwrap_or_default());
        }
        Self {
            globals,
            archives,
            unreadable,
            index: OnceCell::new(),
            providers: OnceCell::new(),
        }
    }

    /// Globals named by `hash`, in table and symbol order.
    pub fn named(&self, hash: u64) -> impl Iterator<Item = (usize, Global)> + '_ {
        let index = self.index.get_or_init(|| {
            let mut index: Vec<_> = (self.globals.iter().enumerate())
                .flat_map(|(k, found)| {
                    (found.iter().enumerate()).map(move |(at, g)| (g.hash, k as u32, at as u32))
                })
                .collect();
            index.par_sort_unstable();
            index
        });
        let at = index.partition_point(|&(h, _, _)| h < hash);
        (index[at..].iter())
            .take_while(move |&&(h, _, _)| h == hash)
            .map(|&(_, k, at)| (k as usize, self.globals[k as usize][at as usize]))
    }

    /// The first archive defining the hash, including weak definitions, just
    /// as the sorted name index does. Reuse that index if another proof built it.
    pub fn provider(&self, hash: u64) -> Option<usize> {
        if self.index.get().is_some() {
            return self.indexed_provider(hash);
        }
        let providers = self.providers.get_or_init(|| {
            let mut providers = FxHashMap::default();
            for (k, globals) in self.globals.iter().enumerate() {
                if !self.archives[k] {
                    continue;
                }
                for g in globals.iter().filter(|g| g.defined) {
                    providers.entry(g.hash).or_insert(k);
                }
            }
            providers
        });
        providers.get(&hash).copied()
    }

    /// Late selection shares the full index with subsequent binding queries.
    pub fn indexed_provider(&self, hash: u64) -> Option<usize> {
        self.named(hash)
            .find(|&(k, g)| g.defined && self.archives[k])
            .map(|(k, _)| k)
    }
}

/// A name's hash in the index.
pub fn name_hash(name: &[u8]) -> u64 {
    use std::hash::{BuildHasher as _, Hasher as _};
    let mut hasher = rustc_hash::FxBuildHasher.build_hasher();
    hasher.write(name);
    hasher.finish()
}

/// `table`'s globals, or `None` if one cannot be read.
fn indexed(table: &Symbols<'_>) -> Option<Vec<Global>> {
    let count = table.symtab.len() / SYMBOL_SIZE;
    let mut found = Vec::new();
    for index in table.first_global.min(count)..count {
        let symbol = Symbol::read(table.symtab, index * SYMBOL_SIZE)?;
        if symbol.binding() == STB_LOCAL {
            continue;
        }
        let Some(name) = string(table.strtab, symbol.name) else {
            continue;
        };
        found.push(Global {
            hash: name_hash(name),
            symbol: index as u32,
            defined: symbol.shndx != u32::from(SHN_UNDEF),
            weak: symbol.binding() == bald_elf_types::STB_WEAK,
        });
    }
    Some(found)
}

#[cfg(test)]
mod tests;
