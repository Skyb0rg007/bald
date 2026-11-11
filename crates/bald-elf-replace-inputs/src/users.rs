//! The unchanged objects that name data a patch moves.
use crate::Tables;
use bald_elf_replace_elf::{SYMBOL_SIZE, Symbol, string};
use bald_elf_replace_index::name_hash;
use rustc_hash::{FxHashMap, FxHashSet};

impl<'a> Tables<'a> {
    /// The objects the link has that name one of `names`, defining it or
    /// not (a copy that lost names the winner): each one's recorded key
    /// and bytes, in input order. `None` if an input cannot be read.
    pub fn users(&self, names: &FxHashSet<Vec<u8>>) -> Option<Vec<(String, &'a [u8])>> {
        if self.incomplete.is_some() || !self.lookup().unreadable.is_empty() {
            return None;
        }
        let mut users = FxHashMap::default();
        for name in names {
            for (k, global) in self.named(name_hash(name)) {
                let table = &self.tables[k];
                let symbol = Symbol::read(table.symtab, global.symbol as usize * SYMBOL_SIZE)?;
                if let Some(key) = table.member.recorded.as_ref()
                    && string(table.strtab, symbol.name) == Some(name.as_slice())
                {
                    users.insert(k, (key.clone(), table.member.data));
                }
            }
        }
        let mut users: Vec<_> = users.into_iter().collect();
        users.sort_unstable_by_key(|&(k, _)| k);
        Some(users.into_iter().map(|(_, user)| user).collect())
    }

    /// The objects the link has whose recorded key `wanted` takes: each
    /// one's key and bytes, in input order.
    pub fn recorded(&self, wanted: &dyn Fn(&str) -> bool) -> Vec<(String, &'a [u8])> {
        let held = self.tables.iter().filter_map(|table| Some((table.member.recorded.as_ref()?, table.member.data)));
        held.filter(|(key, _)| wanted(key)).map(|(key, data)| (key.clone(), data)).collect()
    }

    /// Each of `names` that an object the link has names, the objects at
    /// `skip` (by their bytes' address) aside: whether one of those hides
    /// it, with hidden or internal visibility.
    pub fn views(&self, names: &FxHashSet<Vec<u8>>, skip: &FxHashSet<usize>) -> Option<FxHashMap<Vec<u8>, bool>> {
        if self.incomplete.is_some() || !self.lookup().unreadable.is_empty() {
            return None;
        }
        let mut views = FxHashMap::default();
        for name in names {
            for (k, global) in self.named(name_hash(name)) {
                let table = &self.tables[k];
                if table.member.recorded.is_none() || skip.contains(&(table.member.data.as_ptr() as usize)) {
                    continue;
                }
                let symbol = Symbol::read(table.symtab, global.symbol as usize * SYMBOL_SIZE)?;
                if string(table.strtab, symbol.name) == Some(name.as_slice()) {
                    *views.entry(name.clone()).or_insert(false) |= matches!(symbol.visibility(), 1 | 2);
                }
            }
        }
        Some(views)
    }
}
