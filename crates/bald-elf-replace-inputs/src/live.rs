//! A newly defined name can only rebind unchanged code the image retained.
use crate::{Shelf, Tables};
use bald_elf_replace_elf::{Elf, SYMBOL_SIZE, Symbol, string};
use bald_elf_replace_old::stable;
use bald_elf_types::{ET_REL, SHF_ALLOC, SHN_UNDEF, SHT_CREL, SHT_RELA, STB_LOCAL};
use bald_input_name::{name_bytes_hash, name_confirm};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

impl Tables<'_> {
    /// Refine the rare added-definition proof by the unchanged input's live
    /// sections. Undefined symbols in discarded functions never bound zero.
    /// An object a patch replaced does not record its sections: its names
    /// count as used, unless `strict`.
    pub fn live_references(
        &self,
        names: &FxHashSet<Vec<u8>>,
        skip: &FxHashSet<usize>,
        (shelf, strict): (&Shelf<'_, '_, '_>, bool),
    ) -> Option<FxHashSet<Vec<u8>>> {
        let candidates = self.references(names, skip)?;
        let mut used = FxHashSet::default();
        if candidates.is_empty() {
            return Some(used);
        }
        for table in self
            .tables
            .iter()
            .filter(|table| table.member.recorded.is_some() && !skip.contains(&(table.member.data.as_ptr() as usize)))
        {
            let mut symbols = FxHashMap::default();
            for i in table.first_global..table.symtab.len() / SYMBOL_SIZE {
                let symbol = Symbol::read(table.symtab, i * SYMBOL_SIZE)?;
                if symbol.binding() != STB_LOCAL && symbol.shndx == u32::from(SHN_UNDEF) {
                    let name = string(table.strtab, symbol.name)?;
                    if candidates.contains(name) {
                        symbols.insert(i as u32, name);
                    }
                }
            }
            if symbols.is_empty() {
                continue;
            }
            let elf = Elf::parse(table.member.data)?;
            let key = table.member.recorded.as_ref()?;
            let state = shelf.state.and_then(|s| s.objects.iter().find(|o| o.key == stable(key)));
            // Replaced objects do not record section indices. Keep the
            // conservative binding proof for them and shared-library inputs.
            if elf.header.kind != ET_REL || state.is_some_and(|o| o.present.is_none()) {
                used.extend(symbols.values().filter(|_| !strict).map(|name| name.to_vec()));
                continue;
            }
            let live: FxHashSet<usize> = match state {
                Some(object) => object.present.as_ref()?.iter().map(|&(i, _)| i as usize).collect(),
                None => {
                    let entry = shelf.loaded.index.get(key.as_bytes())?;
                    let blob = bald_input_cache_fingerprint::decode_patch_blob(entry.patch)?;
                    blob.jobs.keys().map(|i| i.index()).collect()
                }
            };
            for (i, section) in elf.sections.iter().enumerate().filter(|(_, s)| matches!(s.kind, SHT_RELA | SHT_CREL)) {
                let target = section.info as usize;
                if live.contains(&target) && elf.sections.get(target)?.flags & SHF_ALLOC != 0 {
                    for relocation in elf.relas(i)? {
                        if let Some(name) = symbols.get(&relocation.sym) {
                            used.insert(name.to_vec());
                        }
                    }
                }
            }
        }
        Some(used)
    }
}

impl Shelf<'_, '_, '_> {
    /// Those of `names` that a section the image keeps of an unchanged
    /// object refers to, the objects `skip` identifies and those with
    /// `keys` aside: the objects that name one not found yet are read a few
    /// at a time. `None` where that is not told: an input is unreadable, or
    /// an object a patch replaced, whose sections are not recorded, names
    /// one that no other is found to use.
    pub fn live_users(
        &self,
        names: &FxHashSet<Vec<u8>>,
        (skip, keys): (&FxHashSet<usize>, &FxHashSet<&str>),
    ) -> Option<FxHashSet<Vec<u8>>> {
        let key = |n: &Vec<u8>| (n.len() as u32, name_bytes_hash(n), name_confirm(self.keys, n));
        let wanted: FxHashMap<(u32, u64, u64), &Vec<u8>> = names.iter().map(|name| (key(name), name)).collect();
        let replaced = |object: &&bald_elf_replace_state::Object| object.present.is_none();
        let records = || self.state.iter().flat_map(|state| &state.objects).filter(replaced);
        let stale: FxHashSet<&str> = records().map(|object| object.key.as_str()).collect();
        // Each name with the files of the objects whose records name it.
        let entries: Vec<_> = self.loaded.index.iter().collect();
        let mut users: Vec<(&Vec<u8>, &str)> = (entries.par_iter())
            .filter_map(|&(key, entry)| {
                let key = std::str::from_utf8(key).ok().filter(|key| !stale.contains(stable(key).as_str()))?;
                let file = key.rsplit_once('(').filter(|_| key.ends_with(')')).map_or(key, |(archive, _)| archive);
                let uses = entry.meta.iter().filter(|m| m.flags & 1 << 20 == 0);
                Some(uses.filter_map(|m| Some((*wanted.get(&(m.len, m.h, m.c))?, file))).collect::<Vec<_>>())
            })
            .flatten_iter()
            .collect();
        // Those of them that are the link's inputs now.
        let files: FxHashSet<&str> = users.iter().map(|&(_, file)| file).collect();
        let linked: FxHashSet<String> = self.listed(&|key, _| files.contains(key)).into_iter().map(|p| p.0).collect();
        users.retain(|&(_, file)| linked.contains(file));
        users.par_sort_unstable();
        users.dedup();
        let (mut live, mut read, mut most) = (FxHashSet::default(), FxHashSet::default(), 4);
        loop {
            let pending = users.chunk_by(|a, b| a.0 == b.0).filter(|group| !live.contains(group[0].0));
            let files: FxHashSet<&str> = pending
                .flat_map(|group| group.iter().map(|&(_, file)| file).filter(|file| !read.contains(file)).take(most))
                .collect();
            if files.is_empty() {
                break;
            }
            let tables = self.tables_of(&self.read(files.iter().map(|file| ((*file).to_owned(), false)).collect()));
            live.extend(tables.live_references(names, skip, (self, true))?);
            read.extend(files);
            most *= 4;
        }
        let unknown = |name: &Vec<u8>| names.contains(name) && !live.contains(name);
        let unsure =
            |o: &bald_elf_replace_state::Object| !keys.contains(o.key.as_str()) && o.undefined.iter().any(unknown);
        (!records().any(unsure)).then_some(live)
    }
}
