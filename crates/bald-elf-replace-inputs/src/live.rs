//! A newly defined name can only rebind unchanged code the image retained.
use crate::{Shelf, Tables};
use bald_elf_replace_elf::{Elf, SYMBOL_SIZE, Symbol, string};
use bald_elf_replace_old::stable;
use bald_elf_types::{ET_REL, SHF_ALLOC, SHN_UNDEF, SHT_CREL, SHT_RELA, STB_LOCAL};
use bald_input_name::{name_bytes_hash, name_confirm};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// Whether the link is known to keep the section of that index of the
/// object the cache records under that key.
pub type Kept<'a> = dyn Fn(&str, usize) -> bool + 'a;

impl<'t> Tables<'t> {
    /// Refine the rare added-definition proof by the unchanged input's live
    /// sections. Undefined symbols in discarded functions never bound zero.
    /// An object a patch replaced does not record its sections: its names
    /// count as used. Not if `strict`, which also takes a reference to a
    /// name the object defines itself, from another section than its own.
    pub fn live_references(
        &self,
        names: &FxHashSet<Vec<u8>>,
        skip: &FxHashSet<usize>,
        (shelf, kept): (&Shelf<'_, '_, '_>, Option<&Kept<'_>>),
    ) -> Option<FxHashSet<Vec<u8>>> {
        let strict = kept.is_some();
        let candidates =
            if strict { self.incomplete.is_none().then(|| names.clone())? } else { self.references(names, skip)? };
        let mut used = FxHashSet::default();
        if candidates.is_empty() {
            return Some(used);
        }
        let asked = |table: &&crate::Table<'_>| {
            table.member.recorded.is_some() && !skip.contains(&(table.member.data.as_ptr() as usize))
        };
        let tables: Vec<_> = self.tables.iter().filter(asked).collect();
        // Which of each object's symbols name one of them, told on every core.
        type Named<'t> = FxHashMap<u32, (&'t [u8], Option<usize>)>;
        let named = |table: &&crate::Table<'t>| -> Option<Named<'t>> {
            let mut symbols = FxHashMap::default();
            for i in table.first_global..table.symtab.len() / SYMBOL_SIZE {
                let symbol = Symbol::read(table.symtab, i * SYMBOL_SIZE)?;
                if symbol.binding() != STB_LOCAL && (symbol.shndx == u32::from(SHN_UNDEF) || strict) {
                    let name = string(table.strtab, symbol.name)?;
                    if candidates.contains(name) {
                        symbols.insert(i as u32, (name, symbol.in_section().then_some(symbol.shndx as usize)));
                    }
                }
            }
            Some(symbols)
        };
        let records: FxHashMap<&str, &bald_elf_replace_state::Object> =
            shelf.state.iter().flat_map(|s| &s.objects).map(|o| (o.key.as_str(), o)).collect();
        // And what each live section names of them, or an object that records
        // no sections uses. Whether a section is kept is asked after.
        type Told<'t> = (Vec<&'t [u8]>, Vec<(usize, Vec<&'t [u8]>)>);
        let told = |table: &&crate::Table<'t>| -> Option<Told<'t>> {
            let symbols = named(table)?;
            if symbols.is_empty() {
                return Some(Default::default());
            }
            let elf = Elf::parse(table.member.data)?;
            let key = table.member.recorded.as_ref()?;
            let state = records.get(stable(key).as_str());
            // Replaced objects do not record section indices. Keep the
            // conservative binding proof for them and shared-library inputs.
            if elf.header.kind != ET_REL || state.is_some_and(|o| o.present.is_none()) {
                return Some((symbols.values().filter(|_| !strict).map(|&(name, _)| name).collect(), Vec::new()));
            }
            let live: FxHashSet<usize> = match state {
                Some(object) => object.present.as_ref()?.iter().map(|&(i, _)| i as usize).collect(),
                None => {
                    let entry = shelf.loaded.index.get(key.as_bytes())?;
                    let blob = bald_input_cache_fingerprint::decode_patch_blob(entry.patch)?;
                    blob.jobs.keys().map(|i| i.index()).collect()
                }
            };
            let mut sections = Vec::new();
            for (i, section) in elf.sections.iter().enumerate().filter(|(_, s)| matches!(s.kind, SHT_RELA | SHT_CREL)) {
                let target = section.info as usize;
                let loaded = elf.sections.get(target)?.flags & SHF_ALLOC != 0;
                if live.contains(&target) && loaded {
                    let named =
                        |sym: u32| symbols.get(&sym).filter(|(_, own)| *own != Some(target)).map(|&(name, _)| name);
                    sections.push((target, elf.relas(i)?.into_iter().filter_map(|rela| named(rela.sym)).collect()));
                }
            }
            Some((Vec::new(), sections))
        };
        let told: Vec<_> = tables.par_iter().map(told).collect();
        for (table, told) in tables.into_iter().zip(told) {
            let (whole, sections) = told?;
            used.extend(whole.into_iter().map(<[u8]>::to_vec));
            for (target, names) in sections {
                let key = table.member.recorded.as_ref()?;
                if !names.is_empty() && kept.is_none_or(|kept| kept(key, target)) {
                    used.extend(names.into_iter().map(<[u8]>::to_vec));
                }
            }
        }
        Some(used)
    }
}

impl Shelf<'_, '_, '_> {
    /// Those of `names` that a section the image keeps of an unchanged
    /// object refers to (from another section, where the object defines the
    /// name), the objects `skip` identifies and those with `keys` aside:
    /// the objects that name one not found yet are read a few at a time,
    /// and an object a patch replaced answers by its record. `None` where
    /// an input is unreadable.
    pub fn live_users(
        &self,
        names: &FxHashSet<Vec<u8>>,
        (skip, keys, kept): (&FxHashSet<usize>, &FxHashSet<&str>, &Kept<'_>),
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
                Some(
                    entry
                        .meta
                        .iter()
                        .filter_map(|m| Some((*wanted.get(&(m.len, m.h, m.c))?, file)))
                        .collect::<Vec<_>>(),
                )
            })
            .flatten_iter()
            .collect();
        // Those of them that are the link's inputs now.
        let files: FxHashSet<&str> = users.iter().map(|&(_, file)| file).collect();
        let linked: FxHashSet<String> = self.listed(&|key, _| files.contains(key)).into_iter().map(|p| p.0).collect();
        users.retain(|&(_, file)| linked.contains(file));
        users.par_sort_unstable();
        users.dedup();
        let (mut live, mut read, mut most): (FxHashSet<Vec<u8>>, _, _) =
            (FxHashSet::default(), FxHashSet::default(), 4);
        loop {
            let pending = users.chunk_by(|a, b| a.0 == b.0).filter(|group| !live.contains(group[0].0));
            let files: FxHashSet<&str> = pending
                .flat_map(|group| group.iter().map(|&(_, file)| file).filter(|file| !read.contains(file)).take(most))
                .collect();
            if files.is_empty() {
                break;
            }
            let tables = self.tables_of(&self.read(files.iter().map(|file| ((*file).to_owned(), false)).collect()));
            live.extend(tables.live_references(names, skip, (self, Some(kept)))?);
            read.extend(files);
            most *= 4;
        }
        for object in records().filter(|object| !keys.contains(object.key.as_str())) {
            live.extend(object.used.iter().filter(|name| names.contains(*name)).cloned());
        }
        Some(live)
    }
}
