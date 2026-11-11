//! A newly defined name can only rebind unchanged code the image retained.
use crate::{Shelf, Tables};
use bald_elf_replace_elf::{Elf, SYMBOL_SIZE, Symbol, string};
use bald_elf_replace_old::stable;
use bald_elf_types::{ET_REL, SHF_ALLOC, SHN_UNDEF, SHT_CREL, SHT_RELA, STB_LOCAL};
use rustc_hash::{FxHashMap, FxHashSet};

impl Tables<'_> {
    /// Refine the rare added-definition proof by the unchanged input's live
    /// sections. Undefined symbols in discarded functions never bound zero.
    pub fn live_references(
        &self,
        names: &FxHashSet<Vec<u8>>,
        skip: &FxHashSet<usize>,
        shelf: &Shelf<'_, '_, '_>,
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
                used.extend(symbols.values().map(|name| name.to_vec()));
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
