//! Where a link put the global definitions its image holds as plain
//! locals: the ones a version script makes local, and hidden ones where the
//! link exports dynamically. The image's symbol table does not tell such a
//! definition from a `static` of the same name, so a re-placing patch asks
//! the link's records: the state of the objects patches placed, and for the
//! rest the cache, which keeps for each object the hash of every global
//! name and the symbol table entry each of its definitions got.

use bald_elf_replace_elf::{SYMBOL_SIZE, Symbol, span, string};
use bald_elf_replace_image::{Image, Localized};
use bald_elf_replace_old::stable;
use bald_elf_replace_state::State;
use bald_input_cache_format::Loaded;
use bald_input_name::NameHashKeys;
use bald_input_types::SymbolId;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// The answer for `image`'s link: for some names, where each one's
/// definition is, if an object of the link defines it as a global. The
/// caller keeps only the places where the image has a local of that name.
pub fn resolver<'a>(
    image: &Image<'a>,
    loaded: &'a Loaded<'a>,
    state: Option<&'a State>,
    keys: &'a NameHashKeys,
) -> Option<Localized<'a>> {
    // The full link's symbol table, which the cache's slots index.
    let [symtab_at, symtab_size, _, strtab_at, strtab_size] = match state {
        Some(state) => state.original_symbols,
        None => {
            let symtab = image.elf.sections[image.symtab?];
            let strtab = image.elf.sections.get(symtab.link as usize)?;
            [symtab.offset, symtab.size, 0, strtab.offset, strtab.size]
        }
    };
    let symtab = span(image.elf.data, symtab_at, symtab_size)?;
    let strtab = span(image.elf.data, strtab_at, strtab_size)?;
    let thread_local = image.tls.map(|tls| tls.start);
    let placed: FxHashSet<&str> = state.iter().flat_map(|s| &s.objects).map(|o| o.key.as_str()).collect();
    Some(Box::new(move |names: &[&[u8]]| {
        let wanted: FxHashSet<&[u8]> = names.iter().copied().collect();
        // An object a patch placed is where its record says: the table
        // names a function a patch moved at its body.
        let mut found: Vec<(Vec<u8>, u64)> = (state.iter().flat_map(|s| &s.objects))
            .flat_map(|object| &object.names)
            .filter(|name| wanted.contains(name.name.as_slice()))
            .map(|name| (name.name.clone(), name.body))
            .collect();
        let hashes: FxHashMap<(u32, u64, u64), &[u8]> = (names.iter())
            .map(|n| {
                ((n.len() as u32, bald_input_name::name_bytes_hash(n), bald_input_name::name_confirm(keys, n)), *n)
            })
            .collect();
        let entries: Vec<_> = loaded.index.iter().collect();
        let recorded: Vec<(Vec<u8>, u64)> = entries
            .into_par_iter()
            .flat_map_iter(|(key, entry)| {
                // `GsymMeta::replace_flags` marks a section definition: a name
                // every object uses is asked of the few that define it.
                let hits: Vec<(usize, &[u8])> = (entry.meta.iter().enumerate())
                    .filter(|(_, m)| m.flags & (1 << 20) != 0)
                    .filter_map(|(j, m)| Some((j, *hashes.get(&(m.len, m.h, m.c))?)))
                    .collect();
                let key = String::from_utf8_lossy(key);
                // Only the object whose definition won has an entry for it.
                let blob = (!hits.is_empty() && !placed.contains(stable(&key).as_str()))
                    .then(|| bald_input_cache_fingerprint::decode_patch_blob(entry.patch))
                    .flatten();
                let place = |(j, name): (usize, &[u8])| {
                    let input = SymbolId::from_u32(entry.first_global.checked_add(u32::try_from(j).ok()?)?);
                    let slot = blob.as_ref()?.sym_slots.get(&input)?;
                    let symbol = Symbol::read(symtab, slot.index() * SYMBOL_SIZE)?;
                    let named = string(strtab, symbol.name)? == name && symbol.shndx != 0;
                    let base = if symbol.kind() == 6 { thread_local? } else { 0 };
                    named.then(|| (name.to_vec(), base.wrapping_add(symbol.value)))
                };
                hits.into_iter().filter_map(place).collect::<Vec<_>>()
            })
            .collect();
        found.extend(recorded);
        found
    }))
}
