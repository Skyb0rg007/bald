//! Prove that a re-placing edit preserves the loader's import binding.
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::{Shelf, Tables};
use bald_elf_types::{SHN_UNDEF, STB_LOCAL, STB_WEAK};
use rustc_hash::FxHashSet;
use std::cell::OnceCell;
pub fn prove<'s>(
    image: &Image<'_>,
    changed: &[Changed<'_>],
    shelf: &'s Shelf<'_, '_, '_>,
    tables: &OnceCell<Tables<'s>>,
    undefined: &FxHashSet<Vec<u8>>,
) -> Result<(), String> {
    // A surviving strong changed reference proves the binding without scanning inputs.
    let strong: FxHashSet<&[u8]> = changed
        .iter()
        .flat_map(|c| {
            c.object
                .symbols
                .iter()
                .enumerate()
                .filter(|(_, s)| {
                    s.shndx == u32::from(SHN_UNDEF)
                        && s.binding() != STB_LOCAL
                        && s.binding() != STB_WEAK
                })
                .map(|(i, _)| c.object.symbol_name(i))
        })
        .collect();
    let affected: FxHashSet<&[u8]> = image
        .import_names()
        .into_iter()
        .filter(|name| {
            changed
                .iter()
                .any(|c| c.old.present.is_none() && shelf.previously_named(&c.key, name))
                || undefined.contains(*name)
        })
        .collect();
    let imports = image.imports(&affected);
    if imports
        .iter()
        .any(|(name, import)| import.weak && strong.contains(name.as_slice()))
    {
        return Err("an import gained a strong reference".into());
    }
    let candidates: FxHashSet<Vec<u8>> = imports
        .iter()
        .filter(|(name, import)| !import.weak && !strong.contains(name.as_slice()))
        .map(|(name, _)| name.clone())
        .collect();
    if !candidates.is_empty() {
        let skip = changed
            .iter()
            .map(|c| c.object.elf.data.as_ptr() as usize)
            .collect();
        let remaining = tables
            .get_or_init(|| shelf.tables())
            .reference_strength(&candidates, &skip, true)
            .ok_or("cannot prove import reference strength")?;
        if candidates.iter().any(|name| !remaining.contains(name)) {
            return Err("an import lost its last strong reference".into());
        }
    }
    Ok(())
}

/// Unchanged non-default references remain cheap body edits. Changing their
/// visibility or removing the last such reference requires symbol resolution.
pub fn visibility(
    loaded: &bald_input_cache_format::Loaded<'_>,
    key: &str,
    object: &bald_elf_replace_object::Object<'_>,
    keys: &bald_input_name::NameHashKeys,
) -> Result<(), String> {
    let entry = loaded.index.get(key.as_bytes()).or_else(|| {
        loaded
            .index
            .iter()
            .find(|(name, _)| bald_elf_replace_old::stable(&String::from_utf8_lossy(name)) == key)
            .map(|(_, entry)| entry)
    });
    let mask = bald_input_types::GsymMeta::REFERENCE_VISIBILITY;
    let old: FxHashSet<_> = entry
        .into_iter()
        .flat_map(|entry| entry.meta)
        .filter(|m| m.flags & mask != 0)
        .map(|m| (m.h, m.c, m.len, m.flags & mask))
        .collect();
    let new: FxHashSet<_> = object
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.binding() != STB_LOCAL && s.shndx == 0 && s.visibility() != 0)
        .map(|(i, s)| {
            let name = object.symbol_name(i);
            (
                bald_input_name::name_bytes_hash(name),
                bald_input_name::name_confirm(keys, name),
                name.len() as u32,
                u32::from(s.visibility()) << 9,
            )
        })
        .collect();
    if old != new {
        return Err("undefined visibility needs a full link".into());
    }
    Ok(())
}
