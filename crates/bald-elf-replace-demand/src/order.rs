//! What a changed object asks of the inputs a link loads when asked.
//!
//! An archive member, or an object between `--start-lib` and `--end-lib`,
//! is loaded when a name it defines is first asked for, and the order they
//! are loaded in is the order of their initializers and of their entries
//! in a table the program walks. An edit that changes what an object asks
//! for, or in what order, can have a full link load one sooner, later or
//! not at all; a patch leaves each where it is. So where the names a
//! changed object leaves undefined are not what they were, in the order
//! they were, none of those that differ may be one an input with a part in
//! such an ordered section defines.
use bald_elf_replace::Changed;
use bald_elf_replace_elf::Elf;
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::Shelf;
use bald_elf_replace_old::stable;
use bald_elf_replace_state::State;
use bald_elf_types::{ET_REL, SHF_ALLOC, SHN_UNDEF, SHT_FINI_ARRAY, SHT_INIT_ARRAY, SHT_PREINIT_ARRAY, STB_LOCAL};
use bald_input_cache_format::Loaded;
use bald_input_name::{NameHashKeys, name_bytes_hash, name_confirm};
use bald_input_types::GsymMeta;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// A name as the cache keeps it: its length and two hashes.
type Key = (u32, u64, u64);

/// Whether a section's entries are in the order their objects were loaded
/// in: initializer arrays and their older kinds, and allocated sections
/// named by an identifier.
fn by_place(name: &[u8], section: &bald_elf_replace_elf::Section) -> bool {
    let identifier = name.first().is_some_and(|first| first.is_ascii_alphabetic() || *first == b'_')
        && name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_');
    let array = matches!(section.kind, SHT_INIT_ARRAY | SHT_FINI_ARRAY | SHT_PREINIT_ARRAY)
        || [&b".ctors"[..], b".dtors", b".init", b".fini"].iter().any(|prefix| name.starts_with(prefix));
    section.size != 0 && (array || identifier && section.flags & SHF_ALLOC != 0)
}

/// The file extents of the image's sections ordered so.
fn ordered(image: &Image<'_>) -> Vec<(u64, u64)> {
    let sections = image.elf.sections.iter().enumerate();
    let placed = sections.filter(|&(i, section)| by_place(image.elf.section_name(i).unwrap_or_default(), section));
    placed.map(|(_, section)| (section.offset, section.size)).collect()
}

/// Fail if a changed object asks otherwise than it did for a name that an
/// input with a part in an ordered section defines.
pub fn unchanged(
    (loaded, shelf): (&Loaded<'_>, &Shelf<'_, '_, '_>),
    image: &Image<'_>,
    state: Option<&State>,
    changed: &[Changed<'_>],
    (keys, eager): (&NameHashKeys, &FxHashSet<String>),
) -> Result<(), String> {
    let key = |name: &[u8]| (name.len() as u32, name_bytes_hash(name), name_confirm(keys, name));
    let wanted: FxHashSet<&str> = changed.iter().filter(|c| c.old.present.is_none()).map(|c| c.key.as_str()).collect();
    let recorded: Vec<_> = loaded.index.iter().collect();
    let entries: FxHashMap<String, _> = recorded
        .par_iter()
        .filter_map(|&(key, entry)| {
            let key = stable(std::str::from_utf8(key).ok()?);
            wanted.contains(key.as_str()).then_some((key, entry))
        })
        .collect();
    // The names asked for no longer, newly, or in another order.
    let mut differing: FxHashSet<Key> = FxHashSet::default();
    let mut dropped: FxHashSet<Key> = FxHashSet::default();
    for c in changed.iter().filter(|c| c.old.present.is_none()) {
        let asks = |(i, symbol): (usize, &bald_elf_replace_elf::Symbol)| {
            (symbol.binding() != STB_LOCAL && symbol.shndx == u32::from(SHN_UNDEF))
                .then(|| key(c.object.symbol_name(i)))
        };
        let now: Vec<Key> = c.object.symbols.iter().enumerate().filter_map(asks).collect();
        let defined = 1 << 20 | GsymMeta::REPLACE_FULL_LINK;
        let placed = state.and_then(|state| state.objects.iter().find(|object| object.key == c.key));
        let was: Vec<Key> = match (placed, entries.get(&c.key)) {
            (Some(object), _) => object.undefined.iter().map(|name| key(name)).collect(),
            (None, Some(entry)) => {
                (entry.meta.iter()).filter(|m| m.flags & defined == 0).map(|m| (m.len, m.h, m.c)).collect()
            }
            (None, None) => Vec::new(),
        };
        if was == now {
            continue;
        }
        let (old, new): (FxHashSet<Key>, FxHashSet<Key>) =
            (was.iter().copied().collect(), now.iter().copied().collect());
        let common = |list: &[Key], other: &FxHashSet<Key>| -> Vec<Key> {
            list.iter().copied().filter(|key| other.contains(key)).collect()
        };
        dropped.extend(old.difference(&new));
        if common(&was, &new) == common(&now, &old) {
            differing.extend(old.symmetric_difference(&new));
        } else {
            differing.extend(old.union(&new));
        }
    }
    // An input the link loaded because a name it defines was asked for,
    // which no command line names outright: a thin archive's member, or an
    // object between `--start-lib` and `--end-lib` (a regular archive's is
    // followed through the selection the link made). One a name the edit
    // asks for no longer had loaded may not be loaded by a full link, and
    // a weak reference to what it defines would then find nothing.
    let asked_for = |path: &[u8]| {
        std::str::from_utf8(path).is_ok_and(|path| !path.ends_with(')') && !eager.contains(stable(path).as_str()))
    };
    let drops = |entry: &bald_input_cache_format::EntryView<'_>| {
        entry.meta.iter().any(|m| m.flags & 1 << 20 != 0 && dropped.contains(&(m.len, m.h, m.c)))
    };
    if !dropped.is_empty() && recorded.par_iter().any(|&(path, entry)| drops(entry) && asked_for(path)) {
        return Err("the edit no longer asks for a name that may have had an input loaded".into());
    }
    // An object a patch has placed is recorded as it was: what it defines
    // now is in the patches' own record, which does not say where. One the
    // command line names outright is loaded whatever asks for it.
    let held: FxHashSet<&str> = changed.iter().map(|c| c.key.as_str()).collect();
    let loaded_when_asked = |object: &&bald_elf_replace_state::Object| {
        !held.contains(object.key.as_str()) && !eager.contains(object.key.as_str())
    };
    let placed = state.iter().flat_map(|state| &state.objects).filter(loaded_when_asked);
    if placed.flat_map(|object| &object.names).any(|name| differing.contains(&key(&name.name))) {
        return Err("the edit changes what it asks of an input a patch has placed".into());
    }
    let ordered = ordered(image);
    if differing.is_empty() || ordered.is_empty() {
        return Ok(());
    }
    let defines = |entry: &bald_input_cache_format::EntryView<'_>| {
        entry.meta.iter().any(|m| m.flags & 1 << 20 != 0 && differing.contains(&(m.len, m.h, m.c)))
    };
    // An input whose record does not say where it is may be anywhere.
    let placed_in_order = |entry: &bald_input_cache_format::EntryView<'_>| {
        bald_input_cache_fingerprint::decode_patch_blob(entry.patch).is_none_or(|blob| {
            let within = |&(at, size): &(u64, u64)| {
                ordered.iter().any(|&(start, length)| at < start + length && start < at + size.max(1))
            };
            blob.jobs.values().any(within)
        })
    };
    const ORDERED: &str = "the edit changes what it asks of an input whose place in the link orders its initializers";
    if recorded.par_iter().any(|&(_, entry)| defines(entry) && placed_in_order(entry)) {
        return Err(ORDERED.into());
    }
    // An object between `--start-lib` and `--end-lib` has no record: it is
    // read for what it defines, and whether it has such a section.
    let machine = image.elf.header.machine.to_le_bytes();
    let lengths: FxHashSet<u32> = differing.iter().map(|key| key.0).collect();
    // `None` unless it defines one of the names: then whether it has such
    // a section, and the names it could give the image to export.
    let loose = |(_, data): &(String, Option<&[u8]>)| -> Result<Option<(bool, Vec<Vec<u8>>)>, String> {
        let relocatable = |data: &&[u8]| {
            data.get(16..18) == Some(&ET_REL.to_le_bytes()[..]) && data.get(18..20) == Some(&machine[..])
        };
        let Some(data) = data.filter(relocatable) else {
            return Ok(None);
        };
        let Some(elf) = Elf::parse(data) else {
            return Err("an input a link loads when asked is unreadable".into());
        };
        let Some(table) = elf.sections.iter().position(|section| section.kind == bald_elf_types::SHT_SYMTAB) else {
            return Ok(None);
        };
        let symbols = elf.symbols(table).ok_or("an input a link loads when asked has unreadable symbols")?;
        let placed = |(i, section): (usize, &bald_elf_replace_elf::Section)| {
            by_place(elf.section_name(i).unwrap_or_default(), section)
        };
        // Hashed only if as long as one of the names: most are not.
        let defines = |symbol: &bald_elf_replace_elf::Symbol| {
            let name = elf.symbol_name(table, *symbol).unwrap_or_default();
            let global = symbol.binding() != STB_LOCAL && symbol.in_section();
            global && lengths.contains(&(name.len() as u32)) && differing.contains(&key(name))
        };
        if !symbols.iter().any(defines) {
            return Ok(None);
        }
        let visible = |symbol: &bald_elf_replace_elf::Symbol| {
            let global = symbol.binding() != STB_LOCAL && symbol.in_section() && matches!(symbol.visibility(), 0 | 3);
            global.then(|| elf.symbol_name(table, *symbol)).flatten().map(<[u8]>::to_vec)
        };
        Ok(Some((elf.sections.iter().enumerate().any(placed), symbols.iter().filter_map(visible).collect())))
    };
    let named = |name: &[u8]| lengths.contains(&(name.len() as u32)) && differing.contains(&key(name));
    let unloaded = shelf.others.loose_defining(&named)?;
    for (placed, names) in unloaded.par_iter().map(loose).collect::<Result<Vec<_>, String>>()?.into_iter().flatten() {
        if placed {
            return Err(ORDERED.into());
        }
        // Not loaded, it would export nothing.
        if !image.exports(&names.iter().map(Vec::as_slice).collect()).is_empty() {
            return Err("the edit changes what it asks of an input whose names the image exports".into());
        }
    }
    Ok(())
}
