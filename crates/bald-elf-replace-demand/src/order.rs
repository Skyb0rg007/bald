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
use bald_elf_types::{
    ET_REL, SHF_ALLOC, SHN_UNDEF, SHT_FINI_ARRAY, SHT_INIT_ARRAY, SHT_PREINIT_ARRAY, STB_LOCAL, STB_WEAK,
};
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
    (keys, eager): (&NameHashKeys, &FxHashMap<String, usize>),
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
    // What each object that asks otherwise asked for, and asks for now, in turn.
    let mut requests: Vec<(Vec<Key>, Vec<Key>)> = Vec::new();
    let mut dropped: FxHashSet<Key> = FxHashSet::default();
    for c in changed.iter().filter(|c| c.old.present.is_none()) {
        let asks = |(i, symbol): (usize, &bald_elf_replace_elf::Symbol)| {
            (symbol.binding() != STB_LOCAL && symbol.binding() != STB_WEAK && symbol.shndx == u32::from(SHN_UNDEF))
                .then(|| key(c.object.symbol_name(i)))
        };
        let now: Vec<Key> = c.object.symbols.iter().enumerate().filter_map(asks).collect();
        let defined = 1 << 19 | 1 << 20 | GsymMeta::REPLACE_FULL_LINK;
        let placed = state.and_then(|state| state.objects.iter().find(|object| object.key == c.key));
        let was: Vec<Key> = match (placed, entries.get(&c.key)) {
            (Some(object), _) => strong_requests(object, &key),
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
        requests.push((was, now));
    }
    // An input the link loaded because a name it defines was asked for,
    // which no command line names outright: a thin archive's member, or an
    // object between `--start-lib` and `--end-lib` (a regular archive's is
    // followed through the selection the link made). One a name the edit
    // asks for no longer had loaded may not be loaded by a full link, and
    // a weak reference to what it defines would then find nothing.
    let asked_for = |path: &[u8]| {
        std::str::from_utf8(path).is_ok_and(|path| !path.ends_with(')') && !eager.contains_key(stable(path).as_str()))
    };
    let drops = |entry: &bald_input_cache_format::EntryView<'_>| {
        // A tentative definition (bit 8) loads an input as any other does.
        entry.meta.iter().any(|m| m.flags & (1 << 20 | 256) != 0 && dropped.contains(&(m.len, m.h, m.c)))
    };
    if !dropped.is_empty() && recorded.par_iter().any(|&(path, entry)| drops(entry) && asked_for(path)) {
        return Err("the edit no longer asks for a name that may have had an input loaded".into());
    }
    // An object a patch has placed is recorded as it was: what it defines
    // now is in the patches' own record, which does not say where. One the
    // command line names outright is loaded whatever asks for it.
    let held: FxHashSet<&str> = changed.iter().map(|c| c.key.as_str()).collect();
    let loaded_when_asked = |object: &&bald_elf_replace_state::Object| {
        !held.contains(object.key.as_str()) && !eager.contains_key(object.key.as_str())
    };
    // A regular archive's member is followed through the selection the
    // link made, as one no patch has placed is: what the edit asks of it
    // matters only if it has a part in an ordered section, which is where
    // the patch that placed it left it.
    let sections = image.elf.sections.iter().enumerate();
    let tables: Vec<(u64, u64)> = sections
        .filter(|&(i, section)| by_place(image.elf.section_name(i).unwrap_or_default(), section))
        .map(|(_, section)| (section.addr, section.size))
        .collect();
    let in_table = |&(at, size, _): &(u64, u64, bool)| {
        tables.iter().any(|&(start, length)| at < start + length && start < at + size.max(1))
    };
    let ordered_or_loose =
        |object: &&bald_elf_replace_state::Object| !object.key.ends_with(')') || object.ranges.iter().any(in_table);
    let placed = state.iter().flat_map(|state| &state.objects).filter(loaded_when_asked).filter(ordered_or_loose);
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
    // A link loads such an input where an object first asks for a name it
    // defines: the inputs with initializers load in the order of the
    // objects' first requests of each. A name asked for after another the
    // same input defines changes nothing; one that comes first, or the
    // first that goes, may.
    if recorded.par_iter().any(|&(_, entry)| defines(entry) && placed_in_order(entry)) {
        let asked: FxHashSet<Key> = requests.iter().flat_map(|(was, now)| was.iter().chain(now)).copied().collect();
        let defined = |entry: &bald_input_cache_format::EntryView<'_>| -> FxHashSet<Key> {
            let keys = entry.meta.iter().filter(|m| m.flags & 1 << 20 != 0).map(|m| (m.len, m.h, m.c));
            keys.filter(|key| asked.contains(key)).collect()
        };
        let initializing: Vec<(&str, FxHashSet<Key>)> = (recorded.par_iter())
            .filter_map(|&(name, entry)| Some((std::str::from_utf8(name).ok()?, entry, defined(entry))))
            .filter(|(_, entry, defined)| !defined.is_empty() && placed_in_order(entry))
            .map(|(name, _, defined)| (name, defined))
            .collect();
        // An archive's member is loaded when the link comes to the
        // archive, if anything loaded by then asks for a name it defines:
        // where an unchanged object the command line names before the
        // archive does, the member loads then whatever the changed
        // objects ask, in the archive's own order. It is the archive's
        // only one with initializers: its place among the others' is as it
        // was.
        let archive = archive_of;
        let alone = |name: &str| initializing.iter().filter(|(other, _)| archive(other) == archive(name)).count() == 1;
        let settled = |name: &str| {
            let at = archive(name).filter(|_| alone(name)).and_then(|archive| eager.get(stable(archive).as_str()));
            at.is_some_and(|&at| asked_before(shelf, &recorded, (name, at), (&held, eager, keys)))
        };
        let initializing: Vec<FxHashSet<Key>> =
            initializing.iter().filter(|(name, _)| !settled(name)).map(|(_, defined)| defined.clone()).collect();
        let loads = |list: &[Key]| {
            let mut order: Vec<usize> = Vec::new();
            for key in list {
                let first = (0..initializing.len()).filter(|&input| initializing[input].contains(key));
                order.extend(first.filter(|input| !order.contains(input)).collect::<Vec<_>>());
            }
            order
        };
        if requests.iter().any(|(was, now)| loads(was) != loads(now)) {
            return Err(ORDERED.into());
        }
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

/// The archive of a member's cache key, `archive(member)`.
fn archive_of(name: &str) -> Option<&str> {
    name.strip_suffix(')').and_then(|name| name.rsplit_once('(')).map(|(archive, _)| archive)
}

/// Whether an unchanged object the command line names outright before
/// place `at`, where the archive of the member recorded as `member` is,
/// asks (and not weakly) for a name the member defines: `held` holds the
/// changed objects' keys, and `eager` each such object's place.
fn asked_before(
    shelf: &Shelf<'_, '_, '_>,
    recorded: &[(&&[u8], &bald_input_cache_format::EntryView<'_>)],
    (member, at): (&str, usize),
    (held, eager, keys): (&FxHashSet<&str>, &FxHashMap<String, usize>, &NameHashKeys),
) -> bool {
    let key = |name: &[u8]| (name.len() as u32, name_bytes_hash(name), name_confirm(keys, name));
    let Some((_, definer)) = recorded.iter().find(|(name, _)| ***name == *member.as_bytes()) else {
        return false;
    };
    let defined: FxHashSet<Key> =
        definer.meta.iter().filter(|m| m.flags & 1 << 20 != 0).map(|m| (m.len, m.h, m.c)).collect();
    let before = |path: &str| {
        let stable = stable(path);
        !path.ends_with(')')
            && eager.get(stable.as_str()).is_some_and(|&place| place < at)
            && !held.contains(stable.as_str())
    };
    let candidates =
        recorded.iter().filter(|(_, entry)| entry.meta.iter().any(|m| defined.contains(&(m.len, m.h, m.c))));
    let mut paths = candidates.filter_map(|(name, _)| std::str::from_utf8(name).ok()).filter(|path| before(path));
    // Its symbols say which requests are not weak, which its record does not.
    // An input rustc renamed is where it is now.
    let renames = shelf.others.changes.cache.rename.iter().flat_map(|rename| &rename.renamed);
    let renamed: FxHashMap<&str, &str> = renames.map(|(cached, now)| (cached.as_str(), now.as_str())).collect();
    paths.any(|path| {
        let (_, data) = shelf.others.mapped(renamed.get(path).copied().unwrap_or(path));
        let Some((symtab, strtab, first)) = data.and_then(bald_elf_replace_elf::symbol_tables) else {
            return false;
        };
        (first..symtab.len() / bald_elf_replace_elf::SYMBOL_SIZE).any(|i| {
            let symbol = bald_elf_replace_elf::Symbol::read(symtab, i * bald_elf_replace_elf::SYMBOL_SIZE);
            let strong =
                symbol.filter(|s| s.shndx == u32::from(SHN_UNDEF) && s.binding() == bald_elf_types::STB_GLOBAL);
            strong
                .and_then(|s| bald_elf_replace_elf::string(strtab, s.name))
                .is_some_and(|name| defined.contains(&key(name)))
        })
    })
}

/// Extraction follows strong requests; a weak name becoming strong is new.
fn strong_requests(object: &bald_elf_replace_state::Object, key: &dyn Fn(&[u8]) -> Key) -> Vec<Key> {
    let weak: FxHashSet<&[u8]> = object.weak_undefined.iter().map(Vec::as_slice).collect();
    object.undefined.iter().filter(|name| !weak.contains(name.as_slice())).map(|name| key(name)).collect()
}

/// The first occurrence controls whether an unchanged earlier object must
/// already have loaded a member. A later repeated archive cannot prove it.
pub fn eager_positions(inputs: impl Iterator<Item = (String, usize)>) -> FxHashMap<String, usize> {
    let mut positions = FxHashMap::default();
    for (name, at) in inputs {
        positions.entry(name).or_insert(at);
    }
    positions
}

#[cfg(test)]
mod tests {
    use super::{eager_positions, strong_requests};
    use bald_elf_replace_state::{Object, State};

    #[test]
    fn reference_strength_changes_survive_state_and_affect_request_order() {
        let object = Object {
            undefined: vec![b"f".to_vec(), b"g".to_vec()],
            weak_undefined: vec![b"f".to_vec()],
            ..Object::default()
        };
        let state = State { objects: vec![object], ..State::default() };
        let mut state = State::decode(&state.encode()).unwrap();
        let key = |name: &[u8]| (name.len() as u32, u64::from(name[0]), 0);
        assert_eq!(strong_requests(&state.objects[0], &key), [key(b"g")]);
        state.objects[0].weak_undefined.clear();
        assert_eq!(strong_requests(&state.objects[0], &key), [key(b"f"), key(b"g")]);
    }

    #[test]
    fn repeated_archives_keep_the_first_position_not_the_last() {
        let inputs = [("main.o", 0), ("libp.a", 2), ("user.o", 4), ("libp.a", 5)];
        let positions = eager_positions(inputs.into_iter().map(|(name, at)| (name.to_owned(), at)));
        assert_eq!(positions["libp.a"], 2);
        assert!(positions["user.o"] > positions["libp.a"]);
    }
}
