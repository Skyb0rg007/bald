//! Archive demand changes that invalidate the previous extraction proof.
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::{Shelf, Tables};
use bald_elf_types::{SHN_UNDEF, STB_LOCAL, STB_WEAK};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// The last question `transitions` asked of the archive selection, and
/// its answer: a link asks again for each round of its patch.
static ANSWERED: std::sync::Mutex<Option<(u64, Result<(), String>)>> = std::sync::Mutex::new(None);

/// Body edits keep their existing proof. A name no longer demanded strongly,
/// or newly defined, can remove a member; a new lazy provider can add one.
pub fn transitions<'s>(
    shelf: &'s Shelf<'_, '_, '_>,
    image: &Image<'_>,
    changed: &[Changed<'_>],
    tables: &std::cell::OnceCell<Tables<'s>>,
) -> Result<(), String> {
    let mut risky = FxHashSet::default();
    // Only the changed objects' records are looked up: naming every
    // record of a large link on one thread took 60 ms.
    let wanted: FxHashSet<&str> = changed.iter().filter(|c| c.old.present.is_none()).map(|c| c.key.as_str()).collect();
    let recorded: Vec<_> = shelf.loaded.index.iter().collect();
    let entries: FxHashMap<String, _> = recorded
        .into_par_iter()
        .filter_map(|(key, entry)| {
            let key = bald_elf_replace_old::stable(std::str::from_utf8(key).ok()?);
            wanted.contains(key.as_str()).then_some((key, entry))
        })
        .collect();
    for c in changed.iter().filter(|c| c.old.present.is_none()) {
        // A new object (a codegen unit or member that came) made no
        // demands before.
        let new = c.old.ranges.is_empty() && c.old.globals.is_empty();
        let placed = shelf.state.and_then(|s| s.objects.iter().find(|o| o.key == c.key));
        let entry = entries.get(&c.key);
        if placed.is_none() && entry.is_none() && !new {
            return Err("an archive selection has no previous name record".into());
        }
        let unchanged: FxHashSet<_> = c
            .old
            .globals
            .keys()
            .map(|n| bald_input_name::name_confirm(shelf.keys, n))
            .chain(
                c.object
                    .symbols
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| {
                        s.binding() != STB_LOCAL && s.binding() != STB_WEAK && s.shndx == u32::from(SHN_UNDEF)
                    })
                    .map(|(i, _)| bald_input_name::name_confirm(shelf.keys, c.object.symbol_name(i))),
            )
            .collect();
        // What it defines that it did not: a copy of an inline function it
        // had before and has still, though another object's is the image's,
        // is nothing new (a C++ object has thousands, and each one asked
        // for every input's names to be read).
        let had: FxHashSet<u64> = match placed {
            Some(old) => old.spare.iter().map(|name| bald_input_name::name_confirm(shelf.keys, name)).collect(),
            None => (entry.into_iter())
                .flat_map(|entry| entry.meta.iter().filter(|m| m.flags & (1 << 20 | 256) != 0).map(|m| m.c))
                .collect(),
        };
        for (i, symbol) in c.object.symbols.iter().enumerate() {
            let name = c.object.symbol_name(i);
            if symbol.binding() != STB_LOCAL && symbol.in_section() && !c.old.globals.contains_key(name) {
                let hash = bald_input_name::name_confirm(shelf.keys, name);
                if !had.contains(&hash) {
                    risky.insert(hash);
                }
            }
        }
        if let Some(old) = placed {
            risky.extend(
                crate::strong_requests(old)
                    .map(|n| bald_input_name::name_confirm(shelf.keys, n))
                    .filter(|hash| !unchanged.contains(hash)),
            );
        } else if let Some(entry) = entry {
            // A group's signature, or a weak definition in a group (an
            // archive member records which), names a definition, not a
            // demand, whether the object still defines it or not.
            let grouped: FxHashSet<u64> = entry.sig.iter().map(|m| m.c).collect();
            // Nor is a definition in a section (bit 20 of a record a
            // patching link's cache keeps), which the link may have
            // collected or folded away.
            let demand = |m: &&bald_input_types::GsymMeta| strong_reference(m) && !grouped.contains(&m.c);
            risky.extend((entry.meta.iter()).filter(demand).filter(|m| !unchanged.contains(&m.c)).map(|m| m.c));
        }
    }
    // A round that lays out more of the unchanged objects asks what the
    // one before did: the names at risk are the changed objects', and an
    // unchanged one is in the tables whether it is laid out again or not.
    // (The answer reads every member's names: 60 ms a round of DuckDB's.)
    let asked = {
        use std::hash::{Hash as _, Hasher as _};
        // (One laid out again whole, for data that moves, is what it was.)
        let edited = changed.iter().filter(|c| c.old.present.is_none() && c.old.was.is_none());
        let (mut names, mut keys): (Vec<u64>, Vec<&str>) =
            (risky.iter().copied().collect(), edited.map(|c| c.key.as_str()).collect());
        (names.sort_unstable(), keys.sort_unstable());
        let mut hasher = rustc_hash::FxHasher::default();
        (shelf.loaded.generation, names, keys).hash(&mut hasher);
        hasher.finish()
    };
    let mut answers = ANSWERED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let answer = match answers.as_ref().filter(|(question, _)| *question == asked) {
        Some((_, answer)) => {
            debug_assert_eq!(*answer, shelf.check_archive_demand(&risky, changed, tables, false));
            answer.clone()
        }
        None => shelf.check_archive_demand(&risky, changed, tables, false),
    };
    *answers = Some((asked, answer.clone()));
    drop(answers);
    answer?;
    let mut names = FxHashSet::default();
    for c in changed.iter().filter(|c| c.old.present.is_none()) {
        let mut uses = c.object.symbols.iter().enumerate().filter(|(_, symbol)| {
            symbol.binding() != STB_LOCAL && symbol.binding() != STB_WEAK && symbol.shndx == u32::from(SHN_UNDEF)
        });
        let Some(first) = uses.next() else { continue };
        // Only a previous strong reference already made the archive demand.
        // Index it once: a body edit can keep thousands of references.
        let placed = shelf.state.and_then(|s| s.objects.iter().find(|o| o.key == c.key));
        let mut previous: FxHashSet<&[u8]> =
            placed.into_iter().flat_map(|o| o.undefined.iter().map(Vec::as_slice)).collect();
        for name in placed.into_iter().flat_map(|o| &o.weak_undefined) {
            previous.remove(name.as_slice());
        }
        let recorded: FxHashSet<_> = if placed.is_none() {
            shelf
                .loaded
                .index
                .get(c.key.as_bytes())
                .into_iter()
                .flat_map(|entry| {
                    entry
                        .meta
                        .iter()
                        .filter(|meta| strong_reference(meta))
                        .map(|meta| (meta.len as usize, meta.h, meta.c))
                })
                .collect()
        } else {
            FxHashSet::default()
        };
        for (i, _) in std::iter::once(first).chain(uses) {
            let name = c.object.symbol_name(i);
            let known = if placed.is_some() {
                previous.contains(name)
            } else {
                recorded.contains(&(
                    name.len(),
                    bald_input_name::name_bytes_hash(name),
                    bald_input_name::name_confirm(shelf.keys, name),
                ))
            };
            if !known {
                names.insert(name.to_vec());
            }
        }
    }
    if names.is_empty() {
        return Ok(());
    }
    // A weak definition the image has stands while nothing else a link
    // could load defines the name: a reference that comes before it in
    // the link would have a full link take a member that does from an
    // archive between them, and bind to that one.
    let globals = image.globals(&names.iter().map(Vec::as_slice).collect());
    let weak: FxHashSet<&[u8]> = (globals.iter())
        .filter(|(_, symbol)| symbol.is_some_and(|symbol| symbol.binding() == STB_WEAK))
        .map(|(name, _)| name.as_slice())
        .collect();
    if !weak.is_empty() && unselected_defines(shelf, changed, &weak)? {
        return Err("a new strong reference to a weak definition needs command-line resolution".into());
    }
    if shelf.others.lazy_defines(&names)? {
        return Err("a new reference has an unloaded provider that needs command-line resolution".into());
    }
    Ok(())
}

/// Whether a member of one of the link's regular archives that it did not
/// select, and no patch has placed since, defines one of `names`, or may.
fn unselected_defines(
    shelf: &Shelf<'_, '_, '_>,
    changed: &[Changed<'_>],
    names: &FxHashSet<&[u8]>,
) -> Result<bool, String> {
    let stable = bald_elf_replace_old::stable;
    let recorded: Vec<_> = shelf.loaded.index.iter().collect();
    let member = |(key, _): &(&&[u8], _)| std::str::from_utf8(key).ok().filter(|key| key.ends_with(')')).map(stable);
    let mut selected: FxHashSet<String> = recorded.par_iter().filter_map(member).collect();
    selected.extend(shelf.state.iter().flat_map(|state| &state.objects).map(|object| object.key.clone()));
    selected.extend(changed.iter().map(|c| c.key.clone()));
    let archives = recorded.iter().filter(|(_, entry)| entry.patch.starts_with(b"BELFAR"));
    for path in archives.filter_map(|(key, _)| std::str::from_utf8(key).ok()) {
        let (_, data) = shelf.others.mapped(path);
        let data = data.ok_or_else(|| format!("{path} is unreadable"))?;
        let members = bald_elf_archive_patch::regular_members(data).ok_or("an archive is malformed")?;
        let defines = |&(name, member): &(&str, &[u8])| {
            if selected.contains(&stable(&format!("{path}({name})"))) {
                return false;
            }
            // Bitcode, or an object that cannot be read, may define it.
            let Some(elf) = bald_elf_replace_elf::Elf::parse(member) else {
                return [&b"\x7fELF"[..], b"BC\xc0\xde", b"\xde\xc0\x17\x0b"]
                    .iter()
                    .any(|magic| member.starts_with(magic));
            };
            let Some(table) = elf.sections.iter().position(|section| section.kind == bald_elf_types::SHT_SYMTAB) else {
                return false;
            };
            let defined = |symbol: bald_elf_replace_elf::Symbol| {
                symbol.binding() != STB_LOCAL
                    && symbol.shndx != u32::from(SHN_UNDEF)
                    && elf.symbol_name(table, symbol).is_none_or(|name| names.contains(name))
            };
            elf.symbols(table).is_none_or(|symbols| symbols.into_iter().any(defined))
        };
        if members.par_iter().any(defines) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn strong_reference(meta: &bald_input_types::GsymMeta) -> bool {
    use bald_input_types::GsymMeta;
    meta.flags
        & (GsymMeta::GROUPED_DEFINITION
            | GsymMeta::REPLACE_FULL_LINK
            | GsymMeta::PLUGIN_IR_DEFINITION
            | 1 << 19
            | 1 << 20)
        == 0
}
