//! Archive demand changes that invalidate the previous extraction proof.
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::{Shelf, Tables};
use bald_elf_types::{SHN_UNDEF, STB_LOCAL, STB_WEAK};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// The global names the cached link's loose objects defined, as the
/// cache's name hashes: an object a patch placed by its record, any other
/// by the cache's. A member is extracted for a name nothing before it
/// defines, so none was for these; a changed object's new definition of
/// one, as rustc's moving a generic instance between codegen units makes,
/// extracts or drops no member. (A ripgrep edit's 45 such names made 306
/// rlib members' every symbol be read and their selection solved again,
/// 12 ms.)
fn loose_definitions(shelf: &Shelf<'_, '_, '_>) -> FxHashSet<u64> {
    let placed: FxHashMap<&str, &bald_elf_replace_state::Object> =
        (shelf.state.iter().flat_map(|s| &s.objects)).map(|o| (o.key.as_str(), o)).collect();
    // In a section: GNU ld extracts a member to define a common one.
    let defines = |m: &&bald_input_types::GsymMeta| m.flags & (1 << 20) != 0;
    let mut defined: FxHashSet<u64> = (shelf.loaded.index.iter())
        .filter_map(|(key, entry)| {
            let key = std::str::from_utf8(key).ok().filter(|key| key.ends_with(".o"))?;
            (!placed.contains_key(bald_elf_replace_old::stable(key).as_str())).then_some(entry)
        })
        .flat_map(|entry| entry.meta.iter().filter(defines).map(|m| m.c))
        .collect();
    let objects = placed.values().filter(|o| !o.key.ends_with(')'));
    let names =
        objects.flat_map(|o| o.names.iter().map(|n| n.name.as_slice()).chain(o.spare.iter().map(Vec::as_slice)));
    defined.extend(names.map(|name| bald_input_name::name_confirm(shelf.keys, name)));
    defined
}

/// Where the link's first input that is not an object read outright is
/// (an archive, library or `--start-lib` group's): an object before it
/// that asks for a name extracts the member that defines it under GNU ld's
/// rules as well as LLD's. Told by the relink of its command line
/// (`note_order`), 0 until then.
static FIRST_OTHER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Note the link's inputs, in order.
pub fn note_order(inputs: &[bald_args_common::Input<'_>]) {
    let object = |i: &bald_args_common::Input<'_>| {
        !i.lazy && matches!(&i.kind, bald_args_common::InputKind::File(p) if p.ends_with(".o"))
    };
    let first = inputs.iter().position(|i| !object(i)).unwrap_or(inputs.len());
    FIRST_OTHER.store(first, std::sync::atomic::Ordering::Relaxed);
}

/// The names this link's loose objects ask for strongly, as the cache's
/// name hashes: a changed object's from what it is now, an unchanged one's
/// from its record (a patch's, else the cache's).
fn still_requested(shelf: &Shelf<'_, '_, '_>, changed: &[Changed<'_>]) -> FxHashSet<u64> {
    let first = FIRST_OTHER.load(std::sync::atomic::Ordering::Relaxed);
    let ahead = |key: &str| shelf.order.get(key).is_some_and(|&at| at < first);
    let keys: FxHashSet<&str> = changed.iter().map(|c| c.key.as_str()).collect();
    let placed: FxHashMap<&str, &bald_elf_replace_state::Object> =
        (shelf.state.iter().flat_map(|s| &s.objects)).map(|o| (o.key.as_str(), o)).collect();
    let mut asked: FxHashSet<u64> = (shelf.loaded.index.iter())
        .filter_map(|(key, entry)| {
            let key = bald_elf_replace_old::stable(std::str::from_utf8(key).ok().filter(|key| key.ends_with(".o"))?);
            (!keys.contains(key.as_str()) && !placed.contains_key(key.as_str()) && ahead(&key)).then_some(entry)
        })
        .flat_map(|entry| entry.meta.iter().filter(|m| strong_reference(m)).map(|m| m.c))
        .collect();
    let unchanged = placed.values().filter(|o| !keys.contains(o.key.as_str()) && ahead(&o.key));
    let named = unchanged
        .flat_map(|o| crate::strong_requests(o))
        .chain(changed.iter().filter(|c| ahead(&c.key)).flat_map(|c| crate::requests(&c.object)));
    asked.extend(named.map(|name| bald_input_name::name_confirm(shelf.keys, name)));
    asked
}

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
    let (loose, still) = (std::cell::OnceCell::new(), std::cell::OnceCell::new());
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
            .map(Vec::as_slice)
            .chain(crate::requests(&c.object))
            .map(|name| bald_input_name::name_confirm(shelf.keys, name))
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
                if !had.contains(&hash) && !loose.get_or_init(|| loose_definitions(shelf)).contains(&hash) {
                    risky.insert(hash);
                }
            }
        }
        // What another object still asks for keeps extracting what it did,
        // from an object ahead of every archive as the dropped one was: one
        // on the command line before the first, or a codegen unit rustc
        // stopped making (none follows an archive, `bald_elf_replace_churn`).
        let first = FIRST_OTHER.load(std::sync::atomic::Ordering::Relaxed);
        let ahead = match shelf.order.get(&c.key) {
            Some(&at) => at < first,
            None => c.key.ends_with(".rcgu.o") && !c.key.ends_with(')'),
        };
        let asked = |hash: &u64| ahead && still.get_or_init(|| still_requested(shelf, changed)).contains(hash);
        if let Some(old) = placed {
            risky.extend(
                crate::strong_requests(old)
                    .map(|n| bald_input_name::name_confirm(shelf.keys, n))
                    .filter(|hash| !unchanged.contains(hash) && !asked(hash)),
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
            risky.extend(
                (entry.meta.iter()).filter(demand).filter(|m| !unchanged.contains(&m.c) && !asked(&m.c)).map(|m| m.c),
            );
        }
    }
    // A round that lays out more of the unchanged objects asks what the
    // one before did: the names at risk are the changed objects', and an
    // unchanged one is in the tables whether it is laid out again or not.
    // (The answer reads every member's names: 60 ms a round of DuckDB's.)
    // One laid out again whole, for data that moves, is what it was.
    let edited = changed.iter().filter(|c| c.old.present.is_none() && c.old.was.is_none());
    bald_elf_replace_old::archive_answer::check(
        shelf.loaded.generation,
        &risky,
        edited.map(|c| c.key.as_str()),
        || shelf.check_archive_demand(&risky, changed, tables, false),
    )?;
    let mut names = FxHashSet::default();
    for c in changed.iter().filter(|c| c.old.present.is_none()) {
        let mut uses = crate::requests(&c.object);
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
        for name in std::iter::once(first).chain(uses) {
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
    // So does any definition the image has from an archive: where a member
    // the link left out defines the name too, in an archive the link
    // comes to before the one it took (or first, as LLD takes it), a
    // reference from an object ahead of both has a full link take that
    // member. (The image kept the copy it had: a program of two archives
    // with other copies of the same members ran the wrong one.)
    let strong: FxHashSet<&[u8]> = globals.keys().map(Vec::as_slice).filter(|name| !weak.contains(name)).collect();
    // LLD takes every name from the first archive that has it, whoever
    // asks and when: the image's is that one already. (A Rust program's
    // libraries hold other copies of what its generic code instantiates.)
    if !shelf.context.lld() && !strong.is_empty() && unselected_defines(shelf, changed, &strong)? {
        return Err(
            "a new reference to a name an unselected archive member defines too needs command-line resolution".into()
        );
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
        let (_, data) = shelf.others.mapped(shelf.others.now(path));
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
