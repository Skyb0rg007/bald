//! Prove that a re-placing edit preserves the loader's import binding.
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::{Shelf, Tables};
use bald_elf_types::{SHN_UNDEF, STB_LOCAL, STB_WEAK};
use rustc_hash::FxHashSet;
use std::cell::OnceCell;
pub mod kept;
pub mod named;
#[cfg(test)]
mod tests;
/// Undefined weak names resolved to zero may have no output symbol at all.
/// Only genuinely new definitions need this unchanged-input proof.
pub fn added<'s>(
    names: &FxHashSet<Vec<u8>>,
    changed: &[Changed<'_>],
    shelf: &'s Shelf<'_, '_, '_>,
    tables: &OnceCell<Tables<'s>>,
) -> Result<(), String> {
    if names.is_empty() || !named::may_reference(shelf, names) {
        return Ok(());
    }
    let skip = changed.iter().map(|c| c.object.identity).collect();
    let narrowed = OnceCell::new();
    let used = (shelf.asked(tables, &narrowed, names))
        .live_references(names, &skip, (shelf, None))
        .ok_or("cannot prove new bindings")?;
    if let Some(name) = used.iter().next() {
        return Err(format!("{} was unresolved in unchanged code", String::from_utf8_lossy(name)));
    }
    Ok(())
}
/// Each versioned import's name as an object may spell a reference to
/// it: `name@VERSION`.
fn versioned(image: &Image<'_>) -> rustc_hash::FxHashMap<Vec<u8>, Vec<u8>> {
    let names: FxHashSet<&[u8]> = image.import_names();
    let spelled = |(name, import): (Vec<u8>, bald_elf_replace_image::Import)| {
        let version = image.import_version(import.index).ok().flatten()?;
        let spelled = [name.as_slice(), b"@", version].concat();
        Some((name, spelled))
    };
    image.imports(&names).into_iter().filter_map(spelled).collect()
}

/// `names` with the versioned spellings of those that have one.
fn with_spellings(
    names: &FxHashSet<Vec<u8>>,
    versioned: &rustc_hash::FxHashMap<Vec<u8>, Vec<u8>>,
) -> FxHashSet<Vec<u8>> {
    names.iter().chain(names.iter().filter_map(|name| versioned.get(name))).cloned().collect()
}

/// The exact input spellings of strong global undefined references.
fn strong_names<'a>(object: &'a bald_elf_replace_object::Object<'_>) -> impl Iterator<Item = &'a [u8]> {
    object
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.shndx == u32::from(SHN_UNDEF) && s.binding() != STB_LOCAL && s.binding() != STB_WEAK)
        .map(|(i, _)| object.symbol_name(i))
}

fn strong_reference(names: &FxHashSet<&[u8]>, name: &[u8], spelled: Option<&[u8]>) -> bool {
    names.contains(name) || spelled.is_some_and(|spelled| names.contains(spelled))
}

/// Whether an address is in a range the patch replaces of `changed`. Each
/// range ends where the farthest of those that start no later does: an
/// image's bindings are many, and so are an edit's sections.
fn owned(changed: &[Changed<'_>]) -> impl Fn(u64) -> bool {
    let ranges = changed.iter().flat_map(|c| c.old.replaced());
    let mut taken: Vec<(u64, u64)> = ranges.map(|&(start, size, _)| (start, start + size.max(1))).collect();
    taken.sort_unstable();
    taken.iter_mut().fold(0, |reach, range| {
        range.1 = range.1.max(reach);
        range.1
    });
    move |at| taken[..taken.partition_point(|&(start, _)| start <= at)].last().is_some_and(|&(_, end)| at < end)
}

/// Returns the imports among `removable` (those earlier patches added,
/// which a patch can take out again) that nothing refers to any more.
pub fn prove<'s>(
    image: &Image<'_>,
    changed: &[Changed<'_>],
    shelf: &'s Shelf<'_, '_, '_>,
    tables: &OnceCell<Tables<'s>>,
    undefined: &FxHashSet<Vec<u8>>,
    removable: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, String> {
    // A surviving strong changed reference proves the binding without scanning inputs.
    let strong: FxHashSet<&[u8]> = changed.iter().flat_map(|c| strong_names(&c.object)).collect();
    // An object may name an import with its version (`.symver f,f@V2`):
    // a reference by that spelling is one to the import.
    let versioned = versioned(image);
    let spelled = |name: &[u8]| versioned.get(name).map(Vec::as_slice);
    // By a changed object the patch lays out whole.
    let before = named::named_before(shelf, changed.iter().filter(|c| c.old.present.is_none()).map(|c| c.key.as_str()));
    let named = |name: &[u8]| before(name) || spelled(name).is_some_and(&before);
    let names =
        |name: &[u8]| undefined.contains(name) || spelled(name).is_some_and(|spelled| undefined.contains(spelled));
    let affected: FxHashSet<&[u8]> =
        image.import_names().into_iter().filter(|name| named(name) || names(name)).collect();
    let imports = image.imports(&affected);
    if imports.iter().any(|(name, import)| import.weak && strong_reference(&strong, name, spelled(name))) {
        return Err("an import gained a strong reference".into());
    }
    let mut weakened: Vec<Vec<u8>> = Vec::new();
    let candidates: FxHashSet<Vec<u8>> = imports
        .iter()
        .filter(|(name, import)| !import.weak && !strong_reference(&strong, name, spelled(name)))
        .map(|(name, _)| name.clone())
        .collect();
    if !candidates.is_empty() {
        let skip = changed.iter().map(|c| c.object.identity).collect();
        let (asked, narrowed) = (with_spellings(&candidates, &versioned), OnceCell::new());
        let remaining = (shelf.asked(tables, &narrowed, &asked))
            .reference_strength(&asked, &skip, true)
            .ok_or("cannot prove import reference strength")?;
        let remains = |name: &Vec<u8>| {
            remaining.contains(name) || spelled(name).is_some_and(|spelled| remaining.contains(spelled))
        };
        // One a patch can take out goes if no reference is left at all,
        // which the next proof finds.
        weakened.extend(candidates.into_iter().filter(|name| !remains(name)));
        if weakened.iter().any(|name| !removable.contains(name)) {
            return Err("an import lost its last strong reference".into());
        }
    }
    let mut unimported = Vec::new();
    // A shared library binds its own exports as it does imports: the
    // last reference to one takes its slot with it.
    // A binding in a changed object's own slots goes with them.
    let own = owned(changed);
    let bound = image.bound_exports(&own);
    // One of them the objects define is referred to where a relocation
    // of theirs names it.
    let mut referred: FxHashSet<&[u8]> = FxHashSet::default();
    for c in changed.iter().filter(|_| !bound.is_empty()) {
        for section in 0..c.object.elf.sections.len() {
            referred.extend(c.object.relocations_of(section).iter().map(|r| c.object.symbol_name(r.sym as usize)));
        }
    }
    let possibly_lost: FxHashSet<Vec<u8>> = image
        .import_names()
        .into_iter()
        .chain(bound)
        // (What the objects named before is asked first: of a library's
        // tens of thousands of bindings, few are any of theirs.)
        .filter(|name| named(name))
        .filter(|name| {
            // An export the objects no longer define goes, bindings and all.
            let defines = |c: &Changed<'_>| {
                let defined =
                    |(i, s): (usize, &bald_elf_replace_elf::Symbol)| s.in_section() && c.object.symbol_name(i) == *name;
                c.object.symbols.iter().enumerate().any(defined)
            };
            let went = changed.iter().any(|c| c.old.globals.contains_key(*name)) && !changed.iter().any(defines);
            !went && !referred.contains(*name) && !names(name)
        })
        .map(<[u8]>::to_vec)
        .collect();
    if !possibly_lost.is_empty() {
        let skip = changed.iter().map(|c| c.object.identity).collect();
        let (asked, narrowed) = (with_spellings(&possibly_lost, &versioned), OnceCell::new());
        let tables = shelf.asked(tables, &narrowed, &asked);
        let used = tables.references(&asked, &skip).ok_or("cannot prove existing import references")?;
        let uses = |name: &Vec<u8>| used.contains(name) || spelled(name).is_some_and(|spelled| used.contains(spelled));
        // One that no object leaves undefined may be referred to by the
        // objects that define it, as a full link found.
        let defined = |name: &Vec<u8>| {
            let users = tables.users(&std::iter::once(name.clone()).collect()).unwrap_or_default();
            let unchanged: Vec<_> =
                users.into_iter().filter(|(_, data)| !skip.contains(&(data.as_ptr() as usize))).collect();
            bald_elf_replace_drops::refers(shelf, &unchanged, name)
        };
        let lost = possibly_lost.into_iter().filter(|name| !uses(name) && !defined(name));
        let (taken, kept): (Vec<_>, Vec<_>) = lost.partition(|name| removable.contains(name));
        if let Some(name) = kept.first() {
            return Err(format!("{} loses its last import reference", String::from_utf8_lossy(name)));
        }
        unimported = taken;
    }
    // A weak reference that remains would bind the import weakly.
    if weakened.iter().any(|name| !unimported.contains(name)) {
        return Err("an import lost its last strong reference".into());
    }
    Ok(unimported)
}

/// The non-default undefined references an edit adds (by name) and drops
/// (by the cache's name hashes), each with its visibility.
#[derive(Default)]
pub struct Visibility {
    added: Vec<(Vec<u8>, u8)>,
    dropped: Vec<(u64, u64, u32, u8)>,
    /// The names an object no longer mentions, by the cache's hashes, and
    /// those it defines at default visibility. The cache does not say what
    /// visibility its old definition of a name had, and every object's view
    /// of a name constrains the visibility a full link gives it.
    gone: Vec<(u64, u64, u32)>,
    plain: FxHashSet<Vec<u8>>,
    /// The names an object defined hidden or internal, by the cache's
    /// hashes, that it no longer views so.
    lost: Vec<(u64, u64, u32)>,
}

/// How `object`'s non-default undefined references differ from the ones the
/// cache records for `key`.
pub fn visibility(
    loaded: &bald_input_cache_format::Loaded<'_>,
    key: &str,
    object: &bald_elf_replace_object::Object<'_>,
    keys: &bald_input_name::NameHashKeys,
    changes: &mut Visibility,
) {
    let entry = bald_elf_replace_old::recorded(loaded, key);
    let mask = bald_input_types::GsymMeta::REFERENCE_VISIBILITY;
    let mut old: FxHashSet<_> = entry
        .into_iter()
        .flat_map(|entry| entry.meta)
        .filter(|m| m.flags & mask != 0)
        .map(|m| (m.h, m.c, m.len, ((m.flags & mask) >> 9) as u8))
        .collect();
    let mut gone: FxHashSet<_> = entry.into_iter().flat_map(|entry| entry.meta).map(|m| (m.h, m.c, m.len)).collect();
    let defined = bald_input_types::GsymMeta::DEFINITION_VISIBILITY;
    let mut guarded: FxHashSet<_> = (entry.into_iter().flat_map(|entry| entry.meta))
        .filter(|m| (m.flags & defined) >> 17 == 3)
        .map(|m| (m.h, m.c, m.len))
        .collect();
    let mut lost: FxHashSet<_> = (entry.into_iter().flat_map(|entry| entry.meta))
        .filter(|m| matches!((m.flags & defined) >> 17, 1 | 2))
        .map(|m| (m.h, m.c, m.len))
        .collect();
    for (i, symbol) in object.symbols.iter().enumerate() {
        if symbol.binding() != STB_LOCAL {
            let name = object.symbol_name(i);
            let hashes =
                (bald_input_name::name_bytes_hash(name), bald_input_name::name_confirm(keys, name), name.len() as u32);
            gone.remove(&hashes);
            if matches!(symbol.visibility(), 1 | 2) {
                lost.remove(&hashes);
            }
            if symbol.visibility() == 3 {
                guarded.remove(&hashes);
            }
            if symbol.shndx != 0 && symbol.visibility() == 0 {
                changes.plain.insert(name.to_vec());
            }
        }
        if symbol.binding() == STB_LOCAL || symbol.shndx != 0 || symbol.visibility() == 0 {
            continue;
        }
        let name = object.symbol_name(i);
        let hashes = (
            bald_input_name::name_bytes_hash(name),
            bald_input_name::name_confirm(keys, name),
            name.len() as u32,
            symbol.visibility(),
        );
        if !old.remove(&hashes) {
            changes.added.push((name.to_vec(), symbol.visibility()));
        }
    }
    changes.dropped.extend(old);
    // A protected definition it no longer has is a view that went, though
    // it may name the symbol still.
    changes.gone.extend(gone.union(&guarded).copied());
    changes.lost.extend(lost);
}

impl Visibility {
    /// Prove a full link would give every name these references constrain
    /// the visibility the image records for it, and export nothing more.
    ///
    /// A reference that comes changes nothing where the image already holds
    /// its definition at that visibility, as rustc's hidden items are; the
    /// names it lacks are returned for [`defined`]. One
    /// that goes may leave its name default again: that shows only in
    /// `.symtab`, unless the link would then export the name (`exported`) or
    /// a shared library uses it.
    pub fn prove(
        &self,
        image: &Image<'_>,
        shelf: &Shelf<'_, '_, '_>,
        keys: &bald_input_name::NameHashKeys,
        exported: &dyn Fn(&[u8]) -> bool,
        lld: bool,
    ) -> Result<Vec<(Vec<u8>, u8)>, String> {
        let refused = || "a dropped undefined visibility needs a full link".to_string();
        // A protected name the image exports is exported protected by the
        // strictest view of it. Where a changed object drops its view, or
        // defines the name default, a full link may export it default: the
        // loader sees which.
        if let Some(table) = image.dynsym.filter(|_| !self.gone.is_empty() || !self.plain.is_empty()) {
            for symbol in image.elf.symbols(table).ok_or("the image's .dynsym is malformed")? {
                let Some(name) = image.elf.symbol_name(table, symbol).filter(|_| symbol.visibility() != 0) else {
                    continue;
                };
                let hashes = (
                    bald_input_name::name_bytes_hash(name),
                    bald_input_name::name_confirm(keys, name),
                    name.len() as u32,
                );
                if symbol.shndx != 0 && (self.plain.contains(name) || self.gone.contains(&hashes)) {
                    return Err("a changed view of a protected export needs a full link".into());
                }
            }
        }
        let names: FxHashSet<&[u8]> = self.added.iter().map(|(name, _)| name.as_slice()).collect();
        let held = image.globals(&names);
        // A name the image lacks waits for `defined`: a changed object may
        // newly define it, as rustc gives a new generic instance to another
        // codegen unit, or an unchanged one in a section the image dropped.
        let mut pending = Vec::new();
        for (name, visibility) in &self.added {
            match held.get(name) {
                Some(symbol) if symbol.is_some_and(|s| s.visibility() == *visibility) => {}
                // A GNU link wrote it local and cleared its visibility: one
                // more view that hides it changes nothing.
                Some(Some(s)) if !lld && s.binding() == STB_LOCAL && s.visibility() == 0 => {}
                Some(_) => return Err(unproved(name)),
                None => pending.push((name.clone(), *visibility)),
            }
        }
        if self.dropped.is_empty() {
            return Ok(pending);
        }
        let lengths: FxHashSet<u32> = self.dropped.iter().map(|&(_, _, len, _)| len).collect();
        let mut wanted: FxHashSet<_> = self.dropped.iter().copied().collect();
        let mut freed = FxHashSet::default();
        for &(name, symbol) in image.named_globals() {
            if symbol.visibility() == 0 || !lengths.contains(&(name.len() as u32)) {
                continue;
            }
            let hashes = (
                bald_input_name::name_bytes_hash(name),
                bald_input_name::name_confirm(keys, name),
                name.len() as u32,
                symbol.visibility(),
            );
            if wanted.remove(&hashes) {
                if exported(name) {
                    return Err(refused());
                }
                freed.insert(name.to_vec());
            }
        }
        // A name the image does not hold at that visibility was undefined,
        // or is one a GNU link wrote local with its visibility cleared:
        // `kept` asks the other objects whether they hide it still.
        wanted.retain(|&(_, _, _, visibility)| !matches!(visibility, 1 | 2));
        let dsos = shelf.others.dsos(&freed)?;
        if !wanted.is_empty() || !dsos.undefined.is_empty() || !dsos.defined.is_empty() {
            return Err(refused());
        }
        Ok(pending)
    }
}

impl Visibility {
    /// Drop from `referred` the names another view hides still: a changed
    /// object that names one hidden now, or another input whose record
    /// has it hidden, as a definition or a reference. A name has the
    /// strictest of its views, so the hidden view that went changes
    /// nothing: rustc's items are all hidden where they are defined.
    fn hidden_still(
        &self,
        referred: &mut FxHashSet<(u64, u64, u32)>,
        keys: &bald_input_name::NameHashKeys,
        changed: &[Changed<'_>],
        shelf: &Shelf<'_, '_, '_>,
    ) {
        if referred.is_empty() {
            return;
        }
        // Only a hidden view stands in for a hidden one.
        let internal: FxHashSet<_> =
            (self.dropped.iter().filter(|d| d.3 == 1)).map(|&(h, c, len, _)| (h, c, len)).collect();
        let mut hidden: FxHashSet<(u64, u64, u32)> = FxHashSet::default();
        for c in changed {
            for (i, symbol) in c.object.symbols.iter().enumerate() {
                if symbol.binding() != STB_LOCAL && symbol.visibility() == 2 {
                    let name = c.object.symbol_name(i);
                    hidden.insert((
                        bald_input_name::name_bytes_hash(name),
                        bald_input_name::name_confirm(keys, name),
                        name.len() as u32,
                    ));
                }
            }
        }
        let edited: FxHashSet<&str> = changed.iter().map(|c| c.key.as_str()).collect();
        let placed: FxHashSet<&str> = (shelf.state.iter().flat_map(|s| &s.objects)).map(|o| o.key.as_str()).collect();
        // The record of an object a patch has placed is of what it was.
        let current = |key: &[u8]| {
            std::str::from_utf8(key).is_ok_and(|key| {
                let key = bald_elf_replace_old::stable(key);
                !edited.contains(key.as_str()) && !placed.contains(key.as_str())
            })
        };
        // What a placed object defines now, and how, is in the patches' record.
        let lengths: FxHashSet<u32> = referred.iter().map(|&(_, _, length)| length).collect();
        for object in shelf.state.iter().flat_map(|s| &s.objects).filter(|o| !edited.contains(o.key.as_str())) {
            let names = object.names.iter().filter(|n| n.visibility == 2 && lengths.contains(&(n.name.len() as u32)));
            hidden.extend(names.map(|n| {
                (
                    bald_input_name::name_bytes_hash(&n.name),
                    bald_input_name::name_confirm(keys, &n.name),
                    n.name.len() as u32,
                )
            }));
        }
        let (defined, referenced) =
            (bald_input_types::GsymMeta::DEFINITION_VISIBILITY, bald_input_types::GsymMeta::REFERENCE_VISIBILITY);
        let hides = |m: &bald_input_types::GsymMeta| (m.flags & defined) >> 17 == 2 || (m.flags & referenced) >> 9 == 2;
        for (_, entry) in shelf.loaded.index.iter().filter(|(key, _)| current(key)) {
            hidden.extend(
                entry.meta.iter().filter(|m| hides(m)).map(|m| (m.h, m.c, m.len)).filter(|h| referred.contains(h)),
            );
        }
        referred.retain(|hash| internal.contains(hash) || !hidden.contains(hash));
    }
}

/// Whether a changed object as it is now, another input of the link, an
/// object a patch has placed or a linker script names one of the names
/// with these hashes. A yes can be a collision; a no is certain.
///
/// In a link that exports no definition (`exports` is false), an input
/// that only defines the name, in a section of its own (bit 20 of its
/// record), does not count: nothing refers to that section, the image
/// does not have it, and a full link collects it again whatever the name's
/// visibility is.
fn named_still(
    hashes: &FxHashSet<(u64, u64, u32)>,
    keys: &bald_input_name::NameHashKeys,
    changed: &[Changed<'_>],
    shelf: &Shelf<'_, '_, '_>,
    (image, exports): (&Image<'_>, bool),
) -> Result<bool, String> {
    let wanted = |name: &[u8]| {
        hashes.contains(&(
            bald_input_name::name_bytes_hash(name),
            bald_input_name::name_confirm(keys, name),
            name.len() as u32,
        ))
    };
    let now = changed.iter().any(|c| {
        let global = |(i, symbol): (usize, &bald_elf_replace_elf::Symbol)| {
            symbol.binding() != STB_LOCAL && wanted(c.object.symbol_name(i))
        };
        c.object.symbols.iter().enumerate().any(global)
    });
    let edited: FxHashSet<&str> = changed.iter().map(|c| c.key.as_str()).collect();
    let other = |key: &[u8]| {
        std::str::from_utf8(key).is_ok_and(|key| !edited.contains(bald_elf_replace_old::stable(key).as_str()))
    };
    let counts = |m: &bald_input_types::GsymMeta| exports || m.flags & 1 << 20 == 0;
    let recorded = (shelf.loaded.index.iter())
        .any(|(key, entry)| other(key) && entry.meta.iter().any(|m| counts(m) && hashes.contains(&(m.h, m.c, m.len))));
    let placed = (shelf.state.iter().flat_map(|state| &state.objects))
        .filter(|object| !edited.contains(object.key.as_str()))
        .any(|object| {
            object.undefined.iter().chain(object.names.iter().map(|name| &name.name)).any(|name| wanted(name))
        });
    // Its class and byte order, and its machine.
    let kind = |data: &[u8]| Some((data.get(4..6)?.to_vec(), data.get(18..20)?.to_vec()));
    if now || recorded || placed || shelf.others.script_names()?.iter().any(|name| wanted(name)) {
        return Ok(true);
    }
    // A shared library that names it would bind to the definition, or have
    // the link export it. One whose names cannot be read may. A library of
    // another machine is one the link's search passed over.
    for (_, data) in shelf.others.all()? {
        let library = data.filter(|data| {
            data.starts_with(b"\x7fELF") && data.get(16..18) == Some(&[3, 0]) && kind(data) == kind(image.elf.data)
        });
        let Some(data) = library else {
            continue;
        };
        let names = bald_elf_replace_elf::Elf::parse(data).and_then(|elf| {
            let table = elf.find(b".dynsym")?;
            Some(elf.symbols(table)?.into_iter().any(|symbol| elf.symbol_name(table, symbol).is_none_or(wanted)))
        });
        if names.unwrap_or(true) {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Visibility {
    /// A name a changed object defined hidden, and hides no longer, is
    /// what the image has it only while another object's view hides it
    /// still: a full link gives a name the strictest of its views.
    pub fn kept<'s>(
        &self,
        image: &Image<'_>,
        keys: &bald_input_name::NameHashKeys,
        changed: &[Changed<'_>],
        shelf: &'s Shelf<'_, '_, '_>,
        tables: &OnceCell<Tables<'s>>,
        exports: bool,
    ) -> Result<(), String> {
        // A hidden reference that went counts too, unless the image shows
        // the name's visibility and `prove` has dealt with it.
        let mut referred: FxHashSet<(u64, u64, u32)> =
            self.dropped.iter().filter(|d| matches!(d.3, 1 | 2)).map(|&(h, c, len, _)| (h, c, len)).collect();
        let Some(table) = image.symtab.filter(|_| !self.lost.is_empty() || !referred.is_empty()) else {
            return Ok(());
        };
        let hashes = |name: &[u8]| {
            (bald_input_name::name_bytes_hash(name), bald_input_name::name_confirm(keys, name), name.len() as u32)
        };
        let lengths: FxHashSet<usize> = self.lost.iter().chain(&referred).map(|&(_, _, len)| len as usize).collect();
        for &(name, symbol) in image.named_globals() {
            if symbol.visibility() != 0 && lengths.contains(&name.len()) {
                referred.remove(&hashes(name));
            }
        }
        let wanted: FxHashSet<_> = self.lost.iter().chain(&referred).copied().collect();
        let mut names: FxHashSet<Vec<u8>> = FxHashSet::default();
        // The names a reference hid: each must be hidden still.
        let mut needed: FxHashSet<Vec<u8>> = FxHashSet::default();
        for symbol in image.symbols().ok_or("the image symbols are unreadable")? {
            let name = image.elf.symbol_name(table, *symbol).unwrap_or_default();
            if symbol.shndx != u32::from(SHN_UNDEF) && lengths.contains(&name.len()) && wanted.contains(&hashes(name)) {
                names.insert(name.to_vec());
                if referred.remove(&hashes(name)) {
                    needed.insert(name.to_vec());
                }
            }
        }
        // A name the image does not define was undefined, or defined in a
        // section the link dropped. The view of it that goes changes
        // nothing while nothing names it still: what does would bind as
        // it is seen without the view.
        self.hidden_still(&mut referred, keys, changed, shelf);
        if !referred.is_empty() && named_still(&referred, keys, changed, shelf, (image, exports))? {
            return Err("a dropped undefined visibility needs a full link".into());
        }
        for c in changed {
            for (i, symbol) in c.object.symbols.iter().enumerate() {
                if symbol.binding() != STB_LOCAL && matches!(symbol.visibility(), 1 | 2) {
                    names.remove(c.object.symbol_name(i));
                }
            }
        }
        if names.is_empty() {
            return Ok(());
        }
        let skip = changed.iter().map(|c| c.object.identity).collect();
        let narrowed = OnceCell::new();
        let views = shelf.asked(tables, &narrowed, &names).views(&names, &skip);
        let views = views.ok_or("cannot prove what a dropped hidden definition leaves")?;
        // A name only a reference hid, which no other object names, is a
        // `static` of that name: the reference was to nothing.
        let unseen = needed.iter().find(|name| names.contains(*name) && !views.contains_key(*name));
        // A definition a changed object has still, hidden by nothing now,
        // is a global again: exported where the link exports.
        let defines = |name: &Vec<u8>| {
            changed.iter().any(|c| {
                let defined = |(i, s): (usize, &bald_elf_replace_elf::Symbol)| {
                    s.in_section() && s.binding() != STB_LOCAL && c.object.symbol_name(i) == name.as_slice()
                };
                c.object.symbols.iter().enumerate().any(defined)
            })
        };
        let unhidden = names.iter().find(|name| !views.contains_key(*name) && defines(name));
        // Nor is one that leaves the image: a changed object defined it,
        // none does now, and nothing else names it (an instance of a
        // generic an edit used, and the edit after did not).
        let leaves = |name: &&Vec<u8>| {
            !views.contains_key(*name) && !defines(name) && changed.iter().any(|c| c.old.globals.contains_key(*name))
        };
        let unseen = unseen.filter(|name| !leaves(name)).or(unhidden);
        match views.iter().find(|(_, hidden)| !**hidden).map(|(name, _)| name).or(unseen) {
            Some(name) => Err(format!("{} loses the view that hid it", String::from_utf8_lossy(name))),
            None => Ok(()),
        }
    }
}

fn unproved(name: &[u8]) -> String {
    format!("undefined visibility of {} needs a full link", String::from_utf8_lossy(name))
}

/// Settle what [`Visibility::prove`] left: each name must be one an object
/// the patch lays out defines at that visibility.
pub fn defined(pending: &[(Vec<u8>, u8)], changed: &[Changed<'_>]) -> Result<(), String> {
    let mut wanted: rustc_hash::FxHashMap<&[u8], u8> = pending.iter().map(|(name, v)| (name.as_slice(), *v)).collect();
    for c in changed {
        if wanted.is_empty() {
            break;
        }
        for (i, symbol) in c.object.symbols.iter().enumerate() {
            if symbol.binding() != STB_LOCAL
                && symbol.in_section()
                && wanted.get(c.object.symbol_name(i)).is_some_and(|&v| v == symbol.visibility())
            {
                wanted.remove(c.object.symbol_name(i));
            }
        }
    }
    wanted.keys().next().map_or(Ok(()), |name| Err(unproved(name)))
}
