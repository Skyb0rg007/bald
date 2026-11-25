//! Exports that follow what is loaded through the GOT: GNU's RISC-V links
//! export, from a dynamic image, each definition some live code loads so.
use bald_elf_replace::Changed;
use bald_elf_replace_image::Image;
use bald_elf_replace_inputs::{Shelf, Tables};
use bald_elf_replace_object::Object;
use bald_elf_replace_old::{from_cache, stable};
use bald_elf_replace_state::State;
use bald_elf_types::{ET_REL, STB_LOCAL};
use bald_input_cache_format::Loaded;
use rustc_hash::FxHashSet;

/// Whether the image's export of `name` stands whatever the changed
/// objects load now: none of them named it when it was last laid out, or
/// a shared library uses or defines it, or an unchanged object loads it
/// through the GOT from a section the image has. False where none does,
/// and an error where that is not told: an object a patch laid out in
/// part loads it from a section the patch kept no word of.
/// What [`stands`] reads once for a patch, however many names it asks of:
/// a RISC-V edit of ripgrep asked of 158, each of which read every shared
/// library and the objects that name it again (69 ms).
#[derive(Default)]
pub struct Memo {
    /// What the shared libraries say of every name the image exports.
    dsos: std::cell::OnceCell<bald_elf_replace_dso::Facts>,
    /// The global names each unchanged object loads through the GOT from a
    /// section the image has, by its key.
    loads: std::cell::RefCell<rustc_hash::FxHashMap<String, FxHashSet<Vec<u8>>>>,
}

pub fn stands<'a>(
    loaded: &Loaded<'_>,
    image: &Image<'_>,
    state: Option<&State>,
    changed: &[Changed<'_>],
    (shelf, tables): (&'a Shelf<'_, '_, '_>, &std::cell::OnceCell<Tables<'a>>),
    (name, collects, memo): (&[u8], bool, &Memo),
) -> Result<bool, String> {
    let hash = bald_input_name::name_bytes_hash(name);
    let placed = |key: &str| state.and_then(|state| state.objects.iter().find(|object| object.key == key));
    // An object neither a patch nor the cache has a record of may have
    // named anything.
    let named = |c: &Changed<'_>| {
        let recorded = |entry: &bald_input_cache_format::EntryView<'_>| {
            entry.meta.iter().any(|meta| meta.len as usize == name.len() && meta.h == hash)
        };
        c.old.globals.contains_key(name)
            || match placed(&c.key) {
                Some(record) => record.undefined.iter().any(|old| old == name),
                None => loaded.index.get(c.key.as_bytes()).is_none_or(recorded),
            }
    };
    if !changed.iter().filter(|c| c.old.present.is_none()).any(named) {
        return Ok(true);
    }
    let wanted: FxHashSet<Vec<u8>> = [name.to_vec()].into_iter().collect();
    let dsos = match memo.dsos.get() {
        Some(dsos) => dsos,
        None => {
            let exported = image.dynsym.and_then(|table| Some((table, image.elf.symbols(table)?)));
            let names = exported.into_iter().flat_map(|(table, symbols)| {
                symbols.into_iter().filter_map(move |s| Some(image.elf.symbol_name(table, s)?.to_vec()))
            });
            let names: FxHashSet<Vec<u8>> = names.chain([name.to_vec()]).collect();
            let _ = memo.dsos.set(shelf.others.dsos(&names)?);
            memo.dsos.get().ok_or("the shared libraries are not told")?
        }
    };
    if dsos.undefined.contains(name) || overrides(image, dsos.definers.get(name)) {
        return Ok(true);
    }
    let machine = image.machine.ok_or("the image's machine is not re-placed")?;
    let narrowed = std::cell::OnceCell::new();
    let tables = shelf.asked(tables, &narrowed, &wanted);
    let users = tables.users(&wanted).ok_or("an input that may load an exported name is unreadable")?;
    for (recorded, data) in users {
        let key = stable(&recorded);
        // Which sections of an object a patch placed are live is not kept:
        // all of them, where the patch laid the object out whole, as it
        // is still, in a link that collects none.
        let whole = |record: &bald_elf_replace_state::Object| {
            !collects && record.present.is_none() && record.hash == bald_input_fingerprint::probe_hash(data)
        };
        // One a patch laid out in part, which loads it from any section,
        // may load it from one the image has; one it only added sections
        // to tells which it has.
        let added = placed(&key).and_then(|record| record.present.as_ref());
        let unsure = added.is_none() && placed(&key).is_some_and(|record| !whole(record));
        let loads = |names: &FxHashSet<Vec<u8>>| match names.contains(name) {
            true if unsure => Err(format!("an object a patch laid out may load {}", String::from_utf8_lossy(name))),
            loads => Ok(loads),
        };
        if changed.iter().any(|c| c.key == key) || data.get(16..18) != Some(&ET_REL.to_le_bytes()[..]) {
            continue;
        }
        if let Some(names) = memo.loads.borrow().get(&key) {
            if loads(names)? {
                return Ok(true);
            }
            continue;
        }
        let object = Object::parse(data)?;
        let present: rustc_hash::FxHashMap<usize, u64> = match placed(&key) {
            Some(_) if let Some(added) = added => added.iter().map(|&(index, at)| (index as usize, at)).collect(),
            Some(_) => (0..object.elf.sections.len()).filter(|&i| object.allocated(i)).map(|i| (i, 0)).collect(),
            None => from_cache(loaded, image, state, &recorded, Some(&object), data)?.present.unwrap_or_default(),
        };
        let global = |symbol: &bald_elf_replace_elf::Symbol| symbol.binding() != STB_LOCAL;
        let names: FxHashSet<Vec<u8>> = (present.keys())
            .flat_map(|&section| object.relocations_of(section))
            .filter(|rela| machine.exports_loaded(rela.kind))
            .filter(|rela| object.symbols.get(rela.sym as usize).is_some_and(global))
            .map(|rela| object.symbol_name(rela.sym as usize).to_vec())
            .collect();
        let found = loads(&names);
        memo.loads.borrow_mut().insert(key, names);
        if found? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a library the image loads defines the name, at its default
/// version: GNU ld exports each definition that overrides such a one,
/// whatever loads it. The libraries the image loads stay as they are.
fn overrides(image: &Image<'_>, definers: Option<&Vec<(Vec<u8>, u8)>>) -> bool {
    let (Some(definers), Some(dynamic)) = (definers, image.dynamic.as_ref()) else {
        return false;
    };
    let Some(names) = image.elf.find(b".dynstr").and_then(|index| image.elf.bytes(index)) else {
        return false;
    };
    let needed = (dynamic.entries.iter())
        .filter(|(_, entry)| entry.tag == bald_elf_types::DT_NEEDED as u64)
        .filter_map(|(_, entry)| bald_elf_replace_elf::string(names, u32::try_from(entry.value).ok()?));
    needed.into_iter().any(|library| definers.iter().any(|(defines, _)| defines.as_slice() == library))
}

fn section<'d>(elf: &bald_elf_replace_elf::Elf<'d>) -> Option<&'d [u8]> {
    elf.find(b".riscv.attributes").and_then(|index| elf.bytes(index))
}

/// Fail unless the image's `.riscv.attributes` are what a full link of its
/// inputs as they are now merges. Each changed object's alone giving the
/// image's shows it: merged with anything the image's came of, they are
/// the image's still. Otherwise every object the link has is read, and
/// theirs merged as the link merges them.
pub fn attributes<'a>(
    image: &Image<'_>,
    changed: &[Changed<'_>],
    (shelf, tables): (&'a Shelf<'_, '_, '_>, &std::cell::OnceCell<Tables<'a>>),
    lld: bool,
) -> Result<(), String> {
    let has = section(&image.elf);
    let merged = |inputs: &[&[u8]]| bald_layout_bin_attrs::riscv_attributes_of(inputs.iter().copied(), lld).ok();
    if changed.iter().all(|c| section(&c.object.elf).is_some_and(|bytes| merged(&[bytes]).as_deref() == has)) {
        return Ok(());
    }
    let tables = tables.get_or_init(|| shelf.tables());
    let none = FxHashSet::default();
    tables.users(&none).ok_or("an input whose RISC-V attributes a full link merges is unreadable")?;
    let held: FxHashSet<&str> = changed.iter().map(|c| c.key.as_str()).collect();
    let mut all: Vec<&[u8]> = Vec::new();
    for (_, data) in tables.recorded(&|key| !held.contains(stable(key).as_str())) {
        let object = bald_elf_replace_elf::Elf::parse(data).filter(|elf| elf.header.kind == ET_REL);
        all.extend(object.as_ref().and_then(section));
    }
    all.extend(changed.iter().filter_map(|c| section(&c.object.elf)));
    if all.is_empty() && has.is_none() || merged(&all).as_deref() == has.filter(|_| !all.is_empty()) {
        return Ok(());
    }
    Err("the changed objects' RISC-V attributes change the image's, which a full link merges".into())
}
