//! Which objects of a relink's changed inputs changed, and where each is in
//! the image now: as the last re-placing patch left it, or as the full link
//! placed it.

pub mod archive_answer;
use bald_elf_archive_patch::{archive_blob, member_unchanged, regular_members};
use bald_elf_archive_units::AllRecordedKeys;
use bald_elf_replace_elf::{SYMBOL_SIZE, Symbol, span, string, symbol_tables};
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Old, Pinned};
use bald_elf_replace_state::State;
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHT_NOBITS, STT_FUNC, STT_SECTION, STT_TLS};
use bald_fast_relink_plan::{ChangedInput, ForeignChanges};
use bald_input_cache_format::Loaded;
use bald_input_cache_patch::PatchCandidate;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// The changed objects, and the members found unchanged with their hashes.
pub type Found<'a> = (Vec<Input<'a>>, Vec<(String, u64)>);

/// A changed object of a changed input.
pub struct Input<'a> {
    /// Its key in the state: the cache key, codegen unit sessions dropped.
    pub key: String,
    pub hash: u64,
    pub data: &'a [u8],
    pub old: Old,
}

pub fn stable(key: &str) -> String {
    match key.strip_suffix(')').and_then(|head| head.split_once('(')) {
        Some((archive, member)) => {
            format!("{}({})", bald_input_name::stable_input_name(archive), bald_rustc_unit_name::unit_name(member))
        }
        None => bald_input_name::stable_input_name(key).into_owned(),
    }
}

/// The cache's record of the object `key` names: a cache key, or its
/// stable form, which rustc's codegen units are told by (their names
/// change with every session). A Rust link has tens of thousands of
/// records to tell the stable form of: on every core.
pub fn recorded<'a, 'l>(loaded: &'a Loaded<'l>, key: &str) -> Option<&'a bald_input_cache_format::EntryView<'l>> {
    // The stable forms are told once for the link's cache, each with the
    // key that has it first: an edit of a hundred objects asked for each
    // three times over, a pass through every record a time.
    type Told = ((usize, [u8; 16]), FxHashMap<String, Vec<u8>>);
    static STABLE: std::sync::OnceLock<Told> = std::sync::OnceLock::new();
    let this = (std::ptr::from_ref(loaded) as usize, loaded.generation);
    let told = || {
        let entries: Vec<_> = loaded.index.keys().collect();
        let stable: Vec<String> = entries.par_iter().map(|name| stable(&String::from_utf8_lossy(name))).collect();
        let mut first = FxHashMap::default();
        for (stable, name) in stable.into_iter().zip(entries) {
            first.entry(stable).or_insert_with(|| name.to_vec());
        }
        (this, first)
    };
    loaded.index.get(key.as_bytes()).or_else(|| match bald_elf_replace_elf::made(&STABLE, told) {
        (of, first) if *of == this => loaded.index.get(first.get(key)?.as_slice()),
        // Another link's cache in this process: looked through.
        _ => {
            let same = |(name, _): &(&&[u8], _)| stable(&String::from_utf8_lossy(name)) == key;
            let entries: Vec<_> = loaded.index.iter().collect();
            entries.par_iter().find_first(|entry| same(entry)).map(|&(_, entry)| entry)
        }
    })
}

/// Where the object recorded as `key` (a cache key, or its stable form)
/// is in the link's order: its local symbols' place in the full link's
/// symbol table, which lists each object's in turn.
pub fn order(loaded: &Loaded<'_>, key: &str) -> Option<u64> {
    order_of(recorded(loaded, key)?)
}

fn order_of(entry: &bald_input_cache_format::EntryView<'_>) -> Option<u64> {
    let blob = bald_input_cache_fingerprint::decode_patch_blob(entry.patch)?;
    let locals = blob.sym_slots.iter().filter(|(input, _)| input.index() < entry.first_global as usize);
    locals.map(|(_, slot)| slot.index() as u64).min()
}

/// [`order`] of every object the cache records, by its key there, read on
/// every core: an edit of a hundred objects asks it of thousands.
pub fn orders<'l>(loaded: &Loaded<'l>) -> FxHashMap<&'l [u8], u64> {
    let entries: Vec<_> = loaded.index.iter().collect();
    entries.par_iter().filter_map(|&(&key, entry)| Some((key, order_of(entry)?))).collect()
}

pub fn from_state(state: &State, key: &str) -> Option<Old> {
    let record = state.objects.iter().find(|o| o.key == key)?;
    let mut old = Old {
        gnu_calls: record.gnu_calls.as_deref().cloned().unwrap_or_default(),
        ranges: record.ranges.clone(),
        tls: record.tls.clone(),
        locals: record.locals.clone(),
        debug: record.debug.clone(),
        present: (record.present.as_ref()).map(|present| present.iter().map(|&(i, a)| (i as usize, a)).collect()),
        tls_shape: Some(record.tls_shape),
        tls_uses: Some(record.tls_uses),
        tls_read: Some(record.tls_read.clone()),
        notes: Some(record.notes),
        ..Old::default()
    };
    for name in &record.names {
        old.globals.insert(
            name.name.clone(),
            Pinned {
                address: name.address,
                room: name.room,
                function: name.function,
                size: 0,
                weak: name.weak,
                visibility: Some(name.visibility),
                shared: name.shared,
            },
        );
    }
    Some(old)
}

/// Where the full link put the object the cache records as `key`. With the
/// object, which is unchanged, also where each of its sections is.
pub fn from_cache(
    loaded: &Loaded<'_>,
    image: &Image<'_>,
    state: Option<&State>,
    key: &str,
    unchanged: Option<&Object<'_>>,
    now: &[u8],
) -> Result<Old, String> {
    let entry = loaded.index.get(key.as_bytes()).ok_or("a changed object is not one the cache recorded")?;
    if unchanged.is_none() && entry.meta.iter().any(|m| m.flags & bald_input_types::GsymMeta::REPLACE_FULL_LINK != 0) {
        return Err("old non-section definitions need a full link".into());
    }
    let blob = bald_input_cache_fingerprint::decode_patch_blob(entry.patch)
        .ok_or("a changed object's cache record is unreadable")?;
    let mut old = Old { tls_shape: Some(blob.tls_shape), notes: Some(blob.notes), ..Old::default() };
    if image.has_gnu_hidden_calls.is_some_and(|has_calls| has_calls()) {
        for &section in blob.jobs.keys() {
            let Some(snapshot) = blob.relocation_snapshot(section) else { continue };
            for row in snapshot.bytes.as_chunks::<24>().0 {
                let kind = u32::from_le_bytes(row[8..12].try_into().expect("relocation type"));
                if !image.machine.is_some_and(|machine| machine.gnu_localizing_call(kind)) {
                    continue;
                }
                let symbol = u32::from_le_bytes(row[12..16].try_into().expect("relocation symbol"));
                if let Some(meta) = symbol.checked_sub(entry.first_global).and_then(|i| entry.meta.get(i as usize)) {
                    old.gnu_calls.push((meta.len, meta.h, meta.c));
                }
            }
        }
        old.gnu_calls.sort_unstable();
        old.gnu_calls.dedup();
    }
    // How the object's placed code reached thread-locals through the
    // loader, where the link is a shared library's: the slots made for it.
    if let Some(machine) = image.machine.filter(|_| image.pie) {
        let mut uses = Vec::new();
        for snapshot in blob.jobs.keys().filter_map(|&section| blob.relocation_snapshot(section)) {
            for row in snapshot.bytes.as_chunks::<24>().0 {
                let kind = u32::from_le_bytes(row[8..12].try_into().expect("relocation type"));
                let symbol = u32::from_le_bytes(row[12..16].try_into().expect("relocation symbol"));
                let global = symbol.checked_sub(entry.first_global).and_then(|i| entry.meta.get(i as usize));
                if let Some(meta) = global.filter(|_| machine.takes_address(kind)) {
                    old.addressed.push((meta.len, meta.h, meta.c));
                }
                let Some(kind) = machine.thread_use(kind) else { continue };
                uses.push(bald_elf_replace_tls::used(kind, global.map(|meta| (meta.len, meta.h, meta.c)), symbol));
            }
        }
        old.tls_uses = Some(bald_elf_replace_tls::uses(uses.clone()));
        old.tls_read = Some(uses);
        old.addressed.sort_unstable();
        old.addressed.dedup();
    }
    let folds = image.folds.as_deref();
    let folded = |slot: usize| folds.is_some_and(|folds| u32::try_from(slot).is_ok_and(|slot| folds.folded(slot)));
    // The full link's debug sections, where it put them.
    let debug: Vec<(&[u8], u64, u64)> = bald_elf_replace_state::EMPTIED
        .into_iter()
        .filter_map(|name| {
            let moved = state.and_then(|s| s.regions.iter().find(|r| r.name == name));
            match moved {
                Some(region) => Some((name, region.origin, region.origin_size)),
                None => {
                    let section = image.elf.sections[image.elf.find(name)?];
                    Some((name, section.offset, section.size))
                }
            }
        })
        .collect();
    let mut present = FxHashMap::default();
    for (&input, &(offset, size)) in &blob.jobs {
        if let Some(&(name, start, _)) =
            (debug.iter()).find(|&&(_, start, length)| start <= offset && offset < start + length)
        {
            old.debug.push((name.to_vec(), offset - start, size));
            continue;
        }
        let Some(section) = image.elf.sections.iter().find(|s| {
            s.flags & SHF_ALLOC != 0 && s.kind != SHT_NOBITS && s.offset <= offset && offset < s.offset + s.size
        }) else {
            continue;
        };
        let address = section.addr + (offset - section.offset);
        // An initializer array's entries run in its sections' order, which
        // a priority in a section's name changes: `.init_array.00200`.
        let plain = match section.kind {
            bald_elf_types::SHT_INIT_ARRAY | bald_elf_types::SHT_FINI_ARRAY => Some(11),
            bald_elf_types::SHT_PREINIT_ARRAY => Some(14),
            _ => None,
        };
        let named = entry.seclens.get(input.index()).and_then(|length| length.get());
        if plain.is_some() && named != plain {
            old.prioritized.push(address);
        }
        present.insert(input.index(), address);
        // What other sections were folded into is theirs too: it stays.
        if folds.is_some_and(|folds| folds.holds(offset, size)) {
            old.held.push((address, size));
        } else {
            old.ranges.push((address, size, section.flags & SHF_EXECINSTR != 0));
        }
    }
    if unchanged.is_none() && image.owns_indirect_resolver(&old.ranges) {
        return Err("an old indirect function needs a full link".into());
    }
    // The full link's symbol table, which the slots index.
    let [symtab_at, symtab_size, _, strtab_at, strtab_size] = match state {
        Some(state) => state.original_symbols,
        None => {
            let table = image.symtab.ok_or("the image has no symbol table")?;
            let symtab = image.elf.sections[table];
            let strtab = image.elf.sections[symtab.link as usize];
            [symtab.offset, symtab.size, 0, strtab.offset, strtab.size]
        }
    };
    let symtab = span(image.elf.data, symtab_at, symtab_size).ok_or("the full link's .symtab is gone")?;
    let strtab = span(image.elf.data, strtab_at, strtab_size).ok_or("the full link's .strtab is gone")?;
    // The globals of its folded sections, which the symbol table leaves
    // out: the fold record tells an object by where its locals start.
    let locals = blob.sym_slots.iter().filter(|(input, _)| input.index() < entry.first_global as usize);
    let owner = locals.map(|(_, slot)| slot.index()).min().and_then(|first| u32::try_from(first).ok());
    let own: FxHashMap<bald_elf_replace_folds::Key, &bald_elf_replace_folds::Named> =
        (folds.zip(owner).into_iter()).flat_map(|(folds, owner)| folds.of(owner)).map(|n| (n.key, n)).collect();
    // The record keeps hashes of their names, which the object as it is
    // now spells out: `places` is each one's section here, and its address.
    let mut places: Vec<(usize, u64)> = Vec::new();
    if !own.is_empty() {
        let parsed;
        let object = match unchanged {
            Some(object) => object,
            None => {
                parsed = Object::parse(now)?;
                &parsed
            }
        };
        for (i, symbol) in object.symbols.iter().enumerate() {
            let name = object.symbol_name(i);
            let global = symbol.binding() != bald_elf_types::STB_LOCAL && symbol.in_section();
            let Some(named) = own.get(&bald_elf_replace_folds::key(name)).filter(|_| global) else {
                continue;
            };
            let (function, weak) = (named.info & 0xf == STT_FUNC, named.info >> 4 == bald_elf_types::STB_WEAK);
            let visibility = Some(named.other & 3);
            let pin =
                Pinned { address: named.address, room: 0, function, size: named.size, weak, visibility, shared: true };
            old.globals.insert(name.to_vec(), pin);
            places.push((symbol.shndx as usize, named.address.wrapping_sub(symbol.value)));
        }
        // One it no longer defines cannot be named, to see what still uses it.
        if old.globals.len() != own.len() {
            return Err("a changed object no longer defines a name the link folded".into());
        }
    }
    // Zero-filled sections have no bytes to copy: their symbols say where
    // they went.
    if let Some(object) = unchanged {
        // An unchanged object's folded sections stay where their globals are.
        for (section, address) in places {
            old.folded.insert(section, address);
            present.insert(section, address);
        }
        for (&input, &slot) in &blob.sym_slots {
            let Some(symbol) = object.symbols.get(input.index()).filter(|s| s.in_section()) else {
                continue;
            };
            let section = symbol.shndx as usize;
            let output = image
                .addressed(Symbol::read(symtab, slot.index() * SYMBOL_SIZE).ok_or("a symbol slot is out of range")?);
            // A section the link folded is where its symbols are.
            if folded(slot.index()) && symbol.kind() != STT_SECTION {
                old.folded.insert(section, output.value.wrapping_sub(symbol.value));
                present.insert(section, output.value.wrapping_sub(symbol.value));
                continue;
            }
            if present.contains_key(&section) || object.elf.sections.get(section).is_none_or(|s| s.kind != SHT_NOBITS) {
                continue;
            }
            let tls = output.kind() == STT_TLS;
            if (output.in_section() || tls) && symbol.kind() != STT_SECTION {
                present.insert(section, output.value.wrapping_sub(symbol.value));
            }
        }
        old.present = Some(present);
        old.shrunk = blob.deletions.keys().map(|section| section.index()).collect();
    }
    // The link noted where its zero-filled sections are, whole: its symbols
    // say only where the named parts of one are, and no patch could tell
    // that a `.bss` of several variables still fits where it was.
    let noted = bald_elf_replace_zeroed::of(&loaded.generation).zip(owner);
    let noted = noted.and_then(|(zeroed, owner)| zeroed.get(&owner).cloned()).unwrap_or_default();
    // (Thread-local ones apart: their addresses are the template's.)
    let (blocks, noted): (Vec<_>, Vec<_>) =
        noted.into_iter().partition(|&(section, ..)| section & bald_elf_replace_zeroed::THREAD_LOCAL != 0);
    old.ranges.extend(noted.iter().map(|&(_, at, size)| (at, size, false)));
    old.tls.extend(blocks.iter().map(|&(_, at, size)| (at, size)));
    // Each global is looked for in the ranges: sorted once, where they are
    // apart, for an object of thousands of sections and as many names (a
    // unity build's: 55 ms of a 400 ms patch went to looking through them
    // all for each). Those a zero-filled symbol adds below follow these.
    let placed = old.ranges.len();
    let mut sorted: Vec<(u64, u64)> = old.ranges.iter().map(|&(start, size, _)| (start, size)).collect();
    sorted.sort_unstable();
    let apart = sorted.windows(2).all(|pair| pair[0].0.saturating_add(pair[0].1) <= pair[1].0);
    for (&input, &slot) in &blob.sym_slots {
        let symbol =
            image.addressed(Symbol::read(symtab, slot.index() * SYMBOL_SIZE).ok_or("a symbol slot is out of range")?);
        // A thread-local symbol's section index says nothing; its value,
        // made an address, does.
        let tls = (image.tls).filter(|_| symbol.kind() == STT_TLS);
        if !symbol.in_section() && tls.is_none() {
            continue;
        }
        let name = string(strtab, symbol.name).ok_or("a symbol's name is malformed")?;
        // Zero-filled data has no bytes in the file: the cache records no
        // placement, and the symbol gives it.
        let zeroed = match tls {
            Some(tls) => symbol.value >= tls.initialized,
            None => (image.elf.sections.get(symbol.shndx as usize))
                .is_some_and(|s| s.kind == SHT_NOBITS && s.flags & SHF_TLS == 0),
        };
        if zeroed && symbol.kind() != STT_SECTION {
            // Thread-local zero-filled data's addresses are the template's,
            // which the sections after it in memory share.
            match tls {
                Some(_) if blocks.iter().any(|&(_, at, size)| at <= symbol.value && symbol.value - at < size) => {}
                Some(_) => old.tls.push((symbol.value, symbol.size.max(1))),
                None if noted.iter().any(|&(_, at, size)| at <= symbol.value && symbol.value - at < size) => {}
                None => old.ranges.push((symbol.value, symbol.size.max(1), false)),
            }
        }
        if input.index() < entry.first_global as usize {
            if !matches!(symbol.kind(), STT_SECTION | bald_elf_types::STT_FILE) {
                old.locals.push(name.to_vec());
            }
            continue;
        }
        // A slot names the definition the name resolved to, which can be
        // another object's (a weak copy that lost): only its own count.
        // One in a section the link folded into another's is its own,
        // at an address that is not; so is one others were folded into.
        let within = |&(start, size): &(u64, u64)| start <= symbol.value && symbol.value < start + size;
        let held = old.held.iter().copied().find(within);
        let first = if apart {
            sorted
                .get(sorted.partition_point(|&(start, _)| start <= symbol.value).wrapping_sub(1))
                .filter(|r| within(r))
        } else {
            None
        };
        let rest = &old.ranges[if apart { placed } else { 0 }..];
        let own = first.copied().or_else(|| {
            (rest.iter().map(|&(start, size, _)| (start, size))).chain(old.tls.iter().copied()).find(within)
        });
        let shared = held.is_some() || folded(slot.index());
        let Some((start, size)) = own.or(held).or(shared.then_some((symbol.value, 0))) else {
            continue;
        };
        let room = start + size - symbol.value;
        // `GsymMeta::replace_flags` marks a weak section definition.
        let meta = (input.index().checked_sub(entry.first_global as usize)).and_then(|at| entry.meta.get(at));
        let weak = meta.is_some_and(|meta| meta.flags & (1 << 19 | 1 << 20) == (1 << 19 | 1 << 20));
        old.globals.insert(
            name.to_vec(),
            Pinned {
                address: symbol.value,
                room,
                function: symbol.kind() == STT_FUNC,
                size: symbol.size,
                weak,
                visibility: meta.map(|meta| ((meta.flags >> 17) & 3) as u8),
                shared,
            },
        );
    }
    // An object on a chain that keeps a table's member may, changed, keep
    // it no longer: a full link finds out.
    if let Some(kept) = image.kept.as_deref().filter(|_| unchanged.is_none()) {
        let on_chain = |&(start, size): &(u64, u64)| kept.holds(start, size);
        let placed = old.ranges.iter().map(|&(start, size, _)| (start, size));
        if owner.is_some_and(|owner| kept.owns(owner)) || placed.chain(old.held.iter().copied()).any(|at| on_chain(&at))
        {
            return Err("a changed object keeps a table's member in the image".into());
        }
    }
    Ok(old)
}

/// What a changed archive's member is.
enum Verdict<'a> {
    /// What the image has, as the state or its hash knew.
    Same,
    /// What the image has, which the cache's proof showed: its key and hash.
    Unchanged(String, u64),
    Changed(String, u64, &'a [u8], Origin),
}

/// Where a changed member is now: placed by a patch (its state key), or as
/// the full link put it (its cache key).
enum Origin {
    Placed(String),
    Recorded(String),
}

/// The members of rlib `archive` the image has that `members` lacks, as
/// objects that define nothing.
fn removed(
    loaded: &Loaded<'_>,
    image: &Image<'_>,
    state: Option<&State>,
    (archive, members): (&str, &[(&str, &[u8])]),
    keys: &AllRecordedKeys<'_, '_>,
    already: usize,
) -> Result<Vec<Input<'static>>, String> {
    let now: FxHashSet<String> = (members.iter()).map(|(name, _)| stable(&format!("{archive}({name})"))).collect();
    let stable_prefix = format!("{}(", stable(archive));
    // Which went, then whether so many leave the patch to a full link,
    // before where each was is read: rustc renaming a dependency's 163
    // codegen units took 20 ms to find that out.
    let mut placed = Vec::new();
    let mut seen = FxHashSet::default();
    if let Some(state) = state {
        for record in &state.objects {
            if record.key.starts_with(&stable_prefix) && !now.contains(&record.key) {
                seen.insert(record.key.clone());
                // A member an earlier patch found gone is gone already.
                if record.ranges.is_empty() && record.names.is_empty() && record.debug.is_empty() {
                    continue;
                }
                placed.push(record.key.clone());
            }
        }
    }
    let mut recorded = Vec::new();
    for key in keys.in_archive(archive) {
        let unit = stable(key);
        if now.contains(&unit) || !seen.insert(unit.clone()) {
            continue;
        }
        recorded.push((unit, key));
    }
    fewer(already + placed.len() + recorded.len(), image.elf.data.len(), loaded)?;
    let mut gone = Vec::with_capacity(placed.len() + recorded.len());
    for key in placed {
        let old = from_state(state.ok_or("no state")?, &key).ok_or("no state record")?;
        gone.push((key, old));
    }
    for (unit, key) in recorded {
        gone.push((unit, from_cache(loaded, image, state, key, None, bald_elf_replace_object::empty())?));
    }
    let input = |(key, old): (String, Old)| {
        let old = changed(old, image, loaded, &key)?;
        Ok(Input { key, hash: 0, data: bald_elf_replace_object::empty(), old })
    };
    gone.into_iter().map(input).collect()
}

/// `old` for the object `key` that changed: it is laid out again in full.
/// One patches added sections to was never asked whether it keeps a
/// table's member: the link's record tells by where the object was, and by
/// its place in the link.
fn changed(old: Old, image: &Image<'_>, loaded: &Loaded<'_>, key: &str) -> Result<Old, String> {
    if let Some(kept) = image.kept.as_deref().filter(|_| old.present.is_some()) {
        let owner = order(loaded, key).and_then(|first| u32::try_from(first).ok());
        if owner.is_none_or(|owner| kept.owns(owner))
            || old.ranges.iter().any(|&(start, size, _)| kept.holds(start, size))
        {
            return Err("a changed object keeps a table's member in the image".into());
        }
    }
    Ok(Old { present: None, ..old })
}

/// `old` for an object placed in part that is laid out again whole though
/// it did not change (it names something that moves): where each section
/// it has is stays on record, for those whose place is their meaning.
pub fn whole(old: Old, image: &Image<'_>, loaded: &Loaded<'_>, key: &str) -> Result<Old, String> {
    let was = old.present.clone();
    Ok(Old { was, ..changed(old, image, loaded, key)? })
}

fn candidate(input: &ChangedInput) -> PatchCandidate<'_> {
    PatchCandidate {
        cache_path: &input.cache_path,
        path: &input.path,
        renamed: input.path != input.cache_path,
        size: input.data.len() as u64,
        mtime_ns: 0,
        chash: input.content_hash,
        size_field_off: input.note_size_off,
        mtime_field_off: input.note_mtime_off,
        chash_field_off: input.note_chash_off,
        path_field_off: 0,
    }
}

/// Whether `rustc` drove the link the cache records: its objects cost a
/// patch more for their size than a C compiler's, and a full link less.
pub fn rustc(loaded: &Loaded<'_>) -> bool {
    let direct = loaded.index.keys().filter(|key| !key.contains(&b'(')).filter_map(|key| std::str::from_utf8(key).ok());
    direct.into_iter().any(|path| matches!(bald_input_name::stable_input_name(path), std::borrow::Cow::Owned(_)))
}
/// Fail if `objects` are more than a patch of an image of `size` bytes
/// lays out sooner than a link writes it (`replace_sooner_objects`).
pub fn fewer(objects: usize, size: usize, loaded: &Loaded<'_>) -> Result<(), String> {
    let most = bald_performance_policy::fast_relink::PRODUCTION.replace_sooner_objects(size as u64, rustc(loaded));
    match objects > most {
        true => Err(format!("the edit changes {objects} objects, more than {most}, which a full link places sooner")),
        false => Ok(()),
    }
}
/// Fail if `inputs`, the objects an edit changed, are more than a patch
/// places sooner than a link (`fewer`), or as large as an edit whose
/// patch of this output lost to the link in full (`bald_elf_replace_spaced`).
///
/// And if the link sends a branch to a branch on to where that goes
/// (`threads`), which a patch does not: it lays out the code it is given.
/// A call another object makes to a function that only jumped on goes
/// where the jump went, and still did after the function was edited to do
/// more (a program printed 42 for 1042). So the jumps of each object are
/// to be the ones the link read, which its record tells of an object no
/// patch has laid out since.
pub fn tried(
    inputs: &[Input<'_>],
    (size, loaded, cache): (usize, &Loaded<'_>, &std::path::Path),
    threads: bool,
    state: Option<&State>,
) -> Result<(), String> {
    for input in inputs.iter().filter(|_| threads) {
        let placed = state.is_some_and(|state| state.objects.iter().any(|object| object.key == input.key));
        let blob = recorded(loaded, &input.key).filter(|_| !placed);
        let had = blob.and_then(|entry| bald_input_cache_fingerprint::decode_patch_blob(entry.patch));
        let has = bald_input_fingerprint::fingerprint(input.data).map(|now| now.branch_hash);
        if had.is_none() || had.map(|had| had.branch_hash) != has {
            return Err(
                "an edit may change a branch that other code was sent through, which a full link follows".into()
            );
        }
    }
    fewer(inputs.len(), size, loaded)?;
    if bald_elf_replace_spaced::Record::of(Some(cache)).outgrew(inputs.iter().map(|input| input.key.as_str())) {
        return Err("the last edit of an object this one changes reached more than a patch lays out sooner".into());
    }
    let bytes = inputs.iter().map(|input| input.data.len()).sum::<usize>();
    match bald_elf_replace_spaced::Record::of(Some(cache)).large(bytes) {
        true => Err(format!("the edit changes {} MiB, as much as one a full link placed sooner", bytes >> 20)),
        false => Ok(()),
    }
}
/// The bytes of the loose objects an edit rebuilt.
pub fn loose(changes: &ForeignChanges) -> usize {
    let loose = |file: &&ChangedInput| !file.data.starts_with(b"!<arch>\n");
    changes.files.iter().filter(loose).map(|file| file.data.len()).sum()
}
/// An edit that rebuilds more than a patch places sooner than a link is told
/// so before anything of the image or its cache is read: that took a fifth
/// of a second of such an edit's full link.
pub fn sooner(bytes: usize, size: usize, rustc: bool) -> Result<(), String> {
    match bytes as u64 > bald_performance_policy::fast_relink::PRODUCTION.replace_sooner_bytes(size as u64, rustc) {
        true => Err(format!(
            "the edit changes {} MiB of objects in an image of {} MiB, which a full link places sooner",
            bytes >> 20,
            size >> 20
        )),
        false => Ok(()),
    }
}
/// The objects of `changes` that changed, with where each is now; and the
/// archive members found to hold what the image has, with their hashes.
pub fn changed_objects<'a>(
    loaded: &Loaded<'_>,
    image: &Image<'_>,
    state: Option<&State>,
    changes: &'a ForeignChanges,
    remembered: &[(String, u64)],
) -> Result<Found<'a>, String> {
    let mut found = Vec::new();
    let mut pending = Vec::new();
    let imports = image.import_names();
    let known: FxHashMap<&str, u64> =
        (state.iter().flat_map(|s| &s.unchanged)).chain(remembered).map(|(key, hash)| (key.as_str(), *hash)).collect();
    let mut verified = Vec::new();
    let records: FxHashMap<&str, &bald_elf_replace_state::Object> =
        (state.iter().flat_map(|s| &s.objects)).map(|o| (o.key.as_str(), o)).collect();
    // All rebuilt archives share the same cache index. Recover renamed member
    // keys in one pass, rather than rescanning every path for each archive.
    let keys = std::cell::OnceCell::new();
    // A Rust build rebuilds every library that depends on the one edited,
    // each of one or two members: gigabytes to hash to find the few that
    // changed, on every core and not a library at a time.
    let rebuilt: Vec<&[u8]> = (changes.files.iter().filter(|input| input.data.starts_with(b"!<arch>\n")))
        .flat_map(|input| {
            let (keys, records) = (keys.get_or_init(|| AllRecordedKeys::new(loaded)), &records);
            let told = move |name: &str| {
                let now = format!("{}({name})", input.cache_path);
                records.contains_key(stable(&now).as_str()) || keys.get(&now).is_some()
            };
            let members = regular_members(input.data).unwrap_or_default();
            members.into_iter().filter(move |&(name, _)| told(name)).map(|(_, member)| member)
        })
        .collect();
    let extent = |bytes: &[u8]| (bytes.as_ptr() as usize, bytes.len());
    // What the hash of a wide archive was made of is not made again.
    let mut digests: FxHashMap<(usize, usize), u64> = FxHashMap::default();
    for input in &changes.files {
        let noted = bald_input_fingerprint::archive::members(input.data, input.content_hash);
        let start = input.data.as_ptr() as usize;
        digests.extend(noted.iter().flat_map(|noted| noted.iter()).map(|&(at, size, hash)| ((start + at, size), hash)));
    }
    let unread: Vec<&[u8]> = rebuilt.iter().copied().filter(|member| !digests.contains_key(&extent(member))).collect();
    let read: Vec<_> =
        unread.par_iter().map(|member| (extent(member), bald_input_fingerprint::probe_hash(member))).collect();
    digests.extend(read);
    let hash = |bytes: &[u8]| {
        digests.get(&extent(bytes)).copied().unwrap_or_else(|| bald_input_fingerprint::probe_hash(bytes))
    };
    // The proof that a member the link recorded is what it was reads the
    // member whole: for every library's at once too, not a library at a time.
    let told: Vec<(&ChangedInput, &str, &[u8])> = (changes.files.iter())
        .filter(|input| input.data.starts_with(b"!<arch>\n"))
        .flat_map(|input| regular_members(input.data).unwrap_or_default().into_iter().map(move |(n, m)| (input, n, m)))
        .collect();
    let all = keys.get();
    let proved: FxHashMap<(usize, usize), bool> = (told.par_iter())
        .filter_map(|&(input, name, member)| {
            let now = format!("{}({name})", input.cache_path);
            let key = stable(&now);
            let recorded = all?.get(&now).filter(|_| !records.contains_key(key.as_str()))?;
            let same = known.get(key.as_str()) == Some(&hash(member));
            (!same).then(|| {
                (extent(member), member_unchanged(loaded, image.elf.data, &candidate(input), &recorded, member))
            })
        })
        .collect();
    // A member not proved to be what it was changed: an edit of more than
    // a patch places is told so before any of them is found in the image.
    let differing: usize = proved.iter().filter(|&(_, &same)| !same).map(|(&(_, size), _)| size).sum();
    let rustc = rustc(loaded);
    // So did a member a patch placed that hashes otherwise than it did.
    let placed = |&&(input, name, member): &&(&ChangedInput, &str, &[u8])| {
        let key = stable(&format!("{}({name})", input.cache_path));
        records.get(key.as_str()).is_some_and(|record| record.hash != hash(member))
    };
    let placed: Vec<usize> = told.par_iter().filter(placed).map(|&(_, _, member)| member.len()).collect();
    sooner(loose(changes) + differing + placed.iter().sum::<usize>(), image.elf.data.len(), rustc)?;
    // Or more of them: before where each was is found (20 ms of 190).
    let objects = changes.files.iter().filter(|input| !input.data.starts_with(b"!<arch>\n")).count();
    let members = proved.values().filter(|&&same| !same).count() + placed.len();
    fewer(objects + members, image.elf.data.len(), loaded)?;
    // A codegen unit rustc stopped making defines nothing now; one it
    // started making is a new object.
    let (added, units_removed) = match &changes.churn {
        Some(churn) => (churn.added.as_slice(), churn.removed.as_slice()),
        None => (&[][..], &[][..]),
    };
    let mut rebuilt = loose(changes);
    let sooner = |bytes: usize| sooner(bytes, image.elf.data.len(), rustc);
    sooner(rebuilt)?;
    for path in units_removed {
        let key = stable(path);
        let old = match state.and_then(|s| from_state(s, &key)) {
            Some(old) => old,
            None => from_cache(loaded, image, state, path, None, bald_elf_replace_object::empty())?,
        };
        let old = changed(old, image, loaded, &key)?;
        found.push(Input { key, hash: 0, data: bald_elf_replace_object::empty(), old });
    }
    // Where each loose object was, and its hash: for all of them at once.
    // An edit to a C++ template rebuilds an object for every instantiation.
    let placed = |input: &ChangedInput| -> Option<Result<Input<'a>, String>> {
        let bytes: &'static [u8] = input.data;
        let key = (!bytes.starts_with(b"!<arch>\n")).then(|| stable(&input.cache_path))?;
        let old = match state.and_then(|s| from_state(s, &key)) {
            Some(old) => changed(old, image, loaded, &key),
            None if added.contains(&input.cache_path) => Ok(Old::default()),
            None => from_cache(loaded, image, state, &input.cache_path, None, bytes),
        };
        Some(old.map(|old| Input { key, hash: bald_input_fingerprint::probe_hash(bytes), data: bytes, old }))
    };
    let placed: Vec<_> = changes.files.par_iter().map(placed).collect();
    for (input, placed) in changes.files.iter().zip(placed) {
        let bytes: &'static [u8] = input.data;
        if let Some(placed) = placed {
            found.push(placed?);
            continue;
        }
        let keys = keys.get_or_init(|| AllRecordedKeys::new(loaded));
        let members = regular_members(bytes).ok_or("a changed archive is malformed")?;
        // rustc gives a crate's items to codegen units as it sees fit: an
        // rlib's members may come and go. A member that went defines
        // nothing now; one that came is selected when something needs it.
        if members.iter().any(|&(name, _)| name == "lib.rmeta") {
            let already =
                found.len() + pending.iter().map(|(_, changes): &(usize, Vec<_>)| changes.len()).sum::<usize>();
            found.extend(removed(loaded, image, state, (&input.cache_path, &members), keys, already)?);
            // A member the link did not select is selected for a name the
            // image takes from a shared library, if it now defines one.
            let unselected =
                (members.iter()).filter(|(name, _)| keys.get(&format!("{}({name})", input.cache_path)).is_none());
            for (_, member) in unselected {
                let Some((symtab, strtab, first_global)) = symbol_tables(member) else {
                    continue;
                };
                let imported = (first_global..symtab.len() / SYMBOL_SIZE)
                    .filter_map(|i| Symbol::read(symtab, i * SYMBOL_SIZE))
                    .filter(|symbol| symbol.in_section())
                    .filter_map(|symbol| string(strtab, symbol.name))
                    .find(|name| imports.contains(name));
                if let Some(name) = imported {
                    return Err(format!(
                        "an archive member the link did not select defines {}, which the image imports",
                        String::from_utf8_lossy(name)
                    ));
                }
            }
        } else {
            // The members a full link would select are the ones it did.
            let recorded_blob = (loaded.index.get(input.cache_path.as_bytes()))
                .map(|entry| entry.patch)
                .ok_or("a changed archive is not one the cache recorded")?;
            let blob = archive_blob(&input.cache_path, bytes, |key| {
                keys.get(key).is_some() || records.contains_key(stable(key).as_str())
            })
            .ok_or("a changed archive is malformed")?;
            if blob != recorded_blob {
                return Err("an archive's membership, or what an unselected member defines, changed".into());
            }
        }
        let candidate = candidate(input);
        // Which members changed, and where each was: a placed member by its
        // hash, a recorded one by the cache's proof.
        let verdicts: Vec<Verdict<'_>> = (members.par_iter())
            .map(|&(name, member)| {
                let now = format!("{}({name})", input.cache_path);
                let key = stable(&now);
                if let Some(record) = records.get(key.as_str()) {
                    let digest = hash(member);
                    if record.hash == digest {
                        return Verdict::Same;
                    }
                    return Verdict::Changed(key.clone(), digest, member, Origin::Placed(key));
                }
                let Some(recorded) = keys.get(&now) else {
                    return Verdict::Same; // a member the full link did not select
                };
                // A member a patch found unchanged before is unchanged while
                // its bytes are: the costlier proof only for the others.
                let digest = hash(member);
                if known.get(key.as_str()) == Some(&digest) {
                    return Verdict::Same;
                }
                let proof = || member_unchanged(loaded, image.elf.data, &candidate, &recorded, member);
                if proved.get(&extent(member)).copied().unwrap_or_else(proof) {
                    return Verdict::Unchanged(key, digest);
                }
                Verdict::Changed(key, digest, member, Origin::Recorded(recorded))
            })
            .collect();
        let mut changes = Vec::new();
        for verdict in verdicts {
            match verdict {
                Verdict::Same => {}
                Verdict::Unchanged(key, digest) => verified.push((key, digest)),
                Verdict::Changed(key, digest, member, origin) => changes.push((key, digest, member, origin)),
            }
        }
        rebuilt += changes.iter().map(|(_, _, member, _)| member.len()).sum::<usize>();
        sooner(rebuilt)?;
        pending.push((found.len(), changes));
    }
    // Too many, with those that came and went, are told before where each
    // was is found: that was 45 ms of an edit of 131, to be refused.
    let members: usize = pending.iter().map(|(_, changes)| changes.len()).sum();
    fewer(found.len() + members, image.elf.data.len(), loaded)?;
    // Each archive's go where they went: after what it lost.
    let mut placed = Vec::with_capacity(found.len() + members);
    let (mut found, mut taken) = (found.into_iter(), 0);
    for (before, changes) in pending {
        placed.extend(found.by_ref().take(before - taken));
        taken = before;
        for (key, digest, member, origin) in changes {
            let old = match origin {
                Origin::Placed(key) => {
                    let old = from_state(state.ok_or("no state")?, &key).ok_or("no state record")?;
                    changed(old, image, loaded, &key)?
                }
                Origin::Recorded(key) => from_cache(loaded, image, state, &key, None, member)?,
            };
            placed.push(Input { key, hash: digest, data: member, old });
        }
    }
    placed.extend(found);
    Ok((placed, verified))
}
