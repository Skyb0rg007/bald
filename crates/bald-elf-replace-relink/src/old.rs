//! Which objects of a relink's changed inputs changed, and where each is in
//! the image now: as the last re-placing patch left it, or as the full link
//! placed it.

use bald_elf_archive_patch::{archive_blob, member_unchanged, regular_members};
use bald_elf_archive_units::RecordedKeys;
use bald_elf_replace_elf::{SYMBOL_SIZE, Symbol, span, string};
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Old, Pinned};
use bald_elf_replace_state::State;
use bald_elf_types::{
    SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHT_NOBITS, STB_GLOBAL, STT_FUNC, STT_SECTION,
};
use bald_fast_relink_plan::{ChangedInput, ForeignChanges};
use bald_input_cache_format::Loaded;
use bald_input_cache_patch::PatchCandidate;
use rustc_hash::FxHashMap;

/// A changed object of a changed input.
pub struct Input<'a> {
    /// Its key in the state: the cache key, codegen unit sessions dropped.
    pub key: String,
    pub hash: u64,
    pub data: &'a [u8],
    pub old: Old,
}

pub(crate) fn stable(key: &str) -> String {
    match key.strip_suffix(')').and_then(|head| head.split_once('(')) {
        Some((archive, member)) => format!(
            "{}({})",
            bald_input_name::stable_input_name(archive),
            bald_rustc_unit_name::unit_name(member)
        ),
        None => bald_input_name::stable_input_name(key).into_owned(),
    }
}

pub(crate) fn from_state(state: &State, key: &str) -> Option<Old> {
    let record = state.objects.iter().find(|o| o.key == key)?;
    let mut old = Old {
        ranges: record.ranges.clone(),
        debug: record.debug.clone(),
        present: (record.present.as_ref())
            .map(|present| present.iter().map(|&(i, a)| (i as usize, a)).collect()),
        ..Old::default()
    };
    for name in &record.names {
        old.globals.insert(
            name.name.clone(),
            Pinned {
                address: name.address,
                room: name.room,
                function: name.function,
            },
        );
    }
    Some(old)
}

/// Where the full link put the object the cache records as `key`. With the
/// object, which is unchanged, also where each of its sections is.
pub(crate) fn from_cache(
    loaded: &Loaded<'_>,
    image: &Image<'_>,
    state: Option<&State>,
    key: &str,
    unchanged: Option<&Object<'_>>,
) -> Result<Old, String> {
    let entry = loaded
        .index
        .get(key.as_bytes())
        .ok_or("a changed object is not one the cache recorded")?;
    let blob = bald_input_cache_fingerprint::decode_patch_blob(entry.patch)
        .ok_or("a changed object's cache record is unreadable")?;
    let mut old = Old::default();
    // The full link's debug sections, where it put them.
    let debug: Vec<(&[u8], u64, u64)> = [b".debug_info".as_slice(), b".debug_aranges"]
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
            s.flags & SHF_ALLOC != 0
                && s.kind != SHT_NOBITS
                && s.offset <= offset
                && offset < s.offset + s.size
        }) else {
            continue;
        };
        let address = section.addr + (offset - section.offset);
        present.insert(input.index(), address);
        old.ranges
            .push((address, size, section.flags & SHF_EXECINSTR != 0));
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
    let symtab =
        span(image.elf.data, symtab_at, symtab_size).ok_or("the full link's .symtab is gone")?;
    let strtab =
        span(image.elf.data, strtab_at, strtab_size).ok_or("the full link's .strtab is gone")?;
    // Zero-filled sections have no bytes to copy: their symbols say where
    // they went.
    if let Some(object) = unchanged {
        for (&input, &slot) in &blob.sym_slots {
            let Some(symbol) = object.symbols.get(input.index()).filter(|s| s.in_section()) else {
                continue;
            };
            let section = symbol.shndx as usize;
            if present.contains_key(&section)
                || object
                    .elf
                    .sections
                    .get(section)
                    .is_none_or(|s| s.kind != SHT_NOBITS)
            {
                continue;
            }
            let output = Symbol::read(symtab, slot.index() * SYMBOL_SIZE)
                .ok_or("a symbol slot is out of range")?;
            if output.in_section() && symbol.kind() != STT_SECTION {
                present.insert(section, output.value.wrapping_sub(symbol.value));
            }
        }
        old.present = Some(present);
    }
    for (&input, &slot) in &blob.sym_slots {
        if input.index() < entry.first_global as usize {
            continue;
        }
        let symbol = Symbol::read(symtab, slot.index() * SYMBOL_SIZE)
            .ok_or("a symbol slot is out of range")?;
        if !symbol.in_section() {
            continue;
        }
        let name = string(strtab, symbol.name).ok_or("a symbol's name is malformed")?;
        // Zero-filled data has no bytes in the file: the cache records no
        // placement, and the symbol gives it.
        let output = image.elf.sections.get(symbol.shndx as usize);
        if output.is_some_and(|s| s.kind == SHT_NOBITS && s.flags & SHF_TLS == 0)
            && symbol.binding() == STB_GLOBAL
        {
            old.ranges.push((symbol.value, symbol.size.max(1), false));
        }
        // A slot names the definition the name resolved to, which can be
        // another object's (a weak copy that lost): only its own count.
        let Some(&(start, size, _)) = (old.ranges.iter())
            .find(|&&(start, size, _)| start <= symbol.value && symbol.value < start + size)
        else {
            continue;
        };
        let room = start + size - symbol.value;
        old.globals.insert(
            name.to_vec(),
            Pinned {
                address: symbol.value,
                room,
                function: symbol.kind() == STT_FUNC,
            },
        );
    }
    Ok(old)
}

/// `old` for an object that changed: it is laid out again in full.
fn changed(old: Old) -> Old {
    Old {
        present: None,
        ..old
    }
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

/// The objects of `changes` that changed, with where each is now.
pub fn changed_objects<'a>(
    loaded: &Loaded<'_>,
    data: &[u8],
    state: Option<&State>,
    changes: &'a ForeignChanges,
) -> Result<Vec<Input<'a>>, String> {
    let image = Image::parse(data)?;
    let mut found = Vec::new();
    let hash = bald_input_fingerprint::probe_hash;
    for input in &changes.files {
        let bytes: &'a [u8] = input.data;
        if !bytes.starts_with(b"!<arch>\n") {
            let key = stable(&input.cache_path);
            let old = match state.and_then(|s| from_state(s, &key)) {
                Some(old) => changed(old),
                None => from_cache(loaded, &image, state, &input.cache_path, None)?,
            };
            found.push(Input {
                key,
                hash: hash(bytes),
                data: bytes,
                old,
            });
            continue;
        }
        let keys = RecordedKeys::new(loaded, &input.cache_path);
        let placed =
            |key: &str| state.is_some_and(|s| s.objects.iter().any(|o| o.key == stable(key)));
        // The members a full link would select are the ones it did.
        let recorded_blob = loaded
            .index
            .get(input.cache_path.as_bytes())
            .map(|entry| entry.patch)
            .ok_or("a changed archive is not one the cache recorded")?;
        let blob = archive_blob(&input.cache_path, bytes, |key| {
            keys.get(key).is_some() || placed(key)
        })
        .ok_or("a changed archive is malformed")?;
        if blob != recorded_blob {
            return Err(
                "an archive's membership, or what an unselected member defines, changed".into(),
            );
        }
        let candidate = candidate(input);
        for (name, member) in regular_members(bytes).ok_or("a changed archive is malformed")? {
            let now = format!("{}({name})", input.cache_path);
            let key = stable(&now);
            let digest = hash(member);
            if let Some(record) = state.and_then(|s| s.objects.iter().find(|o| o.key == key)) {
                if record.hash != digest {
                    found.push(Input {
                        key: key.clone(),
                        hash: digest,
                        data: member,
                        old: changed(
                            from_state(state.ok_or("no state")?, &key).ok_or("no state record")?,
                        ),
                    });
                }
                continue;
            }
            let Some(recorded) = keys.get(&now) else {
                continue; // a member the full link did not select
            };
            if member_unchanged(loaded, data, &candidate, &recorded, member) {
                continue;
            }
            found.push(Input {
                key,
                hash: digest,
                data: member,
                old: from_cache(loaded, &image, state, &recorded, None)?,
            });
        }
    }
    Ok(found)
}
