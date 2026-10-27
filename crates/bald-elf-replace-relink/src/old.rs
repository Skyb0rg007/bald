//! Which objects of a relink's changed inputs changed, and where each is in
//! the image now: as the last re-placing patch left it, or as the full link
//! placed it.

use bald_elf_archive_patch::{archive_blob, member_unchanged, regular_members};
use bald_elf_archive_units::RecordedKeys;
use bald_elf_replace_elf::{SYMBOL_SIZE, Symbol, span, string};
use bald_elf_replace_image::Image;
use bald_elf_replace_plan::{Old, Pinned};
use bald_elf_replace_state::State;
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHT_NOBITS, STT_FUNC};
use bald_fast_relink_plan::{ChangedInput, ForeignChanges};
use bald_input_cache_format::Loaded;
use bald_input_cache_patch::PatchCandidate;

/// A changed object of a changed input.
pub struct Input<'a> {
    /// Its key in the state: the cache key, codegen unit sessions dropped.
    pub key: String,
    pub hash: u64,
    pub data: &'a [u8],
    pub old: Old,
}

fn stable(key: &str) -> String {
    match key.strip_suffix(')').and_then(|head| head.split_once('(')) {
        Some((archive, member)) => format!(
            "{}({})",
            bald_input_name::stable_input_name(archive),
            bald_rustc_unit_name::unit_name(member)
        ),
        None => bald_input_name::stable_input_name(key).into_owned(),
    }
}

fn from_state(state: &State, key: &str) -> Option<Old> {
    let record = state.objects.iter().find(|o| o.key == key)?;
    let mut old = Old {
        ranges: record.ranges.clone(),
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

/// Where the full link put the object the cache records as `key`.
fn from_cache(
    loaded: &Loaded<'_>,
    image: &Image<'_>,
    state: Option<&State>,
    key: &str,
) -> Result<Old, String> {
    let entry = loaded
        .index
        .get(key.as_bytes())
        .ok_or("a changed object is not one the cache recorded")?;
    let blob = bald_input_cache_fingerprint::decode_patch_blob(entry.patch)
        .ok_or("a changed object's cache record is unreadable")?;
    let mut old = Old::default();
    for &(offset, size) in blob.jobs.values() {
        let Some(section) = image.elf.sections.iter().find(|s| {
            s.flags & SHF_ALLOC != 0
                && s.kind != SHT_NOBITS
                && s.offset <= offset
                && offset < s.offset + s.size
        }) else {
            continue;
        };
        old.ranges.push((
            section.addr + (offset - section.offset),
            size,
            section.flags & SHF_EXECINSTR != 0,
        ));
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
                Some(old) => old,
                None => from_cache(loaded, &image, state, &input.cache_path)?,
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
                        old: from_state(state.ok_or("no state")?, &key).ok_or("no state record")?,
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
                old: from_cache(loaded, &image, state, &recorded)?,
            });
        }
    }
    Ok(found)
}
