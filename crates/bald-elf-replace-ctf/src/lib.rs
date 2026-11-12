//! LLD copies raw CTF; re-placement cannot regenerate that concatenated section.
use bald_elf_replace::Changed;
use bald_elf_replace_elf::{Elf, span};
use bald_elf_types::{SHF_COMPRESSED, SHF_EXCLUDE};
use bald_input_cache_format::Loaded;

pub fn unchanged(image: &Elf<'_>, loaded: &Loaded<'_>, changed: &[Changed<'_>]) -> Result<(), String> {
    let output = image.find(b".ctf").map(|index| image.sections[index]);
    for input in changed {
        let elf = &input.object.elf;
        let current: Vec<_> = elf
            .sections
            .iter()
            .enumerate()
            .filter_map(|(index, section)| {
                (elf.section_name(index) == Some(b".ctf") && section.flags & SHF_EXCLUDE == 0 && section.size != 0)
                    .then_some(index)
            })
            .collect();
        if output.is_none() && current.is_empty() {
            continue;
        }
        if current
            .iter()
            .any(|&index| elf.sections[index].flags & SHF_COMPRESSED != 0 || input.object.relocations[index].is_some())
        {
            return Err("relocated or compressed raw CTF requires a full LLD link".into());
        }
        let blob = loaded
            .index
            .get(input.key.as_bytes())
            .and_then(|entry| bald_input_cache_fingerprint::decode_patch_blob(entry.patch))
            .ok_or("raw CTF input has no previous placement proof")?;
        let mut matched = 0;
        for (&index, &(offset, size)) in &blob.jobs {
            let end = offset.checked_add(size).ok_or("raw CTF input range overflow")?;
            let Some(section) = output else { continue };
            let output_end = section.offset.checked_add(section.size).ok_or("raw CTF output range overflow")?;
            if size == 0 || offset >= output_end || end <= section.offset {
                continue;
            }
            let index = index.index();
            let bytes = elf.bytes(index).ok_or("raw CTF input bytes are out of bounds")?;
            let previous = span(image.data, offset, size).ok_or("raw CTF output bytes are out of bounds")?;
            if offset < section.offset
                || end > output_end
                || current.binary_search(&index).is_err()
                || bytes != previous
            {
                return Err("changed raw CTF requires a full LLD link".into());
            }
            matched += 1;
        }
        if matched != current.len() {
            return Err("new or removed raw CTF requires a full LLD link".into());
        }
    }
    Ok(())
}
