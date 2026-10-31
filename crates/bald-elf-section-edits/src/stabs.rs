//! GNU GC removes a discarded function's complete stab block before layout.
use anyhow::{Result, ensure};
use bald_input_types::FileRef;
use bald_resolve_types::{Definition, Resolution};

pub fn needed(files: &[FileRef<'_>], discarded: &[Option<Vec<bool>>]) -> bool {
    files.iter().zip(discarded).any(|(file, mask)| {
        mask.as_ref().is_some_and(|mask| {
            memchr::memmem::find(file.shstrtab, b".stab\0").is_some()
                && mask.iter().any(|&gone| gone)
        })
    })
}

pub fn discard<'link>(
    files: &mut [FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    resolution: &Resolution<'link>,
) -> Result<bool> {
    let mut changed = false;
    for fi in 0..files.len() {
        let Some(mask) = &discarded[fi] else { continue };
        if memchr::memmem::find(files[fi].shstrtab, b".stab\0").is_none()
            || !mask.iter().any(|&gone| gone)
        {
            continue;
        }
        for si in 0..files[fi].sections.len() {
            let file = files[fi];
            if mask[si] || file.section_name(&file.sections[si]) != b".stab" {
                continue;
            }
            let original = file;
            let bytes = original.section_bytes(si)?;
            ensure!(
                bytes.len().is_multiple_of(12),
                "{}: malformed .stab size",
                original.name
            );
            let relas = original.relas_for(si)?;
            let mut dead = vec![false; bytes.len() / 12];
            for rela in relas.iter() {
                let index = rela.r_offset as usize / 12;
                if rela.r_offset % 12 != 8 || index >= dead.len() || bytes[index * 12 + 4] != 36 {
                    continue;
                }
                let sym = rela.sym() as usize;
                let target = if sym < original.first_global {
                    original.sym_real_section(sym).map(|s| (fi, s.index()))
                } else {
                    let id = resolution.file_globals[fi][sym - original.first_global];
                    match resolution.globals[id.index()].def {
                        Definition::Section(input) => files[input.file.index()]
                            .sym_real_section(input.sym.index())
                            .map(|s| (input.file.index(), s.index())),
                        Definition::Common { .. }
                        | Definition::LinkerDefined
                        | Definition::Absolute { .. }
                        | Definition::WeakUndef
                        | Definition::DeferredUndef
                        | Definition::Dynamic { .. }
                        | Definition::DiscardedCommon { .. } => None,
                    }
                };
                dead[index] =
                    target.is_some_and(|(f, s)| discarded[f].as_ref().is_some_and(|m| m[s]));
            }
            if !dead.iter().any(|&gone| gone) {
                continue;
            }
            let read32 = |bytes: &[u8]| {
                let word: [u8; 4] = bytes.try_into().unwrap();
                if original.big_endian {
                    u32::from_be_bytes(word)
                } else {
                    u32::from_le_bytes(word)
                }
            };
            let strings_section = original
                .sections
                .iter()
                .position(|s| original.section_name(s) == b".stabstr");
            let mut strings = Vec::new();
            let mut string_offsets = std::collections::HashMap::new();
            if let Some(index) = strings_section {
                let source = original.section_bytes(index)?;
                let mut names = std::collections::HashMap::new();
                let mut offset = 0u32;
                for name in source.split_inclusive(|&b| b == 0) {
                    let next = strings.len() as u32;
                    let value = *names.entry(name).or_insert_with(|| {
                        strings.extend_from_slice(name);
                        next
                    });
                    string_offsets.insert(offset, value);
                    offset += name.len() as u32;
                }
            }
            let encode32 = |value: u32| {
                if original.big_endian {
                    value.to_be_bytes()
                } else {
                    value.to_le_bytes()
                }
            };
            let mut data = Vec::with_capacity(bytes.len());
            let mut offsets = vec![None; dead.len()];
            let mut dropping = false;
            let mut header = None;
            let mut count = 0u16;
            let finish_header = |data: &mut Vec<u8>, header: Option<usize>, count: u16| {
                if let Some(at) = header {
                    let word = if original.big_endian {
                        count.to_be_bytes()
                    } else {
                        count.to_le_bytes()
                    };
                    data[at + 6..at + 8].copy_from_slice(&word);
                    if strings_section.is_some() {
                        data[at + 8..at + 12].copy_from_slice(&encode32(strings.len() as u32));
                    }
                }
            };
            for (i, row) in bytes.as_chunks::<12>().0.iter().enumerate() {
                let fun = row[4] == 36;
                let empty = read32(&row[..4]) == 0;
                if row[4] == 0 {
                    finish_header(&mut data, header, count);
                    header = Some(data.len());
                    count = 0;
                    dropping = false;
                } else if fun && !empty {
                    dropping = dead[i];
                }
                if !dropping {
                    offsets[i] = Some(data.len() as u64);
                    let start = data.len();
                    data.extend_from_slice(row);
                    if let Some(&offset) = string_offsets.get(&read32(&row[..4])) {
                        data[start..start + 4].copy_from_slice(&encode32(offset));
                    }
                    if row[4] != 0 {
                        count = count.wrapping_add(1);
                    }
                }
                if fun && empty {
                    dropping = false;
                }
            }
            finish_header(&mut data, header, count);
            let rows: Vec<_> = relas
                .iter()
                .filter_map(|mut rela| {
                    let offset = *offsets.get(rela.r_offset as usize / 12)?.as_ref()?;
                    rela.r_offset = offset + rela.r_offset % 12;
                    Some(rela)
                })
                .collect();
            let storage = original.storage;
            let mut edited = original.clone();
            let sections = storage.with_arena(|arena| arena.copy_slice(original.sections));
            sections[si].sh_size = data.len() as u64;
            if let Some(index) = strings_section {
                sections[index].sh_size = strings.len() as u64;
            }
            edited.sections = sections;
            let mut contents = original.decompressed.cloned().unwrap_or_default();
            let data = storage.with_arena(|arena| arena.copy_slice(&data));
            contents.insert(si as u32, (data, original.sections[si].sh_addralign));
            if let Some(index) = strings_section {
                let strings = storage.with_arena(|arena| arena.copy_slice(&strings));
                contents.insert(
                    index as u32,
                    (strings, original.sections[index].sh_addralign),
                );
            }
            // SAFETY: the map and object borrow only this link's storage.
            edited.decompressed = Some(unsafe { storage.retain_borrowed(contents) });
            edited.relas = original
                .relas
                .replaced(storage, original.sections.len(), si, &rows);
            let lazy: Vec<_> = original
                .lazy_relas
                .iter()
                .filter(|r| r.target as usize != si)
                .cloned()
                .collect();
            edited.lazy_relas = unsafe { storage.retain_borrowed(lazy) }.as_slice();
            files[fi] = unsafe { storage.retain_borrowed(edited) };
            changed = true;
        }
    }
    Ok(changed)
}
