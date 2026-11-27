//! What a full link refuses of a changed object, refused by a re-placing
//! patch too, which reads changed objects with its own reader.
use bald_elf_replace_image::Image;

/// A patch reads changed objects with its own reader: what the full link's
/// parser refuses, it does not lay out, but links in full to report.
pub fn valid<'a>(
    image: &Image<'_>,
    changed: impl Iterator<Item = (&'a str, &'a [u8])>,
    lld: bool,
) -> Result<(), String> {
    use rayon::prelude::*;
    let changed: Vec<_> = changed.filter(|(_, data)| !data.is_empty()).collect();
    changed.par_iter().try_for_each(|&(key, data)| {
        let storage = bald_input_storage::LinkStorage::new();
        storage.validate_lld_inputs(lld);
        let object = bald_input_parse::parse_object(&storage, key, data).map_err(|error| format!("{key}: {error}"))?;
        merged_references(object).and_then(|()| sections(image, object, lld)).map_err(|error| format!("{key}: {error}"))
    })
}

/// What a full link checks of each section across its inputs, as far as the
/// image tells it: merge sections whole, known types, and a type each
/// output section of the same name can take.
fn sections(image: &Image<'_>, object: &bald_input_types::ObjectFile<'_>, lld: bool) -> Result<(), String> {
    use bald_elf_types::{SHF_MERGE, SHF_STRINGS, SHT_NOBITS};
    for (index, section) in object.sections.iter().enumerate() {
        if object.unknown_alloc_type && bald_section_class::unknown_input_type(section.sh_type, section.sh_flags, lld) {
            return Err(format!("unknown section type {:#x}", { section.sh_type }));
        }
        let name = object.section_name(section);
        // The markers the link reads and leaves out are PROGBITS in every
        // object a compiler or assembler writes: one of a type that cannot
        // join those clashes with another input's, which the image, where
        // the marker is not, cannot tell.
        let marker = matches!(name, b".note.GNU-stack" | b".note.GNU-split-stack" | b".note.GNU-no-split-stack");
        if marker && !bald_elf_section_contracts::types_compatible(bald_elf_types::SHT_PROGBITS, section.sh_type)
            || image.elf.find(name).filter(|_| !name.is_empty()).is_some_and(|output| {
                !bald_elf_section_contracts::types_compatible(image.elf.sections[output].kind, section.sh_type)
            })
        {
            return Err(format!("section type mismatch for {}", String::from_utf8_lossy(name)));
        }
        if section.sh_flags & SHF_MERGE == 0
            || section.sh_size == 0
            || section.sh_type == SHT_NOBITS
            || section.sh_entsize == 0
        {
            continue;
        }
        let data = object.section_bytes(index).map_err(|error| error.to_string())?;
        let width = usize::try_from(section.sh_entsize).unwrap_or(usize::MAX);
        let whole = data.len().is_multiple_of(width);
        let terminated = section.sh_flags & SHF_STRINGS == 0
            || data
                .get(data.len().saturating_sub(width)..)
                .is_some_and(|tail| tail.len() == width && tail.iter().all(|&b| b == 0));
        if !whole || !terminated {
            return Err(format!(
                "merge section {} is not whole entries or not null terminated",
                String::from_utf8_lossy(name)
            ));
        }
    }
    Ok(())
}

/// A full link finds each loaded reference through a section symbol into
/// mergeable data among the pieces it merges; the patch lays those
/// sections out whole, so it refuses one that a full link finds no piece for.
fn merged_references(object: &bald_input_types::ObjectFile<'_>) -> Result<(), String> {
    use bald_elf_types::{SHF_ALLOC, SHF_MERGE, STT_SECTION};
    for (shndx, section) in object.sections.iter().enumerate() {
        if section.sh_flags & SHF_ALLOC == 0 {
            continue;
        }
        for rela in object.relas_for(shndx).map_err(|error| error.to_string())?.iter() {
            let Some(symbol) = object.symbols.get(rela.sym() as usize) else { continue };
            let target = symbol.st_shndx as usize;
            let Some(merged) = object.sections.get(target).filter(|s| s.sh_flags & SHF_MERGE != 0) else { continue };
            if target == 0 || symbol.sym_type() != STT_SECTION {
                continue;
            }
            let offset = symbol.st_value.wrapping_add(rela.r_addend as u64);
            if offset >= merged.sh_size {
                return Err(format!("reference to offset {offset} does not fall inside any merge fragment"));
            }
        }
    }
    Ok(())
}
