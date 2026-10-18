//! The base relocation table a re-placing patch rebuilds around the
//! objects it lays out again.
use bald_pe_incr_image::image;
use bald_pe_incr_tables::headers::{DIRECTORY_BASERELOC, Headers};
use bald_pe_incr_tables::tables;

fn put32(image: &mut image::Image<'_>, at: usize, value: u32) -> Result<(), String> {
    image.write(at, &value.to_le_bytes())
}

/// Rebuild `.reloc`, the image's last section, which may grow or shrink.
pub fn rewrite(
    headers: &Headers,
    image: &mut image::Image<'_>,
    removed: &[(u64, u64)],
    added: &[(u64, u16)],
) -> Result<(), bald_relink_reason::Decline> {
    let (rva, size) = headers
        .directory(image.base(), DIRECTORY_BASERELOC)
        .ok_or("unreadable headers")?;
    if size == 0 {
        return if added.is_empty() {
            Ok(())
        } else {
            if let Some(section) = headers.sections.iter().find(|s| &s.name == b".reloc\0\0") {
                let table = tables::rebuild_relocs(&[], &[], added)
                    .ok_or("cannot encode base relocations")?;
                crate::new_relocs::bounded(headers, section, image, &table)
            } else {
                crate::new_relocs::create(headers, image, added).map_err(Into::into)
            }
        };
    }
    let section = headers
        .sections
        .iter()
        .find(|s| s.rva == rva)
        .ok_or("the base relocations are not a section of their own")?;
    let last = headers
        .sections
        .iter()
        .all(|s| s.rva <= section.rva && s.raw_offset <= section.raw_offset);
    let start = section.raw_offset as usize;
    let old = image
        .read(start, size as usize)
        .ok_or("the base relocations are outside the image")?;
    let sites = tables::parse_relocs(&old).ok_or("the base relocations are malformed")?;
    let table =
        tables::rebuild_relocs(&sites, removed, added).ok_or("cannot encode base relocations")?;
    if !last {
        return crate::new_relocs::bounded(headers, section, image, &table);
    }
    // `.reloc` counts towards the initialized data, by its file size.
    let initialized_at = headers.optional + 8;
    let initialized = |image: &image::Image<'_>| -> Result<u32, String> {
        let bytes = image.read(initialized_at, 4).ok_or("unreadable headers")?;
        Ok(u32::from_le_bytes(
            bytes[..].try_into().map_err(|_| "unreadable headers")?,
        ))
    };
    let others = initialized(image)?.saturating_sub(section.raw_size);
    if table.is_empty() {
        // No base relocations left: a full link writes no `.reloc` at all,
        // and no directory for it. The spare header remains available to
        // a later patch that adds its first base relocation again.
        let coff_sections_at = headers.optional - 18;
        let count = u16::try_from(headers.sections.len() - 1).map_err(|_| "too many sections")?;
        image.write(coff_sections_at, &count.to_le_bytes())?;
        image.fill(section.at, 40, 0)?;
        image.resize(start);
        put32(image, headers.directory_at(DIRECTORY_BASERELOC), 0)?;
        put32(image, headers.directory_at(DIRECTORY_BASERELOC) + 4, 0)?;
        put32(image, headers.size_of_image_at(), rva)?;
        put32(image, initialized_at, others)?;
        return Ok(());
    }
    let raw = (table.len() as u32).next_multiple_of(headers.file_alignment.max(1));
    if raw != section.raw_size {
        image.resize(start + raw as usize);
    }
    image.write(start, &table)?;
    image.fill(start + table.len(), raw as usize - table.len(), 0)?;
    put32(image, section.at + 8, table.len() as u32)?;
    put32(image, section.at + 16, raw)?;
    put32(
        image,
        headers.directory_at(DIRECTORY_BASERELOC) + 4,
        table.len() as u32,
    )?;
    let end = (rva + table.len() as u32).next_multiple_of(headers.section_alignment.max(1));
    put32(image, headers.size_of_image_at(), end)?;
    put32(image, initialized_at, others + raw)?;
    Ok(())
}

/// The section header table as the patch leaves it, if it changed (as a
/// `rewrite` changes `.reloc`'s): the PDB keeps a copy.
pub fn changed_sections(headers: &Headers, image: &image::Image<'_>) -> Option<Vec<u8>> {
    let at = headers.sections.first()?.at;
    let count = image.read(headers.optional - 18, 2)?;
    let count = usize::from(u16::from_le_bytes([count[0], count[1]]));
    let new = image.read(at, count * 40)?;
    (image.base().get(at..at + headers.sections.len() * 40) != Some(&new[..]))
        .then(|| new.into_owned())
}
