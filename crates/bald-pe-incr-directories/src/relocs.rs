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
) -> Result<(), String> {
    let (rva, size) = headers
        .directory(image.base(), DIRECTORY_BASERELOC)
        .ok_or("unreadable headers")?;
    if size == 0 {
        return if added.is_empty() {
            Ok(())
        } else {
            Err("the image has no base relocations".into())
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
    if !last {
        return Err("the base relocations are not the image's last section".into());
    }
    let start = section.raw_offset as usize;
    let old = image
        .read(start, size as usize)
        .ok_or("the base relocations are outside the image")?;
    let sites = tables::parse_relocs(&old).ok_or("the base relocations are malformed")?;
    let table =
        tables::rebuild_relocs(&sites, removed, added).ok_or("cannot encode base relocations")?;
    let raw = (table.len() as u32).next_multiple_of(headers.file_alignment.max(1));
    image.resize(start + raw as usize);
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
    Ok(())
}
