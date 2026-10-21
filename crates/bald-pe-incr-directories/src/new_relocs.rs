//! Populate the spare final section header when an image gains its first fixup.
use bald_pe_incr_image::image::Image;
use bald_pe_incr_tables::headers::{DIRECTORY_BASERELOC, Headers};
use bald_pe_incr_tables::tables;
fn read32(image: &Image<'_>, at: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(
        image.read(at, 4).ok_or("unreadable PE header")?[..]
            .try_into()
            .unwrap(),
    ))
}
fn put32(image: &mut Image<'_>, at: usize, value: u32) -> Result<(), String> {
    image.write(at, &value.to_le_bytes())
}
pub(crate) fn create(
    headers: &Headers,
    image: &mut Image<'_>,
    added: &[(u64, u16)],
) -> Result<(), String> {
    let table =
        tables::rebuild_relocs(&[], &[], added).ok_or("cannot encode first base relocations")?;
    let first = headers
        .sections
        .first()
        .ok_or("the image has no section header table")?
        .at;
    let at = first + headers.sections.len() * 40;
    let limit = read32(image, headers.optional + 60)? as usize;
    if at.checked_add(40).is_none_or(|end| end > limit)
        || image
            .read(at, 40)
            .is_none_or(|bytes| bytes.iter().any(|&byte| byte != 0))
    {
        return Err("the image has no spare section header for base relocations".into());
    }
    let align = u64::from(headers.section_alignment.max(1));
    let rva = headers
        .sections
        .iter()
        .map(|s| u64::from(s.rva) + u64::from(s.virtual_size))
        .max()
        .unwrap_or(limit as u64)
        .next_multiple_of(align);
    let rva = u32::try_from(rva).map_err(|_| "the first relocation section exceeds PE limits")?;
    let size = u32::try_from(table.len()).map_err(|_| "the relocation table exceeds PE limits")?;
    let raw_size = size
        .checked_next_multiple_of(headers.file_alignment.max(1))
        .ok_or("relocation size overflows")?;
    if let Some(at) = headers.overlay_start(image.base()) {
        image.resize(at);
    }
    let start = if headers.section_alignment < 0x1000 {
        // Below a page the loader maps the file directly: the raw offset
        // must equal the RVA, as a full link lays `.reloc` out.
        let start = rva as usize;
        if start < image.len() {
            return Err("the first relocation section's file offset cannot equal its RVA".into());
        }
        start
    } else {
        image
            .len()
            .checked_next_multiple_of(headers.file_alignment.max(1) as usize)
            .ok_or("relocation file offset overflows")?
    };
    let file_offset =
        u32::try_from(start).map_err(|_| "relocation file offset exceeds PE limits")?;
    let end = rva
        .checked_add(size)
        .and_then(|end| end.checked_next_multiple_of(headers.section_alignment.max(1)))
        .ok_or("relocation image size overflows")?;
    let initialized = read32(image, headers.optional + 8)?
        .checked_add(raw_size)
        .ok_or("initialized data size overflows")?;
    let count = u16::try_from(headers.sections.len() + 1).map_err(|_| "too many PE sections")?;
    let mut section = [0; 40];
    section[..8].copy_from_slice(b".reloc\0\0");
    for (offset, value) in [
        (8, size),
        (12, rva),
        (16, raw_size),
        (20, file_offset),
        (36, 0x4200_0040u32),
    ] {
        section[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    let old_len = image.len();
    image.resize(
        start
            .checked_add(raw_size as usize)
            .ok_or("relocation file size overflows")?,
    );
    image.fill(old_len, image.len() - old_len, 0)?;
    image.write(start, &table)?;
    image.write(at, &section)?;
    image.write(headers.optional - 18, &count.to_le_bytes())?;
    put32(image, headers.directory_at(DIRECTORY_BASERELOC), rva)?;
    put32(image, headers.directory_at(DIRECTORY_BASERELOC) + 4, size)?;
    put32(image, headers.size_of_image_at(), end)?;
    put32(image, headers.optional + 8, initialized)
}

/// A section followed by a newly materialized output keeps its original raw
/// extent. Exhausting this finite reserve is a capacity fallback, not an
/// unsupported image layout. Empty tables keep the reserve for reactivation.
pub(crate) fn bounded(
    headers: &Headers,
    section: &bald_pe_incr_tables::headers::SectionHeader,
    image: &mut Image<'_>,
    table: &[u8],
) -> Result<(), bald_relink_reason::Decline> {
    if table.len() > section.raw_size as usize {
        return Err(bald_relink_reason::Decline::new(
            bald_relink_reason::Kind::Capacity,
            "the non-final relocation section's reserve is full",
        ));
    }
    let start = section.raw_offset as usize;
    image.write(start, table)?;
    let previous = read32(image, headers.directory_at(DIRECTORY_BASERELOC) + 4)? as usize;
    if previous > table.len() {
        image.fill(start + table.len(), previous - table.len(), 0)?;
    }
    put32(
        image,
        section.at + 8,
        section.virtual_size.max(table.len() as u32),
    )?;
    put32(
        image,
        headers.directory_at(DIRECTORY_BASERELOC),
        if table.is_empty() { 0 } else { section.rva },
    )?;
    put32(
        image,
        headers.directory_at(DIRECTORY_BASERELOC) + 4,
        table.len() as u32,
    )?;
    Ok(())
}
