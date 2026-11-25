//! Claim file storage without moving an output section's virtual addresses.
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::OutputState;
use bald_pe_incr_tables::headers::{Headers, SectionHeader};
use bald_relink_reason::{Decline, Kind};

/// The bytes `header` can span in the image `headers` describe without
/// moving another section: its mapped size, up to the next section's RVA.
pub fn virtual_capacity(headers: &Headers, header: &SectionHeader) -> u64 {
    let mapped = u64::from(header.virtual_size.max(header.raw_size).max(1))
        .next_multiple_of(u64::from(headers.section_alignment.max(1)));
    let next = headers
        .sections
        .iter()
        .filter(|h| h.rva > header.rva)
        .map(|h| u64::from(h.rva - header.rva))
        .min()
        .unwrap_or(u64::MAX);
    mapped.min(next)
}

pub fn ensure(
    out: &mut OutputState,
    headers: &Headers,
    number: usize,
    needed: u64,
    initialized: bool,
    image: &mut Image<'_>,
) -> Result<Option<Headers>, Decline> {
    let header = &headers.sections[number];
    if !initialized || needed <= u64::from(header.raw_size) {
        return Ok(None);
    }
    // Below a page the loader maps the file directly: a section's raw
    // offset must stay its RVA, so its storage cannot move to the file end.
    if headers.section_alignment < 0x1000 {
        return Err(Decline::new(Kind::Capacity, "section cannot move file storage in a directly mapped image"));
    }
    let capacity = virtual_capacity(headers, header);
    if needed > capacity {
        return Err(Decline::new(Kind::Capacity, "section exceeds its virtual output capacity"));
    }
    let align = u64::from(headers.file_alignment.max(1));
    // A mixed initialized/BSS output can have gigabytes of virtual tail.
    // Claim only the requested prefix; later backing misses can grow it again.
    let desired = needed.max(u64::from(header.raw_size) * 2).max(64 << 10);
    let size = desired.min(capacity).next_multiple_of(align);
    if size > capacity {
        return Err("section backing cannot meet PE file alignment".into());
    }
    let at = (image.len() as u64).next_multiple_of(align);
    let end =
        at.checked_add(size).filter(|&n| n <= u64::from(u32::MAX)).ok_or("section file backing exceeds PE limits")?;
    let old = image
        .read(header.raw_offset as usize, header.raw_size as usize)
        .ok_or("section source backing is outside the image")?
        .into_owned();
    image.resize(end as usize);
    image.write(at as usize, &old)?;
    out.file_off = at;
    out.raw = size;
    image.write(header.at + 16, &(size as u32).to_le_bytes())?;
    image.write(header.at + 20, &(at as u32).to_le_bytes())?;
    let gnu = image.read(headers.optional + 2, 2).is_some_and(|version| version.as_ref() == [2, 44]);
    let code = out.chars & bald_coff_types::IMAGE_SCN_CNT_CODE != 0;
    let counted = if code {
        gnu || out.name == b".text"
    } else {
        !gnu || !(out.name.starts_with(b".debug") || out.name.starts_with(b".zdebug") || out.name.starts_with(b".stab"))
    };
    if counted && out.chars & bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0 {
        let at = headers.optional + if code { 4 } else { 8 };
        let before = image.read_u32(at).ok_or("aggregate initialized size is unreadable")?;
        let after = u64::from(before)
            .checked_add(size - u64::from(header.raw_size))
            .and_then(|n| u32::try_from(n).ok())
            .ok_or("aggregate initialized size exceeds PE limits")?;
        image.write(at, &after.to_le_bytes())?;
    }
    let mut updated = headers.clone();
    updated.sections[number].raw_size = size as u32;
    updated.sections[number].raw_offset = at as u32;
    // Debug directory pointers are file offsets; ordinary relocations and
    // loader directories use the unchanged RVAs. Repair both coordinates.
    let directory = image.read(headers.directory_at(6), 8).ok_or("debug directory is unreadable")?;
    let rva = u32::from_le_bytes(directory[..4].try_into().unwrap());
    let size = u32::from_le_bytes(directory[4..].try_into().unwrap());
    if rva != 0 && size != 0 {
        if !size.is_multiple_of(28) {
            return Err("debug directory has an invalid extent".into());
        }
        let base = updated.file_offset(u64::from(rva)).ok_or("debug directory is unmapped")?;
        for entry in (0..u64::from(size)).step_by(28) {
            let at = usize::try_from(base + entry).map_err(|_| "debug file offset exceeds usize")?;
            let rva = image.read_u32(at + 20).ok_or("debug payload address is unreadable")?;
            if rva != 0 {
                let pointer = updated
                    .file_offset(u64::from(rva))
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or("debug payload is unmapped")?;
                image.write(at + 24, &pointer.to_le_bytes())?;
            }
        }
    }
    Ok(Some(updated))
}
