//! Enlarge a sole TLS input in its current position, within existing mapped
//! file padding. Keeping its origin preserves compiled SECREL TLS offsets.
use bald_coff::CoffObject;
use bald_pe_incr_image::image::Image;
use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::headers::Headers;

pub fn prepare(
    state: &mut State,
    headers: &Headers,
    objects: &[(usize, CoffObject<'_>)],
    image: &mut Image<'_>,
) -> Result<Option<Headers>, String> {
    let [(owner, _)] = state.tls_alignments.as_slice() else {
        return Ok(None);
    };
    let owner = *owner as usize;
    let Some((_, object)) = objects.iter().find(|(oi, _)| *oi == owner) else {
        return Ok(None);
    };
    // A separately contributed marker/variable cannot be left at its old
    // offset. Such templates need the ordered-group rewrite, not a tail claim.
    if objects.iter().any(|(oi, o)| {
        *oi != owner
            && (0..o.sections.len()).any(|si| {
                let n = o.section_name_at(si);
                n == b".tls" || n.starts_with(b".tls$")
            })
    }) || (0..object.sections.len())
        .filter(|&si| {
            let n = object.section_name_at(si);
            n == b".tls" || n.starts_with(b".tls$")
        })
        .count()
        != 1
        || state.symtab_policy.first().copied().unwrap_or(0) & 8 != 0
    {
        return Ok(None);
    }
    let Some(si) = (0..object.sections.len()).find(|&si| object.section_name_at(si) == b".tls")
    else {
        return Ok(None);
    };
    let roles = bald_pe_comdat::comdat_info(object).map_err(|e| e.to_string())?;
    if roles[si].is_some() {
        return Ok(None);
    }
    let keys = bald_pe_incr_model::keys::section_keys(object, &roles);
    let detail = state.objects[owner]
        .detail
        .as_mut()
        .ok_or("TLS input has no placement proof")?;
    let Some(slot) = detail.sections.iter_mut().find(|s| s.key == keys[si]) else {
        return Ok(None);
    };
    let out = &mut state.outputs[slot.out as usize];
    let Some((number, header)) = headers
        .sections
        .iter()
        .enumerate()
        .find(|(_, h)| u64::from(h.rva) == out.rva)
    else {
        return Ok(None);
    };
    if out.name != b".tls"
        || out.reserve.1 != 0
        || slot.off != 0
        || slot.len != out.size
        || u64::from(header.virtual_size) != out.size
    {
        return Ok(None);
    }
    let mapped = u64::from(header.virtual_size)
        .next_multiple_of(u64::from(headers.section_alignment.max(1)));
    let next = headers
        .sections
        .iter()
        .filter(|h| h.rva > header.rva)
        .map(|h| u64::from(h.rva - header.rva))
        .min()
        .unwrap_or(u64::MAX);
    let capacity = u64::from(header.raw_size).min(mapped).min(next);
    let size = u64::from(object.sections[si].size_of_raw_data);
    let align = bald_coff_types::align_of_characteristics(object.sections[si].characteristics);
    if size > capacity
        || !out.rva.is_multiple_of(align)
        || u64::from(header.raw_offset) != out.file_off
        || out
            .file_off
            .checked_add(capacity)
            .is_none_or(|end| end > image.len() as u64)
    {
        return Ok(None);
    }
    slot.capacity = capacity;
    if out.size == size {
        return Ok(None);
    }
    // The optional header's size totals count each section's virtual size
    // rounded to the file alignment, as a full link writes them.
    let file_align = u64::from(headers.file_alignment.max(1));
    let (before, after) = (
        out.size.next_multiple_of(file_align),
        size.next_multiple_of(file_align),
    );
    if before != after {
        let total_at = headers.optional
            + if out.chars & bald_coff_types::IMAGE_SCN_CNT_CODE != 0 {
                4
            } else if out.chars & bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
                12
            } else {
                8
            };
        let total = (u64::from(super::read32(image, total_at)?) + after)
            .checked_sub(before)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or("the TLS section's size total is out of range")?;
        image.write(total_at, &total.to_le_bytes())?;
    }
    out.size = size;
    image.write(header.at + 8, &(size as u32).to_le_bytes())?;
    let mut updated = headers.clone();
    updated.sections[number].virtual_size = size as u32;
    Ok(Some(updated))
}
