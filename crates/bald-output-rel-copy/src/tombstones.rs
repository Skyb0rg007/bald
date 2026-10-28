use anyhow::Result;
use bald_elf_types::Arch;
use bald_layout_merge_types::OutputSection;

/// Once a debug relocation becomes NONE, its field must already hold
/// the discarded-target value: zero, or one for legacy range/location
/// lists so the cleared entry does not become an end-of-list marker.
pub fn write(
    tombstones: &[(usize, u64, u32, u64)],
    arch: Arch,
    sections: &[OutputSection],
    section_offsets: &[u64],
    out: &mut [u8],
) -> Result<()> {
    for &(section, offset, kind, value) in tombstones {
        let (width, mask) = bald_icf_relocations::field(arch, kind);
        // Debug address fields contain plain integers. Preserve input
        // instruction bits for any other kind of non-allocated relocation.
        if width == 0 || mask != 0 {
            continue;
        }
        let output_section = sections
            .get(section)
            .ok_or_else(|| bald_error::implementation::missing("debug tombstone has no section"))?;
        if offset
            .checked_add(width as u64)
            .is_none_or(|end| end > output_section.size)
        {
            return Err(bald_error::implementation::literal(
                "debug tombstone field exceeds its output section",
            ));
        }
        let base = section_offsets.get(section).ok_or_else(|| {
            bald_error::implementation::missing("debug tombstone has no file offset")
        })?;
        let start = base
            .checked_add(offset)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| {
                bald_error::implementation::missing("debug tombstone offset overflows usize")
            })?;
        let end = start.checked_add(width).ok_or_else(|| {
            bald_error::implementation::missing("debug tombstone range overflows usize")
        })?;
        let field = out.get_mut(start..end).ok_or_else(|| {
            bald_error::implementation::missing("debug tombstone exceeds output file")
        })?;
        field.fill(0);
        if value != 0 {
            let low = if arch.big_endian() { width - 1 } else { 0 };
            field[low] = value as u8;
        }
    }
    Ok(())
}
