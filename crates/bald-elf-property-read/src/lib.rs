//! Checked borrowing of GNU property note payloads, including 0- and 8-byte values.
#![forbid(clippy::pub_use)]

pub fn read(
    data: &[u8],
    big: bool,
    elf32: bool,
    valid_size: impl Fn(u32, u32) -> bool,
) -> Result<Vec<(u32, &[u8])>, String> {
    let u32le = |off: usize| {
        let word = u32::from_le_bytes(data.get(off..off.checked_add(4)?)?.try_into().ok()?);
        Some(if big { word.swap_bytes() } else { word })
    };
    let mut props = Vec::new();
    // A section may hold several notes (glibc's abi-note.o has one for the
    // ISA level and one for the CET features); GNU ld reads them all.
    let mut note = 0usize;
    while let (Some(namesz), Some(descsz), Some(ntype)) =
        (u32le(note), u32le(note + 4), u32le(note + 8))
    {
        // The name is padded to 4 bytes: another owner's note may name
        // itself at any length, and its descriptor follows the padding.
        let desc = (note + 12).saturating_add((namesz as usize).next_multiple_of(4));
        let next = desc.saturating_add((descsz as usize).next_multiple_of(4));
        if namesz != 4 || ntype != 5 || data.get(note + 12..desc) != Some(b"GNU\0") {
            note = next;
            continue;
        }
        let corrupt_size = || format!("corrupt GNU_PROPERTY_TYPE ({ntype}) size: {descsz:#x}");
        let desc_end = desc
            .checked_add(descsz as usize)
            .filter(|&end| end <= data.len())
            .ok_or_else(corrupt_size)?;
        let mut pos = desc;
        while pos < desc_end {
            let (Some(pr_type), Some(pr_datasz)) = (u32le(pos), u32le(pos + 4)) else {
                return Err(corrupt_size());
            };
            let payload = desc_end - (pos + 8).min(desc_end);
            if pos + 8 > desc_end || pr_datasz as usize > payload || !valid_size(pr_type, pr_datasz)
            {
                return Err(format!(
                    "corrupt GNU_PROPERTY_TYPE ({ntype}) type ({pr_type:#x}) datasz: {pr_datasz:#x}"
                ));
            }
            props.push((pr_type, &data[pos + 8..pos + 8 + pr_datasz as usize]));
            // Payload padded to the class's word.
            let align = if elf32 { 4 } else { 8 };
            pos += 8 + (pr_datasz as usize).next_multiple_of(align);
        }
        note = next;
    }
    Ok(props)
}
