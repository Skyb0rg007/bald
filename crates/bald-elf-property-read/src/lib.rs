//! Checked borrowing of GNU property note payloads, including 0- and 8-byte values.
#![forbid(clippy::pub_use)]

/// The note framing a section's alignment selects, as GNU ld's
/// `elf_parse_notes` and LLD's `Elf_Nhdr::getSize` apply it: name and
/// descriptor are each padded to `sh_addralign` (4 below that), so an
/// 8-aligned section's foreign note with a 5-byte name has its descriptor at
/// offset 24, not 20. GNU ld reads no note of a section aligned otherwise.
pub fn note_alignment(sh_addralign: u64) -> Option<usize> {
    match sh_addralign {
        0..=4 => Some(4),
        8 => Some(8),
        _ => None,
    }
}

/// Each `(pr_type, payload)` of the section's `NT_GNU_PROPERTY_TYPE_0`
/// notes. `sh_addralign` frames the notes (see [`note_alignment`]); `elf32`
/// selects the 4- or 8-byte property padding, which every descriptor's size
/// must be a multiple of. A property header or payload is read only from
/// its own note's descriptor: a malformed descriptor is reported in GNU ld's
/// words and never borrows the following note's bytes.
pub fn read(
    data: &[u8],
    big: bool,
    elf32: bool,
    sh_addralign: u64,
    valid_size: impl Fn(u32, u32) -> bool,
) -> Result<Vec<(u32, &[u8])>, String> {
    read_in(data, big, elf32, sh_addralign, false, valid_size)
}

/// LLD accepts every power-of-two note alignment; GNU accepts only 4 and 8.
pub fn read_in(
    data: &[u8],
    big: bool,
    elf32: bool,
    sh_addralign: u64,
    lld: bool,
    valid_size: impl Fn(u32, u32) -> bool,
) -> Result<Vec<(u32, &[u8])>, String> {
    read_checked(data, big, elf32, sh_addralign, lld, valid_size).map_err(|error| error.message)
}

/// Structured failures let target-specific consumers reject a malformed known
/// property without changing GNU ld's handling of unrelated corrupt notes.
#[derive(Debug)]
pub struct ReadError {
    pub kind: Option<u32>,
    pub message: String,
}

pub fn read_checked(
    data: &[u8],
    big: bool,
    elf32: bool,
    sh_addralign: u64,
    lld: bool,
    valid_size: impl Fn(u32, u32) -> bool,
) -> Result<Vec<(u32, &[u8])>, ReadError> {
    let u32at = |bytes: &[u8], off: usize| {
        let word = u32::from_le_bytes(bytes.get(off..off.checked_add(4)?)?.try_into().ok()?);
        Some(if big { word.swap_bytes() } else { word })
    };
    let mut props = Vec::new();
    let alignment = if lld && sh_addralign.is_power_of_two() {
        usize::try_from(sh_addralign.max(4)).ok()
    } else {
        note_alignment(sh_addralign)
    };
    let Some(align) = alignment else {
        return Ok(props);
    };
    // Properties are padded to the class's word.
    let property_align = if elf32 { 4 } else { 8 };
    // A section may hold several notes (glibc's abi-note.o has one for the
    // ISA level and one for the CET features); GNU ld reads them all.
    let mut note = 0usize;
    while let (Some(namesz), Some(descsz), Some(ntype)) = (
        u32at(data, note),
        u32at(data, note.saturating_add(4)),
        u32at(data, note.saturating_add(8)),
    ) {
        // Another owner's note may name itself at any length; its
        // descriptor follows the name's padding to the section alignment.
        let framed = |start: usize, size: u32| {
            start
                .checked_add(size as usize)?
                .checked_next_multiple_of(align)
        };
        let Some((desc, next)) =
            framed(note + 12, namesz).and_then(|desc| Some((desc, framed(desc, descsz)?)))
        else {
            break;
        };
        if namesz != 4 || ntype != 5 || data.get(note + 12..note + 16) != Some(b"GNU\0") {
            note = next;
            continue;
        }
        let corrupt_size = || format!("corrupt GNU_PROPERTY_TYPE ({ntype}) size: {descsz:#x}");
        let descriptor = desc
            .checked_add(descsz as usize)
            .and_then(|end| data.get(desc..end))
            .filter(|bytes| bytes.len() >= 8 && bytes.len() % property_align == 0)
            .ok_or_else(|| ReadError {
                kind: None,
                message: corrupt_size(),
            })?;
        let mut rest = descriptor;
        while !rest.is_empty() {
            let (Some(pr_type), Some(pr_datasz)) = (u32at(rest, 0), u32at(rest, 4)) else {
                return Err(ReadError {
                    kind: None,
                    message: corrupt_size(),
                });
            };
            let payload = &rest[8..];
            if pr_datasz as usize > payload.len() || !valid_size(pr_type, pr_datasz) {
                return Err(ReadError {
                    kind: Some(pr_type),
                    message: format!(
                        "corrupt GNU_PROPERTY_TYPE ({ntype}) type ({pr_type:#x}) datasz: {pr_datasz:#x}"
                    ),
                });
            }
            props.push((pr_type, &payload[..pr_datasz as usize]));
            // The descriptor's size is a multiple of the padding, so a
            // padded payload never runs past it.
            let padded = (pr_datasz as usize).next_multiple_of(property_align);
            rest = payload.get(padded..).unwrap_or_default();
        }
        note = next;
    }
    Ok(props)
}
