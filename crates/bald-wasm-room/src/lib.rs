//! Room in an `--incremental` WebAssembly image for a re-placing patch to
//! grow into without moving what follows.
//!
//! A re-placing patch appends function bodies to CODE, data segments to
//! DATA and contributions to the debug sections, and rewrites the small
//! sections before CODE. Each of those is followed by a custom section named
//! [`NAME`] holding zeros, which shrinks by what the section before it grows:
//! nothing after it moves. Their size and count fields are padded to five
//! bytes, as LEB128 allows, so that growth never lengthens a header; CODE's
//! function count is not, as code offsets count from it.

/// The name of a room section.
pub const NAME: &str = "bald.room";

/// A section of an image: its id, and where it starts, its payload starts
/// and it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section {
    pub id: u8,
    pub start: usize,
    pub payload: usize,
    pub end: usize,
}

/// The unsigned LEB128 at `*at`, advancing past it; `None` when truncated
/// or wider than 64 bits.
pub fn uleb(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let (mut value, mut shift) = (0u64, 0);
    loop {
        let byte = *bytes.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

/// `value` as a five-byte LEB128.
pub fn padded(value: u32) -> [u8; 5] {
    let mut out = [0u8; 5];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = ((value >> (7 * i)) & 0x7f) as u8 | if i < 4 { 0x80 } else { 0 };
    }
    out
}

/// The sections of `image`, or `None` if it is not a WebAssembly module.
pub fn sections(image: &[u8]) -> Option<Vec<Section>> {
    if image.get(..8)? != b"\0asm\x01\0\0\0" {
        return None;
    }
    let mut at = 8;
    let mut out = Vec::new();
    while at < image.len() {
        let start = at;
        let id = *image.get(at)?;
        at += 1;
        let size = usize::try_from(uleb(image, &mut at)?).ok()?;
        let payload = at;
        let end = payload.checked_add(size).filter(|&end| end <= image.len())?;
        out.push(Section { id, start, payload, end });
        at = end;
    }
    Some(out)
}

/// The name of custom section `section` of `image`, and where its contents
/// after the name start.
pub fn custom_name(image: &[u8], section: Section) -> Option<(&[u8], usize)> {
    let mut at = section.payload;
    let len = usize::try_from(uleb(image, &mut at)?).ok()?;
    let name = image.get(at..at.checked_add(len)?)?;
    Some((name, at + len))
}

/// How much room follows a section of `size` payload bytes: debug sections
/// that a patch appends whole contributions to get half again; CODE, DATA
/// and the rest a quarter, and the small sections before CODE (`prefix`)
/// twice what they hold.
fn room(kind: Kind, size: usize) -> usize {
    let size = size.min(u32::MAX as usize / 4);
    match kind {
        Kind::Prefix => (2 * size).max(4 << 10),
        Kind::Appended => size / 2 + (64 << 10),
        Kind::Grown => size / 4 + (64 << 10),
    }
}

fn room_size(size: usize) -> usize {
    room(Kind::Grown, size)
}

#[derive(Clone, Copy)]
enum Kind {
    Prefix,
    /// A debug section a patch appends to (all but `.debug_info` and `.debug_str`).
    Appended,
    Grown,
}

/// The bytes a room section's framing takes: id, padded size, name.
pub const FRAMING: usize = 1 + 5 + 1 + NAME.len();

/// The bytes CODE and the room after it take together, for a CODE section of
/// `len` bytes (its framing included): a quarter more and 64 KiB, rounded up
/// to a step of quarter powers of two. A patch that grows CODE within a
/// step leaves what follows where it was, as a full link of its objects does.
pub fn code_span(len: usize) -> usize {
    let wanted = len + len / 4 + (64 << 10);
    let power = wanted.next_power_of_two() / 2;
    (4..=8).map(|quarters| power / 4 * quarters).find(|&span| span >= wanted).unwrap_or(wanted)
}

/// Where the heap starts in an `--incremental` image whose data runs from
/// `start` to `end`: past room for a re-placing patch to place new data in,
/// a quarter of the data more and 64 KiB, in the steps of [`code_span`] and
/// 16-byte aligned. Data that grows within a step leaves the heap where a
/// full link puts it.
pub fn memory_end(start: u64, end: u64) -> u64 {
    let span = code_span(usize::try_from(end.saturating_sub(start)).unwrap_or(usize::MAX)) as u64;
    (start + span).next_multiple_of(16)
}

/// The zeros in the room after a CODE section of `len` bytes.
pub fn code_room(len: usize) -> usize {
    code_span(len) - len - FRAMING
}

fn push_room(out: &mut Vec<u8>, size: usize) {
    // The section's payload: the name, then zeros; its size padded too.
    let contents = 1 + NAME.len() + size;
    out.push(0);
    out.extend(padded(contents as u32));
    out.push(NAME.len() as u8);
    out.extend(NAME.as_bytes());
    out.resize(out.len() + size, 0);
}

/// Copy section `s` with its size field, and for DATA the count that
/// starts the payload, padded to five bytes.
fn push_padded(out: &mut Vec<u8>, image: &[u8], s: Section, counted: bool) -> Option<()> {
    let mut body = s.payload;
    let count = if counted { Some(u32::try_from(uleb(image, &mut body)?).ok()?) } else { None };
    let rest = image.get(body..s.end)?;
    let size = rest.len() + if counted { 5 } else { 0 };
    out.push(s.id);
    out.extend(padded(u32::try_from(size).ok()?));
    if let Some(count) = count {
        out.extend(padded(count));
    }
    out.extend_from_slice(rest);
    Some(())
}

/// `image` with room after the sections a re-placing patch grows, or `None`
/// if it is not an image this can lay out (one that already has room, or
/// whose sections do not fit five-byte sizes).
pub fn reserve(image: &[u8]) -> Option<Vec<u8>> {
    let sections = sections(image)?;
    let is_room = |s: &Section| s.id == 0 && custom_name(image, *s).is_some_and(|(name, _)| name == NAME.as_bytes());
    if sections.iter().any(is_room) {
        return None;
    }
    let code = sections.iter().position(|s| s.id == 10)?;
    let room_total: usize = sections.iter().map(|s| s.end - s.start).sum::<usize>() / 2;
    let mut out = Vec::with_capacity(image.len() + room_total + (1 << 20));
    out.extend_from_slice(&image[..8]);
    let prefix = sections[code].start - 8;
    for (i, &s) in sections.iter().enumerate() {
        if i == code {
            push_room(&mut out, room(Kind::Prefix, prefix));
        }
        match s.id {
            10 => {
                // CODE's count stays as it is: debug info and other code
                // offsets count from the payload's start, the count included.
                let before = out.len();
                push_padded(&mut out, image, s, false)?;
                let room = code_room(out.len() - before);
                push_room(&mut out, room);
                // A module with no data gets an empty DATA, for a patch to
                // add segments to.
                if !sections.iter().any(|s| s.id == 11) {
                    out.push(11);
                    out.extend(padded(5));
                    out.extend(padded(0));
                    push_room(&mut out, room_size(5));
                }
            }
            11 => {
                push_padded(&mut out, image, s, true)?;
                push_room(&mut out, room(Kind::Grown, s.end - s.payload));
            }
            0 => match custom_name(image, s)?.0 {
                b".debug_info" | b".debug_str" => {
                    push_padded(&mut out, image, s, false)?;
                    push_room(&mut out, room(Kind::Grown, s.end - s.payload));
                }
                name if name.starts_with(b".debug_") => {
                    push_padded(&mut out, image, s, false)?;
                    push_room(&mut out, room(Kind::Appended, s.end - s.payload));
                }
                _ => out.extend_from_slice(&image[s.start..s.end]),
            },
            _ => out.extend_from_slice(&image[s.start..s.end]),
        }
    }
    u32::try_from(out.len()).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests;
