//! APS2 encoding for Android's packed dynamic relocation tables.
use anyhow::{Context, Result, ensure};
use bald_binary_write::write_sleb128 as sleb;

pub const SHT_REL: u32 = 0x6000_0001;
pub const SHT_RELA: u32 = 0x6000_0002;
pub const DT_REL: i64 = 0x6000_000f;
pub const DT_RELSZ: i64 = 0x6000_0010;
pub const DT_RELA: i64 = 0x6000_0011;
pub const DT_RELASZ: i64 = 0x6000_0012;

/// Three signed 64-bit LEBs per record, plus the header. Reserving this
/// bound keeps address assignment independent of the final deltas. Only
/// the encoded prefix is exposed to loaders and section readers.
pub fn bound(count: u64) -> u64 {
    count * 30 + 44
}

fn read_sleb(bytes: &[u8], cursor: &mut usize) -> Result<i64> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *bytes
            .get(*cursor)
            .context("truncated APS2 relocation table")?;
        *cursor += 1;
        if shift == 63 {
            ensure!(byte == 0 || byte == 0x7f, "overflowing APS2 integer");
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            if byte & 0x40 != 0 && shift < 63 {
                value |= u64::MAX << (shift + 7);
            }
            return Ok(value as i64);
        }
    }
    anyhow::bail!("overflowing APS2 integer")
}

// Finalization only needs integer boundaries. Find the first clear continuation
// bit in a bounded word; only a tenth byte needs signed-overflow validation.
#[inline]
fn skip_sleb(bytes: &[u8], cursor: &mut usize) -> Result<()> {
    let tail = bytes
        .get(*cursor..)
        .context("truncated APS2 relocation table")?;
    let first = *tail.first().context("truncated APS2 relocation table")?;
    if first & 0x80 == 0 {
        *cursor += 1;
        return Ok(());
    }
    if let Some(word) = tail.first_chunk::<8>() {
        let ends = !u64::from_le_bytes(*word) & 0x8080_8080_8080_8080;
        if ends != 0 {
            *cursor += (ends.trailing_zeros() / 8 + 1) as usize;
            return Ok(());
        }
        return skip_long_sleb(bytes, cursor);
    }
    // Near the slice end, retain the bounded reader's exact diagnostics.
    read_sleb(bytes, cursor).map(|_| ())
}

// The first eight bytes are known continuation bytes.
#[inline]
fn skip_long_sleb(bytes: &[u8], cursor: &mut usize) -> Result<()> {
    *cursor += 8;
    let ninth = *bytes
        .get(*cursor)
        .context("truncated APS2 relocation table")?;
    *cursor += 1;
    if ninth & 0x80 == 0 {
        return Ok(());
    }
    let tenth = *bytes
        .get(*cursor)
        .context("truncated APS2 relocation table")?;
    *cursor += 1;
    ensure!(tenth == 0 || tenth == 0x7f, "overflowing APS2 integer");
    Ok(())
}

fn word(bytes: &[u8], at: usize, width: usize) -> u64 {
    match width {
        4 => u64::from(u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())),
        8 => u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()),
        _ => unreachable!("APS2 input words are four or eight bytes"),
    }
}

/// The ordinary writer supplies little-endian ELF records, before its
/// final target-endian conversion. APS2 itself has no target byte order.
pub fn encode(raw: &[u8], wide: bool, rela: bool) -> Result<Vec<u8>> {
    let width = if wide { 8 } else { 4 };
    let stride = width * if rela { 3 } else { 2 };
    ensure!(
        raw.len().is_multiple_of(stride),
        "partial Android relocation"
    );
    let count = raw.len() / stride;
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(b"APS2");
    sleb(&mut out, count as i64);
    sleb(&mut out, 0);
    // An ungrouped run supports arbitrary symbol/type and address order.
    // Addends are deltas, including transitions back to zero.
    sleb(&mut out, count as i64);
    sleb(&mut out, if rela { 8 } else { 0 });
    let (mut offset, mut addend) = (0u64, 0i64);
    for record in raw.chunks_exact(stride) {
        let next = word(record, 0, width);
        sleb(&mut out, next.wrapping_sub(offset) as i64);
        offset = next;
        sleb(&mut out, word(record, width, width) as i64);
        if rela {
            let next = if wide {
                word(record, 2 * width, width) as i64
            } else {
                word(record, 2 * width, width) as u32 as i32 as i64
            };
            sleb(&mut out, next.wrapping_sub(addend));
            addend = next;
        }
    }
    Ok(out)
}

/// Length of a table emitted above, excluding the layout reservation.
pub fn encoded_len(bytes: &[u8], rela: bool) -> Result<usize> {
    ensure!(bytes.starts_with(b"APS2"), "missing APS2 header");
    let mut cursor = 4;
    let count = read_sleb(bytes, &mut cursor)?;
    read_sleb(bytes, &mut cursor)?;
    ensure!(
        read_sleb(bytes, &mut cursor)? == count,
        "invalid APS2 group size"
    );
    ensure!(
        read_sleb(bytes, &mut cursor)? == if rela { 8 } else { 0 },
        "invalid APS2 flags"
    );
    ensure!(
        count >= 0 && count as usize <= bytes.len(),
        "invalid APS2 relocation count"
    );
    let mut fields = (count as usize)
        .checked_mul(if rela { 3 } else { 2 })
        .context("invalid APS2 relocation count")?;
    let mut pending = 0usize;
    while fields >= 8 {
        let Some(word) = bytes[cursor..].first_chunk::<8>() else {
            break;
        };
        let ends = !u64::from_le_bytes(*word) & 0x8080_8080_8080_8080;
        if ends != 0 {
            if pending != 0 {
                let length = pending + (ends.trailing_zeros() / 8 + 1) as usize;
                ensure!(length <= 10, "overflowing APS2 integer");
                if length == 10 {
                    let terminal = word[9 - pending];
                    ensure!(
                        terminal == 0 || terminal == 0x7f,
                        "overflowing APS2 integer"
                    );
                }
            }
            // Every integer wholly inside this word fits in i64. Count
            // byte lanes, and carry the unfinished suffix into the next word.
            fields -= ((ends >> 7).wrapping_mul(0x0101_0101_0101_0101) >> 56) as usize;
            pending = (ends.leading_zeros() / 8) as usize;
        } else if pending == 0 {
            // At a boundary, consume a long integer directly instead of
            // carrying it through another word. This also checks its sign.
            skip_long_sleb(bytes, &mut cursor)?;
            fields -= 1;
            continue;
        } else {
            pending += 8;
            ensure!(pending < 10, "overflowing APS2 integer");
        }
        cursor += 8;
    }
    // Resume the bounded reader at the unfinished integer's start, including
    // when a truncated final word stopped the bulk scan.
    cursor -= pending;
    for _ in 0..fields {
        skip_sleb(bytes, &mut cursor)?;
    }
    Ok(cursor)
}

/// Repair the final ELF section header once its encoded size is known.
pub fn set_section_size(
    image: &mut [u8],
    shoff: usize,
    index: usize,
    wide: bool,
    big: bool,
    size: u64,
) -> Result<()> {
    let stride = if wide { 64 } else { 40 };
    let field = if wide { 32 } else { 20 };
    let width = if wide { 8 } else { 4 };
    let at = shoff
        .checked_add(
            index
                .checked_mul(stride)
                .context("section header overflow")?,
        )
        .and_then(|at| at.checked_add(field))
        .context("section header overflow")?;
    let bytes = image
        .get_mut(at..at + width)
        .context("missing packed relocation header")?;
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = (size >> ((if big { width - i - 1 } else { i }) * 8)) as u8;
    }
    Ok(())
}

pub fn pack_into(
    image: &mut [u8],
    offset: u64,
    reservation: u64,
    count: u64,
    wide: bool,
    rela: bool,
) -> Result<u64> {
    let stride = (if wide { 8 } else { 4 }) * if rela { 3 } else { 2 };
    let start = offset as usize;
    let end = start + count as usize * stride;
    let packed = encode(&image[start..end], wide, rela)?;
    ensure!(
        packed.len() as u64 <= reservation,
        "APS2 reservation exceeded"
    );
    let destination = &mut image[start..start + reservation as usize];
    let (encoded, padding) = destination.split_at_mut(packed.len());
    encoded.copy_from_slice(&packed);
    padding.fill(0);
    Ok(packed.len() as u64)
}

pub fn finalize_header(
    image: &mut [u8],
    section: (u64, u64),
    shoff: usize,
    index: usize,
    wide: bool,
    big: bool,
    rela: bool,
) -> Result<()> {
    let (offset, reservation) = section;
    let size = encoded_len(
        &image[offset as usize..(offset + reservation) as usize],
        rela,
    )?;
    set_section_size(image, shoff, index, wide, big, size as u64)
}

pub fn section_type(rela: bool) -> u32 {
    if rela { SHT_RELA } else { SHT_REL }
}

pub fn finalize_headers(
    image: &mut [u8],
    sections: &[bald_layout_merge_types::OutputSection],
    order: &[bald_layout_merge_types::OutputSectionId],
    shoff: usize,
    format: (bool, bool, bool),
) -> Result<()> {
    let (wide, big, rela) = format;
    for (index, id) in order.iter().enumerate() {
        let section = &sections[id.index()];
        if matches!(section.sh_type, SHT_REL | SHT_RELA) {
            finalize_header(
                image,
                (section.offset.get(), section.size),
                shoff,
                index + 1,
                wide,
                big,
                rela,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn negative_deltas_and_extreme_addends_round_trip() {
        let mut raw = Vec::new();
        for (address, info, addend) in [
            (4096u64, 8u64, i64::MAX),
            (8, 0x0001_0000_0001, i64::MIN),
            (16, 8, 0),
        ] {
            raw.extend_from_slice(&address.to_le_bytes());
            raw.extend_from_slice(&info.to_le_bytes());
            raw.extend_from_slice(&addend.to_le_bytes());
        }
        let encoded = encode(&raw, true, true).unwrap();
        assert!(encoded.len() as u64 <= bound(3));
        let mut cursor = 4;
        assert_eq!(read_sleb(&encoded, &mut cursor).unwrap(), 3);
        assert_eq!(read_sleb(&encoded, &mut cursor).unwrap(), 0);
        assert_eq!(read_sleb(&encoded, &mut cursor).unwrap(), 3);
        assert_eq!(read_sleb(&encoded, &mut cursor).unwrap(), 8);
        let (mut address, mut addend) = (0u64, 0i64);
        for record in raw.as_chunks::<24>().0 {
            address = address.wrapping_add(read_sleb(&encoded, &mut cursor).unwrap() as u64);
            assert_eq!(address, word(record, 0, 8));
            assert_eq!(
                read_sleb(&encoded, &mut cursor).unwrap() as u64,
                word(record, 8, 8)
            );
            addend = addend.wrapping_add(read_sleb(&encoded, &mut cursor).unwrap());
            assert_eq!(addend as u64, word(record, 16, 8));
        }
        assert_eq!(encoded_len(&encoded, true).unwrap(), encoded.len());
    }
}
