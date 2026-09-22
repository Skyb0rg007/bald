use anyhow::{Context, Result, bail};
use bald_elf_abi::Rela;
use std::mem::MaybeUninit;

/// Record count of a CREL table, validated against its size.
pub(super) fn count(bytes: &[u8]) -> Result<usize> {
    let mut rest = bytes;
    let header = leb(&mut rest, false)?;
    let count = usize::try_from(header >> 3).context("CREL count exceeds address space")?;
    // Every record consumes at least one byte. Check before allocating.
    if count > rest.len() {
        bail!("truncated CREL records");
    }
    Ok(count)
}

// LLVM Object/ELF.h decodeCrel: the header carries count, addend presence,
// and offset scale. Records delta-code offset, symbol, type, and addend.
/// Decode into `out`, which must hold exactly `count(bytes)` records, and
/// return the largest symbol index seen.
pub(super) fn decode_into(mut bytes: &[u8], out: &mut [MaybeUninit<Rela>]) -> Result<u32> {
    let header = leb(&mut bytes, false)?;
    let count = usize::try_from(header >> 3).context("CREL count exceeds address space")?;
    if count != out.len() {
        bail!("CREL record count changed");
    }
    let addends = header & 4 != 0;
    let flags = if addends { 3 } else { 2 };
    let scale = (header & 3) as u32;
    let (mut offset, mut symbol, mut kind, mut addend) = (0u64, 0u32, 0u32, 0u64);
    let mut max_symbol = 0u32;
    for slot in out {
        let (&first, rest) = bytes.split_first().context("truncated CREL record")?;
        bytes = rest;
        let mut delta = u64::from(first & 0x7f) >> flags;
        if first & 0x80 != 0 {
            delta |= leb(&mut bytes, false)?.wrapping_shl(7 - flags);
        }
        offset = offset.wrapping_add(delta);
        if first & 1 != 0 {
            symbol = symbol.wrapping_add(leb(&mut bytes, true)? as u32);
            max_symbol = max_symbol.max(symbol);
        }
        if first & 2 != 0 {
            kind = kind.wrapping_add(leb(&mut bytes, true)? as u32);
        }
        if addends && first & 4 != 0 {
            addend = addend.wrapping_add(leb(&mut bytes, true)?);
        }
        slot.write(Rela {
            r_offset: offset.wrapping_shl(scale),
            r_info: (u64::from(symbol) << 32) | u64::from(kind),
            r_addend: addend as i64,
        });
    }
    if !bytes.is_empty() {
        bail!("trailing bytes in CREL table");
    }
    Ok(max_symbol)
}

#[cfg(test)]
fn decode(bytes: &[u8]) -> Result<Vec<Rela>> {
    let mut out = vec![MaybeUninit::uninit(); count(bytes)?];
    decode_into(bytes, &mut out)?;
    // SAFETY: decode_into initialized every record or returned an error.
    Ok(out
        .into_iter()
        .map(|rela| unsafe { rela.assume_init() })
        .collect())
}

#[inline]
fn leb(bytes: &mut &[u8], signed: bool) -> Result<u64> {
    // Most deltas fit one byte.
    if let Some((&byte, rest)) = bytes.split_first()
        && byte & 0x80 == 0
    {
        *bytes = rest;
        let mut value = u64::from(byte);
        if signed && byte & 0x40 != 0 {
            value |= u64::MAX << 7;
        }
        return Ok(value);
    }
    leb_long(bytes, signed)
}

#[cold]
fn leb_long(bytes: &mut &[u8], signed: bool) -> Result<u64> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let (&byte, rest) = bytes.split_first().context("truncated CREL LEB128 value")?;
        *bytes = rest;
        let payload = byte & 0x7f;
        if shift == 63
            && if signed {
                payload != 0 && payload != 0x7f
            } else {
                payload > 1
            }
        {
            bail!("CREL LEB128 value overflows 64 bits");
        }
        value |= u64::from(payload) << shift;
        if byte & 0x80 == 0 {
            if signed && byte & 0x40 != 0 && shift < 63 {
                value |= u64::MAX << (shift + 7);
            }
            return Ok(value);
        }
    }
    bail!("unterminated CREL LEB128 value")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn delta_flags_scale_and_negative_addends() {
        // Three addend-bearing records, offsets scaled by four.
        let relas = decode(&[30, 7, 2, 4, 0x7c, 9, 0x7f, 0x8e, 1, 0x7d, 8]).unwrap();
        assert_eq!(
            relas
                .iter()
                .map(|r| (r.r_offset, r.sym(), r.rtype(), r.r_addend))
                .collect::<Vec<_>>(),
            [(0, 2, 4, -4), (4, 1, 4, -4), (72, 1, 1, 4)]
        );
    }
    #[test]
    fn malformed_counts_and_leb_values_are_errors() {
        for bytes in [
            &[][..],
            &[0x80],
            &[20, 7],
            &[12, 7, 0x80],
            &[0, 1],
            &[0xff; 11],
        ] {
            assert!(decode(bytes).is_err(), "{bytes:?}");
        }
    }
    #[test]
    fn no_addends_and_wrapping_symbol_deltas() {
        let r = decode(&[16, 3, 0x7f, 1, 5, 1]).unwrap();
        assert_eq!(
            (r[0].sym(), r[1].sym(), r[1].r_offset, r[1].r_addend),
            (u32::MAX, 0, 1, 0)
        );
    }
}
