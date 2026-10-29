//! Decoding of `SHT_CREL`, LLVM's compact relocation tables.

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_error::implementation::integer_context as int_context;
use bald_reloc_records::CompactRela;
use std::mem::MaybeUninit;

/// Why a CREL table failed to decode. The hot loop carries this one-byte
/// error instead of an `anyhow` value, so its cursor stays in a register.
#[derive(Clone, Copy, Debug)]
enum Malformed {
    TruncatedLeb,
    LebOverflow,
    UnterminatedLeb,
    TruncatedRecords,
    TruncatedRecord,
    CountChanged,
    TrailingBytes,
    WideRecord,
}

impl std::fmt::Display for Malformed {
    #[cold]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TruncatedLeb => "truncated CREL LEB128 value",
            Self::LebOverflow => "CREL LEB128 value overflows 64 bits",
            Self::UnterminatedLeb => "unterminated CREL LEB128 value",
            Self::TruncatedRecords => "truncated CREL records",
            Self::TruncatedRecord => "truncated CREL record",
            Self::CountChanged => "CREL record count changed",
            Self::TrailingBytes => "trailing bytes in CREL table",
            Self::WideRecord => "CREL record requires full-width storage",
        })
    }
}

impl std::error::Error for Malformed {}

/// Record count of a CREL table, validated against its size.
pub fn count(bytes: &[u8]) -> Result<usize> {
    let mut pos = 0;
    let header = leb(bytes, &mut pos, false)?;
    let count = usize::try_from(header >> 3)
        .map_err(|e| int_context(e, "CREL count exceeds address space"))?;
    // Every record consumes at least one byte. Check before allocating.
    if count > bytes.len() - pos {
        return Err(Malformed::TruncatedRecords.into());
    }
    Ok(count)
}

// LLVM Object/ELF.h decodeCrel: the header carries count, addend presence,
// and offset scale. Records delta-code offset, symbol, type, and addend.
/// Decode into `out`, which must hold exactly `count(bytes)` records, and
/// return the largest symbol index seen.
pub fn decode_into(bytes: &[u8], out: &mut [MaybeUninit<Rela>]) -> Result<u32> {
    let mut pos = 0;
    let header = leb(bytes, &mut pos, false)?;
    let count = usize::try_from(header >> 3)
        .map_err(|e| int_context(e, "CREL count exceeds address space"))?;
    if count != out.len() {
        return Err(Malformed::CountChanged.into());
    }
    Ok(decode_records(bytes, pos, header, out, Ok)?)
}

/// Try compact output. `None` requires decoding the complete original table
/// with `decode_into`; it never authorizes accepting a partially checked table.
pub fn try_decode_compact_into(
    bytes: &[u8],
    out: &mut [MaybeUninit<CompactRela>],
) -> Result<Option<u32>> {
    let mut pos = 0;
    let header = leb(bytes, &mut pos, false)?;
    let count = usize::try_from(header >> 3)
        .map_err(|e| int_context(e, "CREL count exceeds address space"))?;
    if count != out.len() {
        return Err(Malformed::CountChanged.into());
    }
    match decode_records(bytes, pos, header, out, |record| {
        CompactRela::encode(record).ok_or(Malformed::WideRecord)
    }) {
        Ok(maximum) => Ok(Some(maximum)),
        Err(Malformed::WideRecord) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// The record loop. A by-value index rather than a `&mut &[u8]` cursor: the
/// slice form made every LEB128 read store the cursor back to the stack.
#[inline(always)]
fn decode_records<T>(
    bytes: &[u8],
    mut pos: usize,
    header: u64,
    out: &mut [MaybeUninit<T>],
    mut convert: impl FnMut(Rela) -> Result<T, Malformed>,
) -> Result<u32, Malformed> {
    let addends = header & 4 != 0;
    let flags = if addends { 3 } else { 2 };
    let scale = (header & 3) as u32;
    let (mut offset, mut symbol, mut kind, mut addend) = (0u64, 0u32, 0u32, 0u64);
    let mut max_symbol = 0u32;
    for slot in out {
        let Some(&first) = bytes.get(pos) else {
            return Err(Malformed::TruncatedRecord);
        };
        pos += 1;
        let mut delta = u64::from(first & 0x7f) >> flags;
        if first & 0x80 != 0 {
            delta |= leb(bytes, &mut pos, false)?.wrapping_shl(7 - flags);
        }
        offset = offset.wrapping_add(delta);
        if first & 1 != 0 {
            symbol = symbol.wrapping_add(leb(bytes, &mut pos, true)? as u32);
            max_symbol = max_symbol.max(symbol);
        }
        if first & 2 != 0 {
            kind = kind.wrapping_add(leb(bytes, &mut pos, true)? as u32);
        }
        if addends && first & 4 != 0 {
            addend = addend.wrapping_add(leb(bytes, &mut pos, true)?);
        }
        slot.write(convert(Rela {
            r_offset: offset.wrapping_shl(scale),
            r_info: (u64::from(symbol) << 32) | u64::from(kind),
            r_addend: addend as i64,
        })?);
    }
    if pos != bytes.len() {
        return Err(Malformed::TrailingBytes);
    }
    Ok(max_symbol)
}

/// Whether the table's records carry explicit addends (RELA rather than
/// REL semantics).
pub fn has_addends(bytes: &[u8]) -> Result<bool> {
    Ok(leb(bytes, &mut 0, false)? & 4 != 0)
}

/// Decode a whole table.
pub fn decode(bytes: &[u8]) -> Result<Vec<Rela>> {
    let mut out = vec![MaybeUninit::uninit(); count(bytes)?];
    decode_into(bytes, &mut out)?;
    // SAFETY: decode_into initialized every record or returned an error.
    Ok(out
        .into_iter()
        .map(|rela| unsafe { rela.assume_init() })
        .collect())
}

/// Read one LEB128 value at `pos`, advancing it. Most deltas fit one byte.
#[inline(always)]
fn leb(bytes: &[u8], pos: &mut usize, signed: bool) -> Result<u64, Malformed> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let Some(&byte) = bytes.get(*pos) else {
            return Err(Malformed::TruncatedLeb);
        };
        *pos += 1;
        let payload = byte & 0x7f;
        if shift == 63
            && if signed {
                payload != 0 && payload != 0x7f
            } else {
                payload > 1
            }
        {
            return Err(Malformed::LebOverflow);
        }
        value |= u64::from(payload) << shift;
        if byte & 0x80 == 0 {
            if signed && byte & 0x40 != 0 && shift < 63 {
                value |= u64::MAX << (shift + 7);
            }
            return Ok(value);
        }
        shift += 7;
        if shift > 63 {
            return Err(Malformed::UnterminatedLeb);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "component performance measurement"]
    fn benchmark_decode_records() {
        use std::{hint::black_box, time::Instant};
        for (count, iterations) in [(0usize, 20000), (1, 10000), (32, 1000), (65536, 10)] {
            for (shape, addends) in [
                ("stable", true),
                ("small", true),
                ("unsigned", true),
                ("long", true),
                ("wide", true),
                ("small", false),
            ] {
                let mut state = 0x0078_324a_bc91_u64;
                let rows: Vec<_> = (0..count)
                    .map(|i| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        let offset = i as u64
                            * match shape {
                                "unsigned" => 4096,
                                "wide" => 1 << 40,
                                _ => 8,
                            };
                        let (sym, kind, addend) = match shape {
                            "stable" | "unsigned" => (1, 8, -4),
                            "long" => (state as u32, (state >> 32) as u32, i64::from(state as i32)),
                            "wide" => (state as u32, (state >> 32) as u32, state as i64),
                            _ => (
                                i as u32,
                                (i % 7) as u32,
                                if i.is_multiple_of(2) { -4 } else { 4 },
                            ),
                        };
                        (offset, sym, kind, if addends { addend } else { 0 })
                    })
                    .collect();
                let bytes = encode(&rows, addends, 0);
                let expected_max = rows.iter().map(|r| r.1).max().unwrap_or(0);
                for compact in [false, true] {
                    if compact && shape == "wide" {
                        continue;
                    }
                    let mut full = vec![MaybeUninit::uninit(); if compact { 0 } else { count }];
                    let mut small = vec![MaybeUninit::uninit(); if compact { count } else { 0 }];
                    let mut run = || {
                        if compact {
                            try_decode_compact_into(black_box(&bytes), black_box(&mut small))
                                .unwrap()
                                .unwrap()
                        } else {
                            decode_into(black_box(&bytes), black_box(&mut full)).unwrap()
                        }
                    };
                    assert_eq!(run(), expected_max);
                    let actual: Vec<_> = if compact {
                        small
                            .iter()
                            .map(|r| {
                                // SAFETY: the successful complete compact decode initialized every row.
                                let r = unsafe { r.assume_init_ref() }.decode();
                                (r.r_offset, r.sym(), r.rtype(), r.r_addend)
                            })
                            .collect()
                    } else {
                        full.iter()
                            .map(|r| {
                                // SAFETY: the successful complete full decode initialized every row.
                                let r = unsafe { r.assume_init_ref() };
                                (r.r_offset, r.sym(), r.rtype(), r.r_addend)
                            })
                            .collect()
                    };
                    assert_eq!(actual, rows);
                    let fingerprint = rows.iter().fold(0u64, |h, &(o, s, t, a)| {
                        [o, u64::from(s), u64::from(t), a as u64]
                            .into_iter()
                            .fold(h, |h, v| h.wrapping_mul(31).wrapping_add(v))
                    });
                    let start = Instant::now();
                    for _ in 0..iterations {
                        black_box(if compact {
                            try_decode_compact_into(black_box(&bytes), black_box(&mut small))
                                .unwrap()
                                .unwrap()
                        } else {
                            decode_into(black_box(&bytes), black_box(&mut full)).unwrap()
                        });
                    }
                    let ns = start.elapsed().as_nanos();
                    println!(
                        "BENCH {{\"case\":\"{count}-{shape}-{compact}-{addends}\",\"iterations\":{iterations},\"ns\":{ns},\"records\":{count},\"bytes\":{},\"fingerprint\":{fingerprint}}}",
                        bytes.len()
                    );
                }
            }
        }
    }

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

    fn uleb(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    fn sleb(out: &mut Vec<u8>, mut value: i64) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0) {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    /// LLVM's `encodeCrel`, for round trips through every LEB128 width.
    fn encode(relas: &[(u64, u32, u32, i64)], addends: bool, shift: u64) -> Vec<u8> {
        let mut out = Vec::new();
        uleb(
            &mut out,
            (relas.len() as u64) << 3 | u64::from(addends) << 2 | shift,
        );
        let flags = if addends { 3 } else { 2 };
        let (mut offset, mut symbol, mut kind, mut addend) = (0u64, 0u32, 0u32, 0i64);
        for &(r_offset, sym, rtype, r_addend) in relas {
            let delta = (r_offset >> shift).wrapping_sub(offset);
            offset = r_offset >> shift;
            let sym_delta = sym.wrapping_sub(symbol) as i32;
            let type_delta = rtype.wrapping_sub(kind) as i32;
            let addend_delta = r_addend.wrapping_sub(addend);
            let mut first =
                delta << flags | u64::from(sym_delta != 0) | u64::from(type_delta != 0) << 1;
            if addends {
                first |= u64::from(addend_delta != 0) << 2;
            }
            if first < 0x80 {
                out.push(first as u8);
            } else {
                out.push(first as u8 | 0x80);
                uleb(&mut out, delta >> (7 - flags));
            }
            if sym_delta != 0 {
                sleb(&mut out, i64::from(sym_delta));
                symbol = sym;
            }
            if type_delta != 0 {
                sleb(&mut out, i64::from(type_delta));
                kind = rtype;
            }
            if addends && addend_delta != 0 {
                sleb(&mut out, addend_delta);
                addend = r_addend;
            }
        }
        out
    }

    #[test]
    fn round_trips_every_leb_width() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for (addends, shift) in [(true, 0), (false, 0), (true, 3), (false, 2)] {
            let mut offset = 0u64;
            let relas: Vec<_> = (0..4096)
                .map(|_| {
                    // Mostly small steps, sometimes huge ones and full-width values.
                    let width = next() % 64;
                    offset = offset.wrapping_add(next() >> (63 - width.min(62)));
                    let addend = match next() % 4 {
                        0 => -4,
                        1 => next() as i64,
                        _ => (next() % 512) as i64 - 256,
                    };
                    let sym = if next() % 8 == 0 {
                        next() as u32
                    } else {
                        (next() % 300) as u32
                    };
                    (
                        offset >> shift << shift,
                        sym,
                        (next() % 42) as u32,
                        if addends { addend } else { 0 },
                    )
                })
                .collect();
            let decoded = decode(&encode(&relas, addends, shift)).unwrap();
            let got: Vec<_> = decoded
                .iter()
                .map(|r| (r.r_offset, r.sym(), r.rtype(), r.r_addend))
                .collect();
            assert_eq!(got, relas, "addends={addends} shift={shift}");
        }
    }

    #[test]
    fn compact_decode_preserves_full_fields_and_requires_full_fallback() {
        for rows in [
            vec![],
            vec![
                (0, u32::MAX, u32::MAX, i32::MIN as i64),
                (u32::MAX as u64, 0, 0, i32::MAX as i64),
            ],
        ] {
            let bytes = encode(&rows, true, 0);
            let mut compact = vec![MaybeUninit::uninit(); rows.len()];
            let maximum = try_decode_compact_into(&bytes, &mut compact)
                .unwrap()
                .unwrap();
            assert_eq!(maximum, rows.iter().map(|row| row.1).max().unwrap_or(0));
            let got: Vec<_> = compact
                .into_iter()
                .map(|row| {
                    // SAFETY: successful complete decoding initialized every slot.
                    let row = unsafe { row.assume_init() }.decode();
                    (row.r_offset, row.sym(), row.rtype(), row.r_addend)
                })
                .collect();
            assert_eq!(got, rows);
        }
        for row in [
            (1 << 32, 0, 0, 0),
            (u64::MAX, u32::MAX, u32::MAX, i64::MIN),
            (0, 0, 0, i32::MIN as i64 - 1),
            (0, 0, 0, i32::MAX as i64 + 1),
            (0, 0, 0, i64::MAX),
        ] {
            let bytes = encode(&[row], true, 0);
            assert_eq!(
                try_decode_compact_into(&bytes, &mut [MaybeUninit::uninit()]).unwrap(),
                None
            );
            let full = decode(&bytes).unwrap();
            assert_eq!(
                (
                    full[0].r_offset,
                    full[0].sym(),
                    full[0].rtype(),
                    full[0].r_addend
                ),
                row
            );
            let mut trailing = bytes.clone();
            trailing.push(0);
            // The caller MUST fully decode after None, including trailing checks.
            assert_eq!(
                try_decode_compact_into(&trailing, &mut [MaybeUninit::uninit()]).unwrap(),
                None
            );
            assert!(decode(&trailing).is_err());
        }
        assert!(try_decode_compact_into(&[8, 0], &mut []).is_err());
        assert!(try_decode_compact_into(&[12, 7, 0x80], &mut [MaybeUninit::uninit()]).is_err());
        assert!(try_decode_compact_into(&[0, 1], &mut []).is_err());
    }
}
