//! Header-only lookup of embedded IR, without decoding native symbols.
use bald_binary_read::{read_u16_le as u16_at, read_u32_le as u32_at};

/// Bare or embedded IR consumed by LTO, excluding a fat object's native body.
pub fn lto_bitcode(data: &[u8]) -> Option<&[u8]> {
    if data.starts_with(b"BC\xc0\xde") || data.starts_with(&[0xde, 0xc0, 0x17, 0x0b]) {
        Some(data)
    } else {
        fat_lto_bitcode(data)
    }
}

/// A long section name's string-table offset, after the header's first
/// `/`: decimal, or past 9,999,999 another `/` and six base-64 digits, as
/// MSVC and LLVM write it.
pub fn long_name_offset(text: &str) -> Option<usize> {
    let Some(digits) = text.strip_prefix('/') else {
        return text.parse().ok();
    };
    digits.bytes().try_fold(0usize, |offset, digit| {
        let value = match digit {
            b'A'..=b'Z' => digit - b'A',
            b'a'..=b'z' => digit - b'a' + 26,
            b'0'..=b'9' => digit - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        offset.checked_mul(64)?.checked_add(usize::from(value))
    })
}

/// The bitcode payload of a COFF `.llvm.lto` section, including bigobj and
/// both long-name encodings. Native objects need no allocations or symbols.
pub fn fat_lto_bitcode(data: &[u8]) -> Option<&[u8]> {
    let (start, count, symbols, symbol_count, symbol_size) =
        if data.starts_with(&[0, 0, 0xff, 0xff]) {
            if u16_at(data, 4)? != 2 {
                return None;
            }
            (
                56usize,
                u32_at(data, 44)? as usize,
                u32_at(data, 48)? as usize,
                u32_at(data, 52)? as usize,
                20usize,
            )
        } else {
            (
                20usize.checked_add(usize::from(u16_at(data, 16)?))?,
                usize::from(u16_at(data, 2)?),
                u32_at(data, 8)? as usize,
                u32_at(data, 12)? as usize,
                18usize,
            )
        };
    let headers = data.get(start..start.checked_add(count.checked_mul(40)?)?)?;
    let strings = symbols.checked_add(symbol_count.checked_mul(symbol_size)?)?;
    for header in headers.as_chunks::<40>().0 {
        let end = header[..8].iter().position(|&byte| byte == 0).unwrap_or(8);
        let raw = &header[..end];
        let Some(offset) = raw
            .strip_prefix(b"/")
            .and_then(|name| std::str::from_utf8(name).ok())
            .and_then(long_name_offset)
        else {
            continue;
        };
        let at = strings.checked_add(offset)?;
        if data.get(at..at.checked_add(10)?) != Some(b".llvm.lto\0") {
            continue;
        }
        let at = u32_at(header, 20)? as usize;
        let size = u32_at(header, 16)? as usize;
        let bitcode = data.get(at..at.checked_add(size)?)?;
        return (bitcode.starts_with(b"BC\xc0\xde")
            || bitcode.starts_with(&[0xde, 0xc0, 0x17, 0x0b]))
        .then_some(bitcode);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::fat_lto_bitcode;

    #[test]
    fn embedded_ir_lookup_checks_long_names_bigobj_and_payload_bounds() {
        for big in [false, true] {
            for encoded in [false, true] {
                let start = if big { 56 } else { 20 };
                let payload = start + 40;
                let strings = payload + 8;
                let mut data = vec![0u8; strings + 14];
                if big {
                    data[..6].copy_from_slice(&[0, 0, 0xff, 0xff, 2, 0]);
                    data[44..48].copy_from_slice(&1u32.to_le_bytes());
                    data[48..52].copy_from_slice(&(strings as u32).to_le_bytes());
                } else {
                    data[..4].copy_from_slice(&[0x64, 0x86, 1, 0]);
                    data[8..12].copy_from_slice(&(strings as u32).to_le_bytes());
                }
                if encoded {
                    data[start..start + 8].copy_from_slice(b"//AAAAAE");
                } else {
                    data[start..start + 2].copy_from_slice(b"/4");
                }
                data[start + 16..start + 20].copy_from_slice(&8u32.to_le_bytes());
                data[start + 20..start + 24].copy_from_slice(&(payload as u32).to_le_bytes());
                data[payload..payload + 4].copy_from_slice(b"BC\xc0\xde");
                data[strings..strings + 4].copy_from_slice(&14u32.to_le_bytes());
                data[strings + 4..].copy_from_slice(b".llvm.lto\0");
                assert_eq!(fat_lto_bitcode(&data), Some(&data[payload..payload + 8]));
                data[start + 16..start + 20].copy_from_slice(&u32::MAX.to_le_bytes());
                assert_eq!(fat_lto_bitcode(&data), None);
                data[start + 16..start + 20].copy_from_slice(&8u32.to_le_bytes());
                data[payload] = 0;
                assert_eq!(fat_lto_bitcode(&data), None);
            }
        }
    }
}
