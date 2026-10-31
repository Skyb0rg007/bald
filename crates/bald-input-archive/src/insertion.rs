//! GNU armap name order, independent of member extraction and object symtabs.
pub fn gnu(data: &[u8], wide: bool) -> Option<Vec<Vec<u8>>> {
    let width = if wide { 8 } else { 4 };
    let mut count = 0usize;
    for &byte in data.get(..width)? {
        count = count.checked_mul(256)?.checked_add(byte as usize)?;
    }
    let start = count.checked_add(1)?.checked_mul(width)?;
    let mut bytes = data.get(start..)?;
    let mut names = Vec::with_capacity(count.min(bytes.len()));
    for _ in 0..count {
        let end = bytes.iter().position(|b| *b == 0)?;
        names.push(bytes[..end].to_vec());
        bytes = &bytes[end + 1..];
    }
    Some(names)
}

pub fn bsd(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    for little in [true, false] {
        if let Some(names) = bsd_endian(data, little) {
            return Some(names);
        }
    }
    None
}
fn bsd_endian(data: &[u8], little: bool) -> Option<Vec<Vec<u8>>> {
    let word = |at: usize| -> Option<usize> {
        let bytes = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        } as usize)
    };
    let size = word(0)?;
    if size % 8 != 0 {
        return None;
    }
    let end = 4usize.checked_add(size)?;
    let strings = data.get(end.checked_add(4)?..end.checked_add(4)?.checked_add(word(end)?)?)?;
    let mut names = Vec::new();
    for row in (4..end).step_by(8) {
        let bytes = strings.get(word(row)?..)?;
        let len = bytes.iter().position(|b| *b == 0)?;
        names.push(bytes[..len].to_vec());
    }
    Some(names)
}
#[cfg(test)]
mod tests {
    use super::{bsd, gnu};
    #[test]
    fn gnu_widths_preserve_index_order_and_reject_truncation() {
        for wide in [false, true] {
            let mut bytes = Vec::new();
            for value in [2u64, 100, 80] {
                if wide {
                    bytes.extend(value.to_be_bytes());
                } else {
                    bytes.extend((value as u32).to_be_bytes());
                }
            }
            bytes.extend(b"second\0first\0");
            assert_eq!(
                gnu(&bytes, wide).unwrap(),
                [b"second".to_vec(), b"first".to_vec()]
            );
            bytes.pop();
            assert!(gnu(&bytes, wide).is_none());
        }
    }
    #[test]
    fn bsd_endianness_and_string_offsets() {
        for little in [false, true] {
            let mut bytes = Vec::new();
            for value in [16u32, 6, 100, 0, 80, 13] {
                bytes.extend(if little {
                    value.to_le_bytes()
                } else {
                    value.to_be_bytes()
                });
            }
            bytes.extend(b"first\0second\0");
            assert_eq!(
                bsd(&bytes).unwrap(),
                [b"second".to_vec(), b"first".to_vec()]
            );
        }
    }
}
