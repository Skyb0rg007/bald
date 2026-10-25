//! Locate CIE absolute personality encodings before introducing GOT indirection.
#![forbid(unsafe_code)]

fn leb(bytes: &[u8], cursor: &mut usize) -> Option<()> {
    for _ in 0..10 {
        let byte = *bytes.get(*cursor)?;
        *cursor += 1;
        if byte & 0x80 == 0 {
            return Some(());
        }
    }
    None
}
fn length(bytes: &[u8], cursor: &mut usize) -> Option<usize> {
    let mut value = 0usize;
    for shift in (0..70).step_by(7) {
        let byte = *bytes.get(*cursor)?;
        *cursor += 1;
        let scale = 1usize.checked_shl(shift)?;
        value = value.checked_add(usize::from(byte & 0x7f).checked_mul(scale)?)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}
/// The encoding byte and pointer field of a 64-bit absolute personality.
/// This reads only CIEs, and accepts the same version 1/3 augmentation forms
/// as the existing .eh_frame reader. Other encodings retain their own path.
pub fn absolute(cie: &[u8]) -> Option<(usize, usize)> {
    if cie.get(4..8)? != [0; 4] {
        return None;
    }
    let version = *cie.get(8)?;
    if !matches!(version, 1 | 3) {
        return None;
    }
    let end = 9 + cie.get(9..)?.iter().position(|&byte| byte == 0)?;
    let augmentation = &cie[9..end];
    let mut cursor = end + 1;
    leb(cie, &mut cursor)?;
    leb(cie, &mut cursor)?;
    if version == 1 {
        cie.get(cursor)?;
        cursor += 1;
    } else {
        leb(cie, &mut cursor)?;
    }
    let sized = augmentation.first() == Some(&b'z');
    let bounded = if sized {
        let size = length(cie, &mut cursor)?;
        cie.get(..cursor.checked_add(size)?)?
    } else {
        cie
    };
    let mut personality = None;
    for &code in &augmentation[usize::from(sized)..] {
        match code {
            b'L' | b'R' => {
                bounded.get(cursor)?;
                cursor += 1;
            }
            b'S' | b'B' | b'G' => {}
            b'P' => {
                let encoding = *bounded.get(cursor)?;
                if !matches!(encoding, 0 | 4) {
                    return None;
                }
                bounded.get(cursor + 1..cursor + 9)?;
                personality.get_or_insert((cursor, cursor + 1));
                cursor += 9;
            }
            _ => return None,
        }
    }
    personality
}
/// Sorted input coordinates, built once for a section's scan.
pub fn fields(section: &[u8], big: bool) -> Vec<(usize, usize)> {
    let mut result = Vec::new();
    let mut cursor = 0;
    while let Some(header) = section.get(cursor..cursor + 4) {
        let header: [u8; 4] = header.try_into().unwrap();
        let length = if big {
            u32::from_be_bytes(header)
        } else {
            u32::from_le_bytes(header)
        };
        if length == 0 || length == u32::MAX {
            break;
        }
        let Some(end) = cursor.checked_add(4 + length as usize) else {
            break;
        };
        let Some(record) = section.get(cursor..end) else {
            break;
        };
        if let Some((encoding, field)) = absolute(record) {
            result.push((cursor + field, cursor + encoding));
        }
        cursor = end;
    }
    result
}
