/// Format-neutral failures; callers supply their own diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leb128Error {
    Truncated,
    Overflow,
    TooLong,
}

#[inline]
fn byte(bytes: &[u8], position: &mut usize) -> Result<u8, Leb128Error> {
    let byte = *bytes.get(*position).ok_or(Leb128Error::Truncated)?;
    *position += 1;
    Ok(byte)
}

/// Decode a u64, accepting padded encodings that still fit in ten bytes.
/// On failure, `position` includes every byte inspected, including the byte
/// that proves overflow or excessive length. No shift discards payload bits.
#[inline]
pub fn read_uleb128(bytes: &[u8], position: &mut usize) -> Result<u64, Leb128Error> {
    let mut value = 0u64;
    for shift in (0..=63).step_by(7) {
        let b = byte(bytes, position)?;
        let payload = u64::from(b & 0x7f);
        if shift == 63 && payload > 1 {
            return Err(Leb128Error::Overflow);
        }
        value |= payload << shift;
        if b & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Leb128Error::TooLong)
}

/// Decode an i64 with the same consumption and padding rules as `read_uleb128`.
#[inline]
pub fn read_sleb128(bytes: &[u8], position: &mut usize) -> Result<i64, Leb128Error> {
    let first = byte(bytes, position)?;
    if first & 0x80 == 0 {
        // Interpret the seven payload bits as signed without building a mask.
        return Ok(i64::from((first << 1) as i8 >> 1));
    }
    let mut value = i64::from(first & 0x7f);
    for shift in (7..=63).step_by(7) {
        let b = byte(bytes, position)?;
        let payload = i64::from(b & 0x7f);
        if shift == 63 && payload != 0 && payload != 0x7f {
            return Err(Leb128Error::Overflow);
        }
        value |= payload << shift;
        if b & 0x80 == 0 {
            let consumed = shift + 7;
            if consumed < 64 && b & 0x40 != 0 {
                value |= -1i64 << consumed;
            }
            return Ok(value);
        }
    }
    Err(Leb128Error::TooLong)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundaries_padding_and_cursor_consumption() {
        for (bytes, expected) in [
            (&[0][..], 0),
            (&[0x80, 0], 0),
            (&[0xe5, 0x8e, 0x26], 624485),
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1],
                u64::MAX,
            ),
        ] {
            let mut cursor = crate::Cursor::new(bytes);
            assert_eq!(cursor.read_uleb128(), Ok(expected));
            assert!(cursor.is_done());
        }
        for (bytes, expected) in [
            (&[0x7f][..], -1),
            (&[0xff, 0x7f], -1),
            (&[0x9b, 0xf1, 0x59], -624485),
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0],
                i64::MAX,
            ),
            (
                &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f],
                i64::MIN,
            ),
        ] {
            let mut cursor = crate::Cursor::new(bytes);
            assert_eq!(cursor.read_sleb128(), Ok(expected));
            assert!(cursor.is_done());
        }
        for bytes in [&[][..], &[0x80], &[0x80; 9]] {
            let mut cursor = crate::Cursor::new(bytes);
            assert_eq!(cursor.read_uleb128(), Err(Leb128Error::Truncated));
            assert!(cursor.is_done());
        }
        let mut cursor = crate::Cursor::new(&[0x80; 11]);
        assert_eq!(cursor.read_sleb128(), Err(Leb128Error::TooLong));
        assert_eq!(cursor.position(), 10);
    }

    #[test]
    fn tenth_byte_must_fit_the_destination() {
        for last in 0..=255u8 {
            let mut bytes = [0x80; 10];
            bytes[9] = last;
            let unsigned = read_uleb128(&bytes, &mut 0);
            let signed = read_sleb128(&bytes, &mut 0);
            for (result, fits) in [
                (unsigned.map(|_| ()), last & 0x7f <= 1),
                (signed.map(|_| ()), matches!(last & 0x7f, 0 | 0x7f)),
            ] {
                assert_eq!(
                    result,
                    if !fits {
                        Err(Leb128Error::Overflow)
                    } else if last & 0x80 != 0 {
                        Err(Leb128Error::TooLong)
                    } else {
                        Ok(())
                    },
                    "last byte {last:#x}"
                );
            }
        }
    }
}
