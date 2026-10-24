use bald_binary_read::leb128::Leb128Error;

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
    let mut value = 0i64;
    for shift in (0..=63).step_by(7) {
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
