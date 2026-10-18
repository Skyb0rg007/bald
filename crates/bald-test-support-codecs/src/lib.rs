//! Binary codec contracts shared by deterministic tests and coverage-guided fuzzing.
use bald_binary_read::Cursor;
use bald_binary_read::leb128::Leb128Error;
use bald_binary_read::leb128::read_sleb128;
use bald_binary_read::leb128::read_uleb128;

// Model LEB as a base-128 integer in a wider type. This deliberately avoids
// the production decoder's shifts, sign extension and tenth-byte masks.
fn leb_model(bytes: &[u8], signed: bool) -> (Result<i128, Leb128Error>, usize) {
    let end = bytes.iter().take(10).position(|b| b & 0x80 == 0);
    let count = end.map_or(bytes.len().min(10), |i| i + 1);
    let digits = &bytes[..count];
    let mut value = digits
        .iter()
        .rev()
        .fold(0i128, |value, byte| value * 128 + i128::from(byte & 0x7f));
    if signed && digits.last().is_some_and(|b| b & 0x40 != 0) {
        value -= 128i128.pow(count as u32);
    }
    let fits = if signed {
        i64::try_from(value).is_ok()
    } else {
        u64::try_from(value).is_ok()
    };
    let result = if !fits {
        Err(Leb128Error::Overflow)
    } else if end.is_some() {
        Ok(value)
    } else if count == 10 {
        Err(Leb128Error::TooLong)
    } else {
        Err(Leb128Error::Truncated)
    };
    (result, count)
}

fn check_leb(bytes: &[u8], start: usize) {
    for signed in [false, true] {
        let (expected, count) = leb_model(bytes.get(start..).unwrap_or_default(), signed);
        let mut position = start;
        let actual = if signed {
            read_sleb128(bytes, &mut position).map(i128::from)
        } else {
            read_uleb128(bytes, &mut position).map(i128::from)
        };
        assert_eq!(actual, expected);
        assert_eq!(position, start + count);
        if let Some(mut cursor) = Cursor::at(bytes, start) {
            let actual = if signed {
                cursor.read_sleb128().map(i128::from)
            } else {
                cursor.read_uleb128().map(i128::from)
            };
            assert_eq!(actual, expected);
            assert_eq!(cursor.position(), position);
            assert_eq!(cursor.remaining(), &bytes[position..]);
            assert_eq!(cursor.is_done(), position == bytes.len());
        }
    }
}

fn check_uleb_writer(value: u64) {
    let mut encoded = vec![0x5a];
    bald_binary_write::write_uleb128(&mut encoded, value);
    assert_eq!(encoded[0], 0x5a);
    let width = (64 - value.leading_zeros()).max(1).div_ceil(7) as usize;
    assert_eq!(encoded.len(), width + 1);
    assert!(encoded[1..width].iter().all(|b| b & 0x80 != 0));
    assert_eq!(encoded[width] & 0x80, 0);
    assert_eq!(leb_model(&encoded[1..], false), (Ok(value.into()), width));

    // Relocations also read padded encodings. They must consume the declared
    // width, leaving the following byte alone even for a tiny value.
    for padded_width in width..=10 {
        let mut padded = encoded.clone();
        while padded.len() <= padded_width {
            *padded.last_mut().unwrap() |= 0x80;
            padded.push(0);
        }
        padded.push(0xa5);
        let mut position = 1;
        assert_eq!(read_uleb128(&padded, &mut position), Ok(value));
        assert_eq!(position, padded_width + 1);
        assert_eq!(padded[position], 0xa5);
        for end in 1..=padded_width {
            let mut position = 1;
            assert_eq!(
                read_uleb128(&padded[..end], &mut position),
                Err(Leb128Error::Truncated)
            );
            assert_eq!(position, end);
        }
    }
}

fn check_fixed_reads(bytes: &[u8], start: usize, size: usize) {
    // Subtraction after validating start is an independent bounds model; it
    // also exercises offsets and sizes that would overflow when added.
    let expected = bytes.get(start..).and_then(|tail| tail.get(..size));
    assert_eq!(bald_binary_read::slice(bytes, start, size), expected);
    let Some(mut cursor) = Cursor::at(bytes, start) else {
        assert!(start > bytes.len());
        return;
    };
    assert_eq!(cursor.take(size), expected);
    let position = start + expected.map_or(0, <[u8]>::len);
    assert_eq!(cursor.position(), position);
    let expected = bytes[position..]
        .get(..8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()));
    assert_eq!(cursor.read_u64_le(), expected);
    assert_eq!(
        cursor.position(),
        position + if expected.is_some() { 8 } else { 0 }
    );
    assert_eq!(cursor.remaining_len(), bytes.len() - cursor.position());
}

fn check_cache(bytes: &[u8], value: usize) {
    let mut encoded = vec![0xa5];
    bald_cache_codec::write_usize(&mut encoded, value);
    bald_cache_codec::write_blob(&mut encoded, bytes);
    bald_cache_codec::write_blob(&mut encoded, &[]);
    assert_eq!(encoded[0], 0xa5);
    assert_eq!(&encoded[1..9], &(value as u64).to_le_bytes());
    assert_eq!(&encoded[9..17], &(bytes.len() as u64).to_le_bytes());
    assert_eq!(encoded.len(), 25 + bytes.len());
    let mut cursor = bald_cache_codec::Cursor::new(&encoded[1..]);
    assert_eq!(cursor.num(), Some(value));
    let blob = cursor.blob().unwrap();
    assert_eq!(blob, bytes);
    assert_eq!(blob.as_ptr(), encoded[17..].as_ptr());
    assert_eq!(cursor.blob(), Some([].as_slice()));
    assert!(cursor.is_done());

    // Malformed lengths must never allocate. A complete prefix is consumed
    // even when its body is missing; an incomplete prefix is left untouched.
    let mut cursor = bald_cache_codec::Cursor::new(bytes);
    let mut position = 0;
    for _ in 0..3 {
        let mut expected = None;
        if let Some(prefix) = bytes[position..].get(..8) {
            position += 8;
            let size = u64::from_le_bytes(prefix.try_into().unwrap());
            if let Ok(size) = usize::try_from(size) {
                expected = bytes[position..].get(..size);
                if expected.is_some() {
                    position += size;
                }
            }
        }
        let actual = cursor.blob();
        assert_eq!(actual, expected);
        if let (Some(actual), Some(expected)) = (actual, expected) {
            assert_eq!(actual.as_ptr(), expected.as_ptr());
        }
        assert_eq!(cursor.remaining(), &bytes[position..]);
        assert_eq!(cursor.remaining_len(), bytes.len() - position);
        assert_eq!(cursor.is_done(), position == bytes.len());
    }
}

pub fn check(data: &[u8]) {
    let mut value = [0; 8];
    let count = data.len().min(8);
    value[..count].copy_from_slice(&data[..count]);
    let value = u64::from_le_bytes(value);
    let offset = data.first().map_or(0, |b| usize::from(*b));
    for start in [0, 1, offset, data.len(), usize::MAX] {
        check_leb(data, start);
        for size in [0, 8, offset, usize::MAX] {
            check_fixed_reads(data, start, size);
        }
    }
    check_uleb_writer(value);
    check_cache(data, value as usize);
}

pub mod fixtures;
