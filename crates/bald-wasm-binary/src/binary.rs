//! Checked WebAssembly binary primitives. All offsets refer to section payloads.
use anyhow::{Context, Result, bail, ensure};

pub struct Reader<'a> {
    pub bytes: &'a [u8],
    pub pos: usize,
}
impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    pub fn done(&self) -> bool {
        self.pos == self.bytes.len()
    }
    pub fn finish(&self) -> Result<()> {
        ensure!(self.done(), "trailing bytes in section");
        Ok(())
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let result = bald_binary_read::slice(self.bytes, self.pos, n)
            .context("truncated WebAssembly input or offset overflow")?;
        self.pos += n;
        Ok(result)
    }
    pub fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    #[inline]
    pub fn u32(&mut self) -> Result<u32> {
        // Most section counts, flags, and small indices occupy one byte.
        // Keep that path inline without the general decoder's width setup.
        if let Some(&byte) = self.bytes.get(self.pos)
            && byte < 0x80
        {
            self.pos += 1;
            return Ok(u32::from(byte));
        }
        self.u32_multibyte()
    }
    #[inline(always)]
    fn u32_multibyte(&mut self) -> Result<u32> {
        // Relocation offsets and symbol indices commonly occupy two or three
        // bytes. The caller has already observed the first continuation bit.
        if let Some(bytes) = self.bytes.get(self.pos..)
            && bytes.len() >= 2
        {
            let low = u32::from(bytes[0] & 0x7f);
            if bytes[1] < 0x80 {
                self.pos += 2;
                return Ok(low | (u32::from(bytes[1]) << 7));
            }
            if bytes.len() >= 3 && bytes[2] < 0x80 {
                self.pos += 3;
                return Ok(low | (u32::from(bytes[1] & 0x7f) << 7) | (u32::from(bytes[2]) << 14));
            }
        }
        self.u32_general()
    }
    fn u32_general(&mut self) -> Result<u32> {
        // The common decoder accepts ten-byte u64 encodings; Wasm's u32
        // fields allow at most five, even when a longer encoding fits u32.
        let end = self.bytes.len().min(self.pos.saturating_add(5));
        let value = bald_binary_read::leb128::read_uleb128(&self.bytes[..end], &mut self.pos)
            .map_err(|e| anyhow::anyhow!("invalid u32 LEB128: {e:?}"))?;
        value.try_into().context("u32 LEB128 overflow")
    }
    #[inline]
    pub fn i32(&mut self) -> Result<i32> {
        // Zero offsets and small relocation addends use a single signed byte.
        if let Some(&byte) = self.bytes.get(self.pos)
            && byte < 0x80
        {
            self.pos += 1;
            return Ok((i32::from(byte) << 25) >> 25);
        }
        self.i32_multibyte()
    }
    fn i32_multibyte(&mut self) -> Result<i32> {
        // Relocation addends commonly need two or three signed bytes. Decode
        // those widths directly, including sign extension and padded values.
        if let Some(bytes) = self.bytes.get(self.pos..)
            && bytes.len() >= 2
        {
            let low = i32::from(bytes[0] & 0x7f);
            if bytes[1] < 0x80 {
                self.pos += 2;
                return Ok(((low | (i32::from(bytes[1]) << 7)) << 18) >> 18);
            }
            if bytes.len() >= 3 && bytes[2] < 0x80 {
                self.pos += 3;
                let value = low | (i32::from(bytes[1] & 0x7f) << 7) | (i32::from(bytes[2]) << 14);
                return Ok((value << 11) >> 11);
            }
        }
        self.i32_general()
    }
    fn i32_general(&mut self) -> Result<i32> {
        let end = self.bytes.len().min(self.pos.saturating_add(5));
        let value = bald_binary_read::leb128::read_sleb128(&self.bytes[..end], &mut self.pos)
            .map_err(|e| anyhow::anyhow!("invalid i32 LEB128: {e:?}"))?;
        value.try_into().context("i32 LEB128 overflow")
    }
    /// Signed 33-bit heap operands have a five-byte encoding limit.
    #[inline]
    pub fn i33(&mut self) -> Result<i64> {
        if let Some(&byte) = self.bytes.get(self.pos)
            && byte < 0x80
        {
            self.pos += 1;
            return Ok((i64::from(byte) << 57) >> 57);
        }
        self.i33_multibyte()
    }
    fn i33_multibyte(&mut self) -> Result<i64> {
        let end = self.bytes.len().min(self.pos.saturating_add(5));
        let value = bald_binary_read::leb128::read_sleb128(&self.bytes[..end], &mut self.pos)
            .map_err(|e| anyhow::anyhow!("invalid i33 LEB128: {e:?}"))?;
        ensure!((-(1i64 << 32)..=i64::from(u32::MAX)).contains(&value), "i33 LEB128 overflow");
        Ok(value)
    }
    pub fn u64(&mut self) -> Result<u64> {
        bald_binary_read::leb128::read_uleb128(self.bytes, &mut self.pos)
            .map_err(|e| anyhow::anyhow!("invalid u64 LEB128: {e:?}"))
    }
    #[inline]
    pub fn i64(&mut self) -> Result<i64> {
        bald_binary_read::leb128::read_sleb128(self.bytes, &mut self.pos)
            .map_err(|e| anyhow::anyhow!("invalid i64 LEB128: {e:?}"))
    }
    pub fn address(&mut self, memory64: bool) -> Result<u64> {
        if memory64 { self.u64() } else { self.u32().map(u64::from) }
    }
    pub fn blob(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()?;
        self.take(n as usize)
    }
    /// One data segment's bytes, past its flags, memory index and offset
    /// expression, which are not checked further.
    pub fn data_segment(&mut self) -> Result<&'a [u8]> {
        let flags = self.u32()?;
        if flags == 2 {
            self.u32()?;
        }
        if flags != 1 {
            match self.byte()? {
                0x41 => {
                    self.i32()?;
                }
                0x42 => {
                    self.i64()?;
                }
                0x23 => {
                    self.u32()?;
                }
                _ => bail!("unsupported data segment offset"),
            }
            ensure!(self.byte()? == 0x0b, "invalid data segment offset");
        }
        self.blob()
    }
    pub fn name(&mut self) -> Result<String> {
        Ok(self.name_ref()?.to_owned())
    }
    pub fn name_ref(&mut self) -> Result<&'a str> {
        Ok(std::str::from_utf8(self.blob()?)?)
    }
}
pub fn uint(out: &mut Vec<u8>, n: u32) {
    bald_binary_write::write_uleb128(out, u64::from(n));
}
/// Canonical ULEB32 width without allocating or writing a temporary buffer.
#[inline]
pub fn uint_len(value: u32) -> usize {
    (32 - (value | 1).leading_zeros()).div_ceil(7) as usize
}
#[inline]
pub fn uint_bytes(value: u32) -> ([u8; 5], usize) {
    // Most function bodies need a single-byte size. Avoid constructing and
    // then patching all five bytes for that already canonical representation.
    if value < 0x80 {
        return ([value as u8, 0, 0, 0, 0], 1);
    }
    let len = uint_len(value);
    let mut bytes = [
        value as u8 | 0x80,
        (value >> 7) as u8 | 0x80,
        (value >> 14) as u8 | 0x80,
        (value >> 21) as u8 | 0x80,
        (value >> 28) as u8,
    ];
    bytes[len - 1] &= 0x7f;
    (bytes, len)
}
#[cfg(test)]
mod uint_header_tests {
    #[test]
    fn fixed_headers_match_canonical_encoder_at_every_width_boundary() {
        let mut values = vec![0, 1, u32::MAX];
        for bit in 1..32 {
            let value = 1u32 << bit;
            values.extend([value - 1, value, value + 1]);
        }
        let mut state = 37u32;
        for _ in 0..4096 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            values.push(state);
        }
        for value in values {
            let mut expected = Vec::new();
            super::uint(&mut expected, value);
            let (bytes, len) = super::uint_bytes(value);
            assert_eq!(&bytes[..len], expected);
            assert_eq!(super::uint_len(value), expected.len());
            assert_eq!(super::Reader::new(&bytes[..len]).u32().unwrap(), value);
        }
    }
}
pub fn sint(out: &mut Vec<u8>, n: i32) {
    bald_binary_write::write_sleb128(out, i64::from(n));
}
pub fn pointer(out: &mut Vec<u8>, n: u64, memory64: bool) {
    if memory64 {
        out.push(0x42);
        bald_binary_write::write_sleb128(out, n as i64);
        out.push(0x0b);
    } else {
        constant(out, n.try_into().expect("checked wasm32 address"));
    }
}
pub fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    uint(out, bytes.len().try_into().expect("wasm32 output length"));
    out.extend_from_slice(bytes);
}
pub fn name(out: &mut Vec<u8>, s: &str) {
    blob(out, s.as_bytes());
}
pub fn section(out: &mut Vec<u8>, id: u8, bytes: &[u8]) {
    out.push(id);
    blob(out, bytes);
}
fn constant(out: &mut Vec<u8>, n: u32) {
    out.push(0x41);
    sint(out, n as i32);
    out.push(0x0b);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_i32_matches_general_decoder_and_cursor() {
        for first in 0..=255u8 {
            for second in 0..=255u8 {
                let bytes = [0xff, first, second, 0x80, 0x80, 0x78, 0];
                for size in 1..=bytes.len() {
                    let mut fast = Reader::new(&bytes[..size]);
                    let mut general = Reader::new(&bytes[..size]);
                    fast.pos = 1;
                    general.pos = 1;
                    let a = fast.i32().map_err(|e| e.to_string());
                    let b = general.i32_general().map_err(|e| e.to_string());
                    assert_eq!(a, b);
                    assert_eq!(fast.pos, general.pos);
                }
            }
        }
    }

    #[test]
    fn three_byte_i32_matches_general_sign_extension_and_cursor() {
        for first in [0x80, 0x81, 0xbf, 0xff] {
            for second in 0x80..=0xff {
                for third in 0..=255u8 {
                    let bytes = [first, second, third, 0x80, 0x78, 0];
                    for length in 2..=bytes.len() {
                        let mut fast = Reader::new(&bytes[..length]);
                        let mut general = Reader::new(&bytes[..length]);
                        assert_eq!(
                            fast.i32().map_err(|e| e.to_string()),
                            general.i32_general().map_err(|e| e.to_string())
                        );
                        assert_eq!(fast.pos, general.pos);
                    }
                }
            }
        }
    }

    #[test]
    fn short_u32_matches_general_decoder_and_cursor() {
        for first in 0..=255u8 {
            for second in 0..=255u8 {
                for third in [0x00, 0x7f, 0x80, 0xff] {
                    let bytes = [first, second, third, 0x80, 0x10, 0];
                    for size in 0..=bytes.len() {
                        let mut fast = Reader::new(&bytes[..size]);
                        let mut general = Reader::new(&bytes[..size]);
                        let a = fast.u32().map_err(|e| e.to_string());
                        let b = general.u32_general().map_err(|e| e.to_string());
                        assert_eq!(a, b);
                        assert_eq!(fast.pos, general.pos);
                    }
                }
            }
        }
    }

    #[test]
    fn leb_boundaries_and_overflow() {
        for n in [0, 1, 63, 64, 127, 128, u32::MAX] {
            let mut bytes = vec![];
            uint(&mut bytes, n);
            assert_eq!(Reader::new(&bytes).u32().unwrap(), n);
        }
        for n in [i32::MIN, -129, -128, -65, -64, -1, 0, 63, 64, i32::MAX] {
            let mut bytes = vec![];
            sint(&mut bytes, n);
            assert_eq!(Reader::new(&bytes).i32().unwrap(), n);
        }
        for bytes in [&[0x80][..], &[0xff, 0xff, 0xff, 0xff, 0x10], &[0x80, 0x80, 0x80, 0x80, 0x80]] {
            assert!(Reader::new(bytes).u32().is_err());
        }
        for bytes in [&[0x80][..], &[0xff, 0xff, 0xff, 0xff, 0x08], &[0x80, 0x80, 0x80, 0x80, 0x80]] {
            assert!(Reader::new(bytes).i32().is_err());
        }
    }
    #[test]
    fn wasm_width_limit_and_fifth_byte_sign_bits() {
        for last in 0..=255u8 {
            let bytes = [0x80, 0x80, 0x80, 0x80, last];
            assert_eq!(Reader::new(&bytes).u32().is_ok(), last < 16);
            assert_eq!(Reader::new(&bytes).i32().is_ok(), last < 8 || (120..128).contains(&last));
        }
        // A padded zero/-1 can fit the shared 64-bit codec while exceeding
        // Wasm's five-byte field limit. Leave the sixth byte unconsumed.
        for (bytes, signed) in
            [([0x80, 0x80, 0x80, 0x80, 0x80, 0], false), ([0xff, 0xff, 0xff, 0xff, 0xff, 0x7f], true)]
        {
            let mut reader = Reader::new(&bytes);
            assert!(if signed { reader.i32().is_err() } else { reader.u32().is_err() });
            assert_eq!(reader.pos, 5);
        }
    }

    #[test]
    fn memory64_boundaries_and_tenth_byte() {
        for n in [0, 1u64 << 32, 1u64 << 63, u64::MAX] {
            let mut bytes = vec![];
            bald_binary_write::write_uleb128(&mut bytes, n);
            assert_eq!(Reader::new(&bytes).u64().unwrap(), n);
        }
        for n in [i64::MIN, -1, 0, 1i64 << 32, i64::MAX] {
            let mut bytes = vec![];
            bald_binary_write::write_sleb128(&mut bytes, n);
            assert_eq!(Reader::new(&bytes).i64().unwrap(), n);
        }
        for last in 0..=255u8 {
            let mut bytes = [0x80; 10];
            bytes[9] = last;
            assert_eq!(Reader::new(&bytes).u64().is_ok(), last <= 1);
            assert_eq!(Reader::new(&bytes).i64().is_ok(), last == 0 || last == 127);
        }
    }
    #[test]
    fn checked_lengths_and_utf8() {
        assert!(Reader::new(&[0xff, 0xff, 0xff, 0xff, 0x0f]).blob().is_err());
        assert!(Reader::new(&[1, 0xff]).name().is_err());
        assert!(Reader::new(&[0]).take(usize::MAX).is_err());
    }
}

/// Where a known non-custom section must come in a module: tags precede
/// globals, and data-count precedes code despite their IDs. None for
/// custom and unknown sections.
pub fn section_rank(id: u8) -> Option<u8> {
    Some(match id {
        1..=5 => id,
        13 => 6,
        6..=9 => id + 1,
        12 => 11,
        10 => 12,
        11 => 13,
        _ => return None,
    })
}

#[cfg(test)]
mod section_rank_tests {
    use super::section_rank;

    #[test]
    fn sections_rank_in_module_order() {
        let order = [1, 2, 3, 4, 5, 13, 6, 7, 8, 9, 12, 10, 11];
        let ranks: Vec<_> = order.iter().map(|&id| section_rank(id).unwrap()).collect();
        assert!(ranks.windows(2).all(|pair| pair[0] < pair[1]), "{ranks:?}");
        assert_eq!(section_rank(0), None);
        assert_eq!(section_rank(14), None);
    }
}
