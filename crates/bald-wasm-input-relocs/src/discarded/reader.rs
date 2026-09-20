//! Allocation-free field proofs. A rejected encoding is replayed by the full
//! relocation decoder, which retains the established diagnostics.
pub(super) struct Reader<'a> {
    rest: &'a [u8],
}
impl<'a> Reader<'a> {
    pub(super) fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }
    #[inline]
    pub(super) fn byte(&mut self) -> Option<u8> {
        let (&value, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(value)
    }
    #[inline]
    pub(super) fn u32(&mut self) -> Option<u32> {
        let first = self.byte()?;
        if first < 0x80 {
            return Some(u32::from(first));
        }
        let mut value = u32::from(first & 0x7f);
        for shift in [7, 14, 21] {
            let byte = self.byte()?;
            value |= u32::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Some(value);
            }
        }
        let byte = self.byte()?;
        (byte < 0x10).then_some(value | (u32::from(byte) << 28))
    }
    #[inline]
    pub(super) fn s32(&mut self) -> Option<()> {
        // Only validity matters for a discarded signed addend. Up to four
        // bytes always fit. The fifth must sign-extend the 32-bit value.
        for _ in 0..4 {
            if self.byte()? < 0x80 {
                return Some(());
            }
        }
        let byte = self.byte()?;
        (byte < 8 || (0x78..0x80).contains(&byte)).then_some(())
    }
    pub(super) fn finish(&self) -> Option<()> {
        self.rest.is_empty().then_some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn compare(bytes: &[u8]) {
        let mut expected = bald_wasm_binary::binary::Reader::new(bytes);
        let old = expected.u32().ok();
        let mut actual = Reader::new(bytes);
        assert_eq!(actual.u32(), old, "u32 {bytes:?}");
        if old.is_some() {
            assert_eq!(bytes.len() - actual.rest.len(), expected.pos);
        }
        let mut expected = bald_wasm_binary::binary::Reader::new(bytes);
        let old = expected.i32().ok().map(|_| ());
        let mut actual = Reader::new(bytes);
        assert_eq!(actual.s32(), old, "i32 {bytes:?}");
        if old.is_some() {
            assert_eq!(bytes.len() - actual.rest.len(), expected.pos);
        }
    }
    #[test]
    fn proof_fields_match_full_width_padding_truncation_and_overflow() {
        for value in [0, 1, 63, 64, 127, 128, 16383, 16384, u32::MAX / 2, u32::MAX] {
            let mut bytes = Vec::new();
            bald_wasm_binary::binary::uint(&mut bytes, value);
            loop {
                for end in 0..=bytes.len() {
                    compare(&bytes[..end]);
                }
                let mut trailing = bytes.clone();
                trailing.extend([0xff, 0x80, 0]);
                compare(&trailing);
                if bytes.len() >= 6 {
                    break;
                }
                *bytes.last_mut().unwrap() |= 0x80;
                bytes.push(0);
            }
        }
        for value in [
            i32::MIN,
            i32::MIN + 1,
            -16385,
            -129,
            -128,
            -65,
            -64,
            -1,
            0,
            63,
            64,
            128,
            i32::MAX,
        ] {
            let mut bytes = Vec::new();
            bald_wasm_binary::binary::sint(&mut bytes, value);
            loop {
                for end in 0..=bytes.len() {
                    compare(&bytes[..end]);
                }
                if bytes.len() >= 6 {
                    break;
                }
                *bytes.last_mut().unwrap() |= 0x80;
                bytes.push(if value < 0 { 0x7f } else { 0 });
            }
        }
        for last in 0..=255 {
            compare(&[0xff, 0xff, 0xff, 0xff, last, 0]);
        }
        let mut random = 0x5195329u64;
        for len in 0..=10 {
            for _ in 0..4096 {
                let mut bytes = Vec::new();
                for _ in 0..len {
                    random ^= random << 13;
                    random ^= random >> 7;
                    random ^= random << 17;
                    bytes.push(random as u8);
                }
                compare(&bytes);
            }
        }
    }
}
