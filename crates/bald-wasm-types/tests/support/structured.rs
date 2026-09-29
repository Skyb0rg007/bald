use bald_wasm_binary::binary;

/// Turn mutation bytes into bounded, syntactically valid recursive type trees,
/// including invalid semantic relationships. Raw-byte fuzzing runs separately.
pub fn structured(data: &[u8]) -> Vec<u8> {
    struct Bytes<'a>(&'a [u8], usize);
    impl Bytes<'_> {
        fn byte(&mut self) -> u8 {
            let x = self.0.get(self.1).copied().unwrap_or(0);
            self.1 += 1;
            x
        }
    }
    fn value(out: &mut Vec<u8>, b: &mut Bytes<'_>, total: u32) {
        let v = b.byte();
        let values = [
            0x7f, 0x7e, 0x7d, 0x7c, 0x7b, 0x70, 0x6f, 0x6e, 0x6d, 0x6c, 0x6b, 0x6a, 0x69, 0x71,
            0x72, 0x73, 0x74,
        ];
        if v % 4 == 0 {
            out.push(if v & 4 == 0 { 0x63 } else { 0x64 });
            bald_binary_write::write_sleb128(out, i64::from(u32::from(b.byte()) % total));
        } else if v % 4 == 1 {
            out.extend([0x64, values[b.byte() as usize % 12 + 5]]);
        } else {
            out.push(values[v as usize % values.len()]);
        }
    }
    let mut b = Bytes(data, 0);
    let groups = u32::from(b.byte() % 8) + 1;
    let mut out = Vec::new();
    binary::uint(&mut out, groups);
    let mut start = 0;
    for _ in 0..groups {
        let explicit = b.byte() & 1 != 0;
        let n = if explicit { u32::from(b.byte() % 5) } else { 1 };
        if explicit {
            out.push(0x4e);
            binary::uint(&mut out, n);
        }
        for i in 0..n {
            let flags = b.byte();
            if flags & 3 != 0 {
                out.push(if flags & 1 == 0 { 0x4f } else { 0x50 });
                let parent = flags & 4 != 0 && start + i > 0;
                binary::uint(&mut out, u32::from(parent));
                if parent {
                    binary::uint(&mut out, u32::from(b.byte()) % (start + i));
                }
            }
            match b.byte() % 3 {
                0 => {
                    out.push(0x60);
                    for _ in 0..2 {
                        let n = b.byte() % 4;
                        binary::uint(&mut out, u32::from(n));
                        for _ in 0..n {
                            value(&mut out, &mut b, start + i + 1);
                        }
                    }
                }
                kind => {
                    out.push(if kind == 1 { 0x5f } else { 0x5e });
                    let n = if kind == 1 {
                        let n = b.byte() % 4;
                        binary::uint(&mut out, u32::from(n));
                        n
                    } else {
                        1
                    };
                    for _ in 0..n {
                        let flags = b.byte();
                        if flags & 6 == 0 {
                            out.push(if flags & 8 == 0 { 0x77 } else { 0x78 });
                        } else {
                            value(&mut out, &mut b, start + n as u32);
                        };
                        out.push(flags & 1);
                    }
                }
            }
        }
        start += n;
    }
    out
}
