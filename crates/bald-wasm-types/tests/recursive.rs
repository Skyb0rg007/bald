use bald_wasm_binary::binary;
use bald_wasm_types::types::InputTypes;
mod support;

fn accepts(bytes: &[u8]) -> bool {
    InputTypes::default().read(bytes).is_ok()
}

/// Turn mutation bytes into bounded, syntactically valid recursive type trees,
/// including invalid semantic relationships. Raw-byte fuzzing runs separately.
fn structured(data: &[u8]) -> Vec<u8> {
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

#[test]
fn structured_differential() {
    let mut seed = 0x78324abc91u64;
    for _ in 0..20_000 {
        let data: Vec<u8> = (0..256)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        support::compare(&structured(&data));
    }
}
#[test]
fn reference_lattice_and_variance() {
    let mut values: Vec<Vec<u8>> = (0x69..=0x74).map(|v| vec![v]).collect();
    values.extend((0x69..=0x74).map(|v| vec![0x64, v]));
    values.extend((0x7b..=0x7f).map(|v| vec![v]));
    values.extend([vec![0x63, 0], vec![0x64, 0], vec![0x63, 1], vec![0x64, 1]]);
    for a in &values {
        for b in &values {
            for kind in 0..4 {
                for mutable in 0..2 {
                    let mut bytes = vec![1, 0x4e, 2, 0x50, 0];
                    for (i, v) in [a, b].iter().enumerate() {
                        if i == 1 {
                            bytes.extend([0x4f, 1, 0]);
                        }
                        match kind {
                            0 => {
                                bytes.extend([0x5f, 1]);
                                bytes.extend(*v);
                                bytes.push(mutable);
                            }
                            1 => {
                                bytes.push(0x5e);
                                bytes.extend(*v);
                                bytes.push(mutable);
                            }
                            2 => {
                                bytes.extend([0x60, 1]);
                                bytes.extend(*v);
                                bytes.push(0);
                            }
                            _ => {
                                bytes.extend([0x60, 0, 1]);
                                bytes.extend(*v);
                            }
                        }
                    }
                    support::compare(&bytes);
                }
            }
        }
    }
}
#[test]
fn limits_and_unsupported_features() {
    for bytes in [
        vec![1, 0x4e, 0],
        vec![1, 0x65, 0x60, 0, 0],
        vec![1, 0x60, 1, 0x63, 0x62, 0, 0],
        vec![1, 0x60, 1, 0x65, 0x70, 0],
        vec![1, 0x60, 1, 0x68, 0],
        vec![1, 0x60, 1, 0x63, 0xff, 0x7f, 0],
    ] {
        support::compare(&bytes);
    }
    for depth in [62, 63, 64, 65] {
        let mut bytes = vec![];
        binary::uint(&mut bytes, depth + 1);
        bytes.extend([0x50, 0, 0x5f, 0]);
        for i in 0..depth {
            bytes.extend([0x50, 1]);
            binary::uint(&mut bytes, i);
            bytes.extend([0x5f, 0]);
        }
        support::compare(&bytes);
    }
}

#[test]
fn canonical_dependencies_and_recursive_subtypes() {
    // Two equal structs from distinct singleton groups are interchangeable in
    // invariant fields. Distinct members of one group are not interchangeable.
    for together in [false, true] {
        let mut bytes = vec![if together { 3 } else { 4 }];
        if together {
            bytes.extend([0x4e, 2]);
        }
        bytes.extend([
            0x5f, 0, 0x5f, 0, 0x50, 0, 0x5e, 0x63, 0, 1, 0x4f, 1, 2, 0x5e, 0x63, 1, 1,
        ]);
        support::compare(&bytes);
        assert_eq!(accepts(&bytes), !together);
    }
    // A child's self reference is covariant with its parent's self reference.
    support::compare(&[
        1, 0x4e, 2, 0x50, 0, 0x5f, 1, 0x63, 0, 0, 0x4f, 1, 0, 0x5f, 1, 0x63, 1, 0,
    ]);
    // Parent references cannot point forwards, even within a recursive group.
    support::compare(&[1, 0x4e, 2, 0x50, 1, 1, 0x5f, 0, 0x50, 0, 0x5f, 0]);
}

#[test]
fn arity_and_field_limits() {
    for (opcode, limit) in [(0x60, 1000), (0x5f, 10_000)] {
        for n in [limit, limit + 1] {
            let mut bytes = vec![1, opcode];
            binary::uint(&mut bytes, n);
            let item: &[u8] = if opcode == 0x5f { &[0x7f, 0] } else { &[0x7f] };
            bytes.extend(item.repeat(n as usize));
            if opcode == 0x60 {
                bytes.push(0);
            }
            support::compare(&bytes);
            assert_eq!(accepts(&bytes), n == limit);
        }
    }
}
