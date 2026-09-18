use bald_wasm_binary::binary;
mod support;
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
        support::compare(&support::structured(&data));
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
        assert_eq!(
            bald_wasm_types::types::InputTypes::default()
                .read(&bytes)
                .is_ok(),
            !together
        );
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
            assert_eq!(
                bald_wasm_types::types::InputTypes::default()
                    .read(&bytes)
                    .is_ok(),
                n == limit
            );
        }
    }
}
