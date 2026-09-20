use bald_wasm_binary::binary;
use bald_wasm_types::types;
mod support;
#[test]
fn import_and_export_grammars() {
    for descriptor in [
        vec![0, 0],
        vec![1, 0x70, 0, 0],
        vec![2, 0, 0],
        vec![3, 0x7f, 0],
        vec![4, 0, 0],
        vec![0x20, 0],
        vec![3, 0x7f, 2],
        vec![3, 0x63, 0x62, 0, 0],
    ] {
        for encoding in 0..3 {
            for count in 0..3 {
                let mut imports = vec![1, 1, b'm'];
                if encoding == 0 {
                    imports.extend([1, b'n']);
                    imports.extend(&descriptor);
                } else if encoding == 1 {
                    imports.extend([0, 0x7f, count]);
                    for n in 0..count {
                        imports.extend([1, b'a' + n]);
                        imports.extend(&descriptor);
                    }
                } else {
                    imports.extend([0, 0x7e]);
                    imports.extend(&descriptor);
                    imports.push(count);
                    for n in 0..count {
                        imports.extend([1, b'a' + n]);
                    }
                }
                let base = vec![(1, &[1, 0x60, 0, 0][..]), (2, imports.as_slice())];
                support::compare(&support::module(&base));
                for kind in 0..=5 {
                    let export = [1, 1, b'x', kind, 0];
                    let mut sections = base.clone();
                    sections.push((7, &export));
                    support::compare(&support::module(&sections));
                }
            }
        }
    }
}
#[test]
fn opaque_initializers_and_types() {
    for expr in [
        vec![0x41, 42, 0x0b],
        vec![0x1a, 0x0b],
        vec![
            0xfd, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b,
        ],
        vec![0xd0, 0x62, 0, 0x0b],
        vec![0xfb, 34, 0, 0x0b],
        vec![0xe3, 0, 1, 0, 0, 0, 0x0b],
        vec![0x02, 0x40, 0x0b, 0x0b],
        vec![0x06, 0x40, 0x0b],
    ] {
        support::expression(&expr);
        let mut global = vec![1, 0x7f, 0];
        global.extend(&expr);
        support::compare(&support::module(&[(6, &global)]));
        let mut table = vec![1, 0x40, 0, 0x70, 0, 0];
        table.extend(&expr);
        support::compare(&support::module(&[(4, &table)]));
    }
    for value in [
        vec![0x70],
        vec![0x65, 0x70],
        vec![0x68],
        vec![0x75],
        vec![0x63, 0x62, 0],
        vec![0x7f],
    ] {
        for flags in 0..=16 {
            let mut table = vec![1];
            table.extend(&value);
            table.push(flags);
            bald_binary_write::write_uleb128(&mut table, 1 << 33);
            if flags & 1 != 0 {
                table.push(0);
            }
            support::compare(&support::module(&[(4, &table)]));
            let mut mem = vec![1, flags];
            bald_binary_write::write_uleb128(&mut mem, 1 << 33);
            if flags & 1 != 0 {
                mem.push(0);
            }
            if flags & 8 != 0 {
                mem.push(63);
            }
            support::compare(&support::module(&[(5, &mem)]));
        }
    }
}
#[test]
fn mutated_sections() {
    let seeds = [
        support::module(&[(5, &[1, 1, 0, 1]), (7, &[1, 1, b'm', 2, 0])]),
        support::module(&[(6, &[1, 0x7f, 0, 0x41, 0, 0x0b]), (7, &[1, 1, b'g', 3, 0])]),
        support::module(&[
            (1, &[1, 0x60, 0, 0]),
            (2, &[1, 1, b'm', 0, 0x7e, 0, 0, 2, 1, b'f', 1, b'g']),
            (7, &[1, 1, b'f', 0, 1]),
        ]),
    ];
    for seed in seeds {
        support::compare(&seed);
        for i in 0..seed.len() {
            for byte in 0..=255 {
                let mut mutated = seed.clone();
                mutated[i] = byte;
                support::compare(&mutated);
            }
            support::compare(&seed[..i]);
        }
    }
    let mut seed = 7819381u64;
    for _ in 0..10_000 {
        let bytes: Vec<_> = (0..32)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        support::fuzz(&bytes);
    }
}

#[test]
fn delegated_legacy_try_initializer() {
    support::expression(&[0xa3, 0x06, 0x1c, 0x18, 0x3b, 0x0b]);
}

#[test]
fn exact_heap_and_packed_reference_limits_differ() {
    for index in [(1 << 20) - 1, 1 << 20, u32::MAX] {
        let mut heap = vec![0x62];
        binary::uint(&mut heap, index);
        let mut expression = vec![0xd0];
        expression.extend(&heap);
        expression.push(0x0b);
        support::expression(&expression);
        let mut table = vec![1, 0x63];
        table.extend(&heap);
        table.extend([0, 0]);
        support::compare(&support::module(&[(4, &table)]));
        for op in [24, 25, 37, 38] {
            let mut cast = vec![0xfb, op, 0, 0];
            cast.extend(&heap);
            cast.extend(&heap);
            cast.push(0x0b);
            support::expression(&cast);
        }
    }
}

#[test]
fn initializer_opcode_catalogue() {
    for byte in 0..=255 {
        for fill in [0, 1, 255] {
            let mut expr = vec![byte];
            expr.extend([fill; 32]);
            expr.push(0x0b);
            support::expression(&expr);
        }
    }
    for (prefix, limit) in [(0xfb, 40), (0xfc, 32), (0xfd, 0x120), (0xfe, 0x80)] {
        for opcode in 0..limit {
            for fill in [0, 1, 255] {
                let mut expr = vec![prefix];
                binary::uint(&mut expr, opcode);
                expr.extend([fill; 32]);
                expr.push(0x0b);
                support::expression(&expr);
            }
        }
    }
}
#[test]
fn interface_name_limit_and_trailing_bytes() {
    for n in [100_000, 100_001] {
        let mut imports = vec![1];
        binary::blob(&mut imports, &vec![b'a'; n]);
        imports.extend([0, 0, 0]);
        support::compare(&support::module(&[(1, &[1, 0x60, 0, 0]), (2, &imports)]));
    }
    for id in [2, 3, 4, 5, 6, 7, 13] {
        support::compare(&support::module(&[(id, &[0, 0])]));
    }
}
