use bald_wasm_binary::binary;
use bald_wasm_types::types;
mod support;
use support::{compare, module};
fn expression(bytes: &[u8]) {
    let mut old = wasmparser::BinaryReader::new(bytes, 0);
    let a = old.read::<wasmparser::ConstExpr<'_>>();
    let mut new = binary::Reader::new(bytes);
    let b = bald_wasm_instructions::skip_expression(&mut new);
    assert_eq!(
        a.is_ok(),
        b.is_ok(),
        "expression={bytes:02x?}, old={a:?}, new={b:?}"
    );
    if a.is_ok() {
        assert_eq!(old.original_position(), new.pos as u64);
    }
}
fn fuzz(bytes: &[u8]) {
    compare(bytes);
    expression(bytes);
    let mut expr = bytes.to_vec();
    expr.push(0x0b);
    expression(&expr);
    let Some((&first, tail)) = bytes.split_first() else {
        return;
    };
    let id = [2, 3, 4, 5, 6, 7, 13][first as usize % 7];
    compare(&module(&[(1, &[1, 0x60, 0, 0]), (id, tail)]));
    let mut payload = vec![1];
    payload.extend_from_slice(tail);
    compare(&module(&[(1, &[1, 0x60, 0, 0]), (id, &payload)]));
    // Ensure import payloads and initializer operands receive deep mutations.
    let mut import = vec![1, 1, b'm', 1, b'n', first % 5];
    import.extend_from_slice(tail);
    compare(&module(&[(1, &[1, 0x60, 0, 0]), (2, &import)]));
    let mut global = vec![1, 0x7f, 0];
    global.extend_from_slice(&expr);
    compare(&module(&[(6, &global)]));
}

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
                compare(&module(&base));
                for kind in 0..=5 {
                    let export = [1, 1, b'x', kind, 0];
                    let mut sections = base.clone();
                    sections.push((7, &export));
                    compare(&module(&sections));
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
        expression(&expr);
        let mut global = vec![1, 0x7f, 0];
        global.extend(&expr);
        compare(&module(&[(6, &global)]));
        let mut table = vec![1, 0x40, 0, 0x70, 0, 0];
        table.extend(&expr);
        compare(&module(&[(4, &table)]));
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
            compare(&module(&[(4, &table)]));
            let mut mem = vec![1, flags];
            bald_binary_write::write_uleb128(&mut mem, 1 << 33);
            if flags & 1 != 0 {
                mem.push(0);
            }
            if flags & 8 != 0 {
                mem.push(63);
            }
            compare(&module(&[(5, &mem)]));
        }
    }
}
#[test]
fn mutated_sections() {
    let seeds = [
        module(&[(5, &[1, 1, 0, 1]), (7, &[1, 1, b'm', 2, 0])]),
        module(&[(6, &[1, 0x7f, 0, 0x41, 0, 0x0b]), (7, &[1, 1, b'g', 3, 0])]),
        module(&[
            (1, &[1, 0x60, 0, 0]),
            (2, &[1, 1, b'm', 0, 0x7e, 0, 0, 2, 1, b'f', 1, b'g']),
            (7, &[1, 1, b'f', 0, 1]),
        ]),
    ];
    for seed in seeds {
        compare(&seed);
        for i in 0..seed.len() {
            for byte in 0..=255 {
                let mut mutated = seed.clone();
                mutated[i] = byte;
                compare(&mutated);
            }
            compare(&seed[..i]);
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
        fuzz(&bytes);
    }
}

#[test]
fn delegated_legacy_try_initializer() {
    expression(&[0xa3, 0x06, 0x1c, 0x18, 0x3b, 0x0b]);
}

#[test]
fn exact_heap_and_packed_reference_limits_differ() {
    for index in [(1 << 20) - 1, 1 << 20, u32::MAX] {
        let mut heap = vec![0x62];
        binary::uint(&mut heap, index);
        let mut ref_null = vec![0xd0];
        ref_null.extend(&heap);
        ref_null.push(0x0b);
        expression(&ref_null);
        let mut table = vec![1, 0x63];
        table.extend(&heap);
        table.extend([0, 0]);
        compare(&module(&[(4, &table)]));
        for op in [24, 25, 37, 38] {
            let mut cast = vec![0xfb, op, 0, 0];
            cast.extend(&heap);
            cast.extend(&heap);
            cast.push(0x0b);
            expression(&cast);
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
            expression(&expr);
        }
    }
    for (prefix, limit) in [(0xfb, 40), (0xfc, 32), (0xfd, 0x120), (0xfe, 0x80)] {
        for opcode in 0..limit {
            for fill in [0, 1, 255] {
                let mut expr = vec![prefix];
                binary::uint(&mut expr, opcode);
                expr.extend([fill; 32]);
                expr.push(0x0b);
                expression(&expr);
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
        compare(&module(&[(1, &[1, 0x60, 0, 0]), (2, &imports)]));
    }
    for id in [2, 3, 4, 5, 6, 7, 13] {
        compare(&module(&[(id, &[0, 0])]));
    }
}
