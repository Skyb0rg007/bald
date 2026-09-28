#[path = "support/differential.rs"]
mod differential;
mod support;
use bald_wasm_binary::binary::{Reader, sint, uint};
use bald_wasm_const_expr::{Element, Expression};
use differential::compare;

fn fixtures() -> Vec<Vec<u8>> {
    let mut cases = vec![vec![0x0b]];
    for opcode in [0x23, 0xd2] {
        for index in [0, 1, 7, 8, 127, 128, u32::MAX] {
            let mut bytes = vec![opcode];
            uint(&mut bytes, index);
            bytes.push(0x0b);
            cases.push(bytes);
        }
    }
    for opcode in [0x41, 0x42] {
        for value in [
            i32::MIN as i64,
            -65,
            -64,
            -1,
            0,
            63,
            64,
            i32::MAX as i64,
            i64::MIN,
            i64::MAX,
        ] {
            let mut bytes = vec![opcode];
            if opcode == 0x41 {
                sint(&mut bytes, value as i32);
            } else {
                bald_binary_write::write_sleb128(&mut bytes, value);
            }
            bytes.push(0x0b);
            cases.push(bytes);
        }
    }
    for byte in 0..=255 {
        cases.push(vec![0xd0, byte, 0x0b]);
    }
    for opcode in [0x43, 0x44] {
        for byte in [0, 0x0b, 0x7f, 0xff] {
            let mut bytes = vec![opcode];
            bytes.extend(vec![byte; if opcode == 0x43 { 4 } else { 8 }]);
            bytes.push(0x0b);
            cases.push(bytes);
        }
    }
    let mut simd = vec![0xfd, 12];
    simd.extend(0..16);
    simd.push(0x0b);
    cases.push(simd);
    for op in [0, 1, 6, 7, 8, 26, 27, 28] {
        let mut bytes = vec![0xfb, op];
        if op <= 8 {
            bytes.push(3);
            if op == 8 {
                bytes.push(5);
            }
        }
        bytes.push(0x0b);
        cases.push(bytes);
    }
    cases.extend([
        vec![0x41, 1, 0x41, 2, 0x6a, 0xfb, 0, 3, 0xfb, 8, 2, 1, 0x0b],
        vec![0x23, 1, 0xd2, 2, 0xd0, 3, 0xfb, 0, 4, 0x0b],
        vec![0xd2, 0x81, 0x80, 0x80, 0x80, 0, 0x0b],
        vec![0xfb, 0x80, 0, 3, 0x0b],
        vec![0xd0, 0x83, 0x80, 0x80, 0x80, 0, 0x0b],
        vec![0x02, 0x40, 0x0b, 0x0b],
        vec![0x0b, 0xff],
    ]);
    cases
}
#[test]
fn supported_instructions_and_mutations_match_previous_pipeline() {
    for bytes in fixtures() {
        for passive in [false, true] {
            compare(&bytes, passive);
            for end in 0..bytes.len() {
                compare(&bytes[..end], passive);
            }
        }
        for pos in 0..bytes.len() {
            for value in [0, 1, 7, 11, 63, 64, 127, 128, 255] {
                let mut changed = bytes.clone();
                changed[pos] = value;
                compare(&changed, true);
            }
        }
    }
    for first in 0..=255 {
        for second in 0..=255 {
            compare(&[first, second, 0x0b], true);
        }
    }
}
#[test]
fn deterministic_long_inputs_match_previous_pipeline() {
    let mut seed = 137u64;
    for _ in 0..20_000 {
        let mut bytes = Vec::new();
        for _ in 0..32 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            bytes.push(seed as u8);
        }
        bytes.push(0x0b);
        compare(&bytes, true);
        bytes[0] = [0x41, 0x42, 0xd0, 0xd2, 0xfb, 0xfd][seed as usize % 6];
        compare(&bytes, true);
    }
}
#[test]
fn compact_function_lists_and_nulls_preserve_existing_output() {
    let element = Element {
        ty: 0x70,
        values: vec![Expression::function(0), Expression::function(128)],
    };
    let mut bytes = vec![];
    element.write(&mut bytes, &[], |si| Ok(si + 129)).unwrap();
    assert_eq!(bytes, [1, 0, 2, 0x81, 1, 0x81, 2]);
    let element = Element {
        ty: 0x70,
        values: vec![Expression::read(&mut Reader::new(&[0xd0, 0x70, 0x0b]), true).unwrap()],
    };
    bytes.clear();
    element.write(&mut bytes, &[], |_| unreachable!()).unwrap();
    assert_eq!(bytes, [5, 0x70, 1, 0xd0, 0x70, 0x0b]);
}
#[test]
fn failed_binding_preserves_references_and_validity() {
    let mut value = Expression::read(&mut Reader::new(&[0xd2, 0, 0x23, 1, 0x0b]), true).unwrap();
    let mut symbols = hashbrown::HashMap::new();
    symbols.insert((0, 0), 99);
    assert!(value.bind(&symbols, 0).is_err());
    assert!(value.symbols.is_empty());
    value.validate_indices(0, 1, 2).unwrap();
    symbols.insert((2, 1), 101);
    value.bind(&symbols, 0).unwrap();
    assert_eq!(value.symbols, [(0, 99), (2, 101)]);
}
