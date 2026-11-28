use bald_binary_read::endian::{ByteOrder, Le};
use bald_wasm_binary::binary::Reader;
use bald_wasm_compress::compress::{Edit, rewrite};
use bald_wasm_object::object::Reloc;

const VALUES: [u64; 17] = [
    0,
    1,
    63,
    64,
    127,
    128,
    16383,
    16384,
    (1 << 21) - 1,
    1 << 21,
    (1 << 28) - 1,
    1 << 28,
    1 << 31,
    u32::MAX as u64,
    1 << 32,
    1 << 63,
    u64::MAX,
];

/// One `i32.const`-like operand per value, each with a relocation of `kind`,
/// and an edit growing each opcode to two bytes; with each operand's value.
fn operands(kind: u8) -> (Vec<u8>, Vec<(Reloc, u64)>, Vec<Edit>) {
    let (mut input, mut relocs, mut edits) = (Vec::new(), Vec::new(), Vec::new());
    for value in VALUES {
        let prefix = input.len();
        input.push(0x41);
        let r = Reloc { kind, offset: input.len(), index: 0, addend: 0 };
        if r.width() <= 5 && value > u64::from(u32::MAX) {
            continue;
        }
        input.resize(input.len() + r.width(), 0);
        r.write_value(&mut input[r.offset..], value).unwrap();
        relocs.push((r, value));
        edits.push((prefix, prefix + 1, vec![0x80, 1]));
    }
    relocs.reverse();
    (input, relocs, edits)
}

fn value(r: &Reloc, bytes: &[u8]) -> u64 {
    match r.width() {
        4 => u64::from(Le::get_at::<u32>(bytes, 0)),
        8 => Le::get_at::<u64>(bytes, 0),
        10 if !r.signed() => Reader::new(bytes).u64().unwrap(),
        _ if r.signed() => Reader::new(bytes).i64().unwrap() as u64,
        _ => u64::from(Reader::new(bytes).u32().unwrap()),
    }
}

#[test]
fn all_relocation_kinds_and_value_boundaries_keep_values_at_mapped_offsets() {
    for kind in 0..=27 {
        let (input, relocs, edits) = operands(kind);
        let rows: Vec<_> = relocs.iter().map(|(r, _)| r.clone()).collect();
        let (output, map) = rewrite(&input, rows.iter().cloned(), vec![], false).unwrap();
        assert_eq!(output, input, "kind {kind}: nothing to rewrite");
        for offset in 0..=input.len() as i64 {
            assert_eq!(map.address(offset).unwrap(), offset as u64);
        }
        for edits in [vec![], edits] {
            let grown = edits.len();
            let (output, map) = rewrite(&input, rows.iter().cloned(), edits, true).unwrap();
            for (r, expected) in &relocs {
                let at = map.address(r.offset as i64).unwrap() as usize;
                // Five-byte fields carry 32 bits, sign-extended when signed.
                let mask = if r.width() <= 5 { u64::from(u32::MAX) } else { u64::MAX };
                assert_eq!(value(r, &output[at..]) & mask, *expected, "kind {kind}");
                if grown != 0 {
                    assert_eq!(&output[at - 2..at], [0x80, 1]);
                }
            }
            let end = map.address(input.len() as i64).unwrap();
            assert_eq!(end, output.len() as u64);
            if matches!(rows[0].width(), 4 | 8) {
                assert_eq!(output.len(), input.len() + grown, "fixed-width fields keep their size");
            } else {
                assert!(output.len() < input.len() + grown, "padded LEB fields shrink");
            }
        }
    }
}

#[test]
fn malformed_fields_and_overlapping_edits_are_errors() {
    for kind in 0..=27 {
        for length in 0..=11 {
            for byte in [0, 1, 0x7f, 0x80, 0xff] {
                let input = vec![byte; length];
                for offset in [length, usize::MAX] {
                    let r = Reloc { kind, offset, index: 0, addend: 0 };
                    if matches!(r.width(), 4 | 8) {
                        continue;
                    }
                    assert!(rewrite(&input, [r], vec![], true).is_err(), "kind {kind}, offset {offset}");
                }
            }
        }
    }
    for edits in [vec![(0, 2, vec![1]), (1, 3, vec![2])], vec![(2, 1, vec![])], vec![(0, 9, vec![])]] {
        let error = rewrite(&[0; 8], [], edits, true).err().unwrap();
        assert_eq!(error.to_string(), "invalid compression relocation range");
    }
    // Insertions at one offset keep their order.
    let (output, _) = rewrite(&[0; 8], [], vec![(0, 0, vec![1]), (0, 0, vec![2])], true).unwrap();
    assert_eq!(output, [1, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
}
