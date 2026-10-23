mod reference;

use bald_wasm_compress::compress::{Edit, rewrite};
use bald_wasm_object::object::Reloc;

fn compare(input: &[u8], relocs: &[Reloc], edits: Vec<Edit>, compress: bool) {
    let expected = reference::rewrite(input, relocs.iter().cloned(), edits.clone(), compress);
    let actual = rewrite(input, relocs.iter().cloned(), edits, compress);
    match (expected, actual) {
        (Ok((expected, old_map)), Ok((actual, new_map))) => {
            assert_eq!(actual, expected);
            for offset in [-1, i64::MIN, i64::MAX]
                .into_iter()
                .chain(0..=input.len() as i64 + 1)
            {
                assert_eq!(
                    new_map.address(offset).map_err(|e| e.to_string()),
                    old_map.address(offset).map_err(|e| e.to_string()),
                    "offset {offset}"
                );
            }
        }
        (Err(expected), Err(actual)) => assert_eq!(actual.to_string(), expected.to_string()),
        _ => panic!("rewrite success/failure differs"),
    }
}

#[test]
fn all_relocation_kinds_and_value_boundaries_preserve_bytes_and_offsets() {
    let values = [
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
        u64::from(u32::MAX),
        1 << 32,
        1 << 63,
        u64::MAX,
    ];
    for kind in 0..=27 {
        let mut input = Vec::new();
        let mut relocs = Vec::new();
        let mut edits = Vec::new();
        for value in values {
            let prefix = input.len();
            input.push(0x41);
            let r = Reloc {
                kind,
                offset: input.len(),
                index: 0,
                addend: 0,
            };
            if r.width() <= 5 && value > u64::from(u32::MAX) {
                continue;
            }
            input.resize(input.len() + r.width(), 0);
            r.write_value(&mut input[r.offset..], value).unwrap();
            relocs.push(r);
            edits.push((prefix, prefix + 1, vec![0x80, 1]));
        }
        relocs.reverse();
        for compress in [false, true] {
            compare(&input, &relocs, vec![], compress);
            compare(&input, &relocs, edits.clone(), compress);
        }
    }
}

#[test]
fn malformed_fields_and_overlapping_edits_keep_their_errors() {
    for kind in 0..=27 {
        for length in 0..=11 {
            for byte in [0, 1, 0x7f, 0x80, 0xff] {
                let input = vec![byte; length];
                for offset in [0, length, usize::MAX] {
                    let r = Reloc {
                        kind,
                        offset,
                        index: 0,
                        addend: 0,
                    };
                    compare(&input, &[r], vec![], true);
                }
            }
        }
    }
    for edits in [
        vec![(0, 2, vec![1]), (1, 3, vec![2])],
        vec![(2, 1, vec![])],
        vec![(0, 9, vec![])],
        vec![(0, 0, vec![1]), (0, 0, vec![2])],
    ] {
        compare(&[0; 8], &[], edits, true);
    }
}
