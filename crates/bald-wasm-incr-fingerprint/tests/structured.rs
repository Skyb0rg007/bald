use bald_wasm_incr_fingerprint::{
    code_relocations, content, direct_call_relocations, offsets, relocations,
};
use bald_wasm_object::object::relocations::{Narrow, Representation, Wide};
use bald_wasm_object::object::{Chunk, Object, Reloc};

fn object(records: &[Reloc], narrow: bool) -> Object<'static> {
    Object {
        relocations: if narrow {
            Narrow::finish(
                records
                    .iter()
                    .map(|r| Narrow::encode(r.kind, r.offset as u32, r.index, r.addend).unwrap())
                    .collect(),
            )
        } else {
            Wide::finish(records.to_vec())
        },
        ..Object::default()
    }
}
fn chunk(count: usize) -> Chunk<'static> {
    let mut chunk = Chunk::new(&[0; 32], 0);
    chunk.relocs = 0..count;
    chunk
}

#[test]
fn paired_tuple_edits_order_and_multiplicity_are_observed() {
    for narrow in [false, true] {
        let records = vec![
            Reloc {
                kind: 4,
                offset: 1,
                index: 3,
                addend: 7,
            },
            Reloc {
                kind: 4,
                offset: 9,
                index: 5,
                addend: 11,
            },
        ];
        let base = object(&records, narrow);
        let body = chunk(2);
        let fingerprint = relocations(&base, &body);
        for field in 0..3 {
            for delta in [1, 2, 127, 65536] {
                let mut changed = records.clone();
                match field {
                    0 => {
                        changed[0].kind = 3;
                        changed[1].kind = 5;
                    }
                    1 => {
                        changed[0].index += delta;
                        changed[1].index ^= delta;
                    }
                    _ => {
                        changed[0].addend += i64::from(delta);
                        changed[1].addend -= i64::from(delta);
                    }
                }
                assert_ne!(fingerprint, relocations(&object(&changed, narrow), &body));
            }
        }
        let mut changed = records.clone();
        changed.reverse();
        assert_ne!(fingerprint, relocations(&object(&changed, narrow), &body));
        changed = vec![records[0].clone(), records[0].clone(), records[1].clone()];
        assert_ne!(
            fingerprint,
            relocations(&object(&changed, narrow), &chunk(3))
        );
        // Offsets are deliberately absent from the operand proof: a moved body
        // reuses the values but writes them at its separately saved new offsets.
        changed = records.clone();
        changed[0].offset += 1;
        changed[1].offset += 2;
        let moved = object(&changed, narrow);
        assert_eq!(fingerprint, relocations(&moved, &body));
        assert_ne!(offsets(&base, &body), offsets(&moved, &body));
        assert_ne!(content(&base, &body), content(&moved, &body));
    }
}

#[test]
fn segment_sequences_have_distinct_boundaries_and_direct_calls_keep_order() {
    let body = chunk(0);
    let mut a = Object {
        code_data_refs: vec![vec![(0, 1), (4, 2)]],
        ..Object::default()
    };
    let b = Object {
        code_data_refs: vec![vec![(0, 1)]],
        code_element_refs: vec![vec![(4, 2)]],
        ..Object::default()
    };
    assert_ne!(
        code_relocations(&a, 0, &body),
        code_relocations(&b, 0, &body)
    );
    a.code_data_refs[0].reverse();
    assert_ne!(
        code_relocations(&a, 0, &body),
        code_relocations(&b, 0, &body)
    );
    let mut records = vec![
        Reloc {
            kind: 0,
            offset: 1,
            index: 3,
            addend: 0,
        },
        Reloc {
            kind: 0,
            offset: 9,
            index: 5,
            addend: 0,
        },
    ];
    let old = direct_call_relocations(&object(&records, true), &chunk(2));
    records.reverse();
    assert_ne!(
        old,
        direct_call_relocations(&object(&records, true), &chunk(2))
    );
}

#[test]
fn wide_addends_do_not_cancel_after_tuple_hashing() {
    // Construct the exact cancellation that defeated the old raw addend fold.
    fn mix(h: u64, v: u64) -> u64 {
        (h ^ v).wrapping_mul(0x100000001b3).rotate_left(29)
    }
    let h = 0x9e3779b97f4a7c15;
    let first = 7;
    let second = 11;
    let changed = u64::MAX - 1;
    let cancel = mix(h, first) ^ mix(h, changed) ^ second;
    assert_eq!(mix(mix(h, first), second), mix(mix(h, changed), cancel));
    let records = vec![
        Reloc {
            kind: 15,
            offset: 1,
            index: 3,
            addend: first as i64,
        },
        Reloc {
            kind: 15,
            offset: 9,
            index: 5,
            addend: second as i64,
        },
    ];
    let mut edited = records.clone();
    edited[0].addend = changed as i64;
    edited[1].addend = cancel as i64;
    assert_ne!(
        relocations(&object(&records, false), &chunk(2)),
        relocations(&object(&edited, false), &chunk(2))
    );
}
