mod reference;

use bald_wasm_const_expr::global::GlobalRef;
use bald_wasm_global_order::order;
use bald_wasm_object::object::relocations::{Narrow, Representation, Wide};
use bald_wasm_object::object::{Chunk, Object, Reloc, Symbol};
use std::cell::RefCell;

fn fixture(count: usize, width: usize, shape: usize) -> Object<'static> {
    let mut object = Object {
        name: "globals.o".into(),
        ..Object::default()
    };
    let mut all = Vec::new();
    for i in 0..count {
        object.symbols.push(Symbol {
            kind: 2,
            flags: 0,
            index: i as u32,
            offset: 0,
            size: 0,
            alignment: 0,
            name: "global",
        });
        let mut refs = Vec::new();
        let mut relocs = Vec::new();
        for (j, target) in (i.saturating_sub(width)..i).enumerate() {
            let start = 1 + j * 6;
            let implicit = shape == 3 && j % 2 != 0 || shape == 6;
            refs.push(GlobalRef {
                start,
                end: start + 5,
                kind: 2,
                index: if implicit { target as u32 } else { i as u32 },
            });
            if shape == 3 && j % 2 != 0 {
                continue;
            }
            let reloc = Reloc {
                kind: 7,
                offset: start + usize::from(shape == 6),
                index: target as u32,
                addend: 0,
            };
            if shape == 5 {
                relocs.push(Reloc {
                    kind: 6,
                    index: u32::MAX,
                    ..reloc.clone()
                });
            }
            relocs.push(reloc.clone());
            if shape == 4 {
                relocs.push(Reloc {
                    index: i as u32,
                    ..reloc
                });
            }
        }
        if shape == 1 {
            relocs.reverse();
        }
        if shape == 2 {
            refs.reverse();
        }
        let first = all.len();
        all.extend(relocs);
        let mut chunk = Chunk::new(&[], 0);
        chunk.relocs = first..all.len();
        object.defined_globals.push(chunk);
        object.global_refs.push(refs);
    }
    object.relocations = if shape == 7 {
        Wide::finish(all)
    } else {
        Narrow::finish(
            all.iter()
                .map(|r| Narrow::encode(r.kind, r.offset as u32, r.index, r.addend).unwrap())
                .collect(),
        )
    };
    object
}

fn compare(objects: &[Object<'_>], original: Vec<(usize, usize)>) {
    let mut expected = original.clone();
    let expected_trace = RefCell::new(Vec::new());
    let before = reference::order(objects, &mut expected, |r| {
        expected_trace.borrow_mut().push(r);
        r
    })
    .map_err(|e| e.to_string());
    let mut actual = original;
    let actual_trace = RefCell::new(Vec::new());
    let after = order(objects, &mut actual, |r| {
        actual_trace.borrow_mut().push(r);
        r
    })
    .map_err(|e| e.to_string());
    assert_eq!(after, before);
    assert_eq!(actual, expected);
    assert_eq!(actual_trace.into_inner(), expected_trace.into_inner());
}

#[test]
fn relocation_matching_preserves_order_diagnostics_and_resolution_calls() {
    for count in [0, 1, 2, 8, 32] {
        for width in [0, 1, 4, 8, 9, 16, 64] {
            for shape in 0..8 {
                let objects = [fixture(count, width, shape)];
                compare(&objects, (0..count).map(|i| (0, i)).collect());
                compare(&objects, (0..count).rev().map(|i| (0, i)).collect());
                compare(&objects, (1..count).map(|i| (0, i)).collect());
            }
        }
    }
}

#[test]
fn repeated_queries_and_cycle_errors_keep_the_first_match() {
    let mut object = fixture(32, 16, 4);
    for refs in &mut object.global_refs {
        for reference in refs.iter_mut() {
            reference.start = 1;
        }
    }
    compare(&[object], (0..32).rev().map(|i| (0, i)).collect());
    let mut object = fixture(32, 16, 0);
    object.relocations = Wide::finish(
        (0..32)
            .flat_map(|i| {
                (0..i.min(16)).map(move |j| Reloc {
                    kind: 7,
                    offset: 1 + j * 6,
                    index: i as u32,
                    addend: 0,
                })
            })
            .collect(),
    );
    compare(&[object], (0..32).rev().map(|i| (0, i)).collect());
}

#[test]
fn irrelevant_references_do_not_require_a_global_chunk() {
    let mut object = fixture(1, 0, 0);
    object.global_refs[0].push(GlobalRef {
        start: 1,
        end: 6,
        kind: 2,
        index: 0,
    });
    object.global_refs.push(vec![GlobalRef {
        start: 1,
        end: 6,
        kind: 0,
        index: u32::MAX,
    }]);
    compare(&[object], vec![(0, 0), (0, 1)]);
}
