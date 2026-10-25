use crate::ordered_global_edits;
use anyhow::Result;
use bald_wasm_const_expr::global::GlobalRef;
use bald_wasm_object::object::{Object, Reloc, Symbol};

// Frozen original collection loop, before the final stable offset sort.
fn original(object: &Object<'_>, edits: &mut Vec<(Reloc, usize)>) -> Result<()> {
    for reference in &object.global_refs[0] {
        if edits.iter().any(|(r, _)| r.offset == reference.start) {
            continue;
        }
        let index = if reference.kind == 6 {
            reference.index as usize
        } else {
            object.initializer_symbol(reference)?
        };
        edits.push((
            Reloc {
                kind: match reference.kind {
                    0 => 0,
                    6 => 6,
                    _ => 7,
                },
                offset: reference.start,
                index: index.try_into()?,
                addend: 0,
            },
            reference.end - reference.start,
        ));
    }
    Ok(())
}

fn snapshot(edits: &[(Reloc, usize)]) -> Vec<(u8, usize, u32, i64, usize)> {
    edits
        .iter()
        .map(|(r, width)| (r.kind, r.offset, r.index, r.addend, *width))
        .collect()
}

fn symbols() -> Vec<Symbol<'static>> {
    [0, 2]
        .into_iter()
        .flat_map(|kind| {
            [0, 1].into_iter().map(move |index| Symbol {
                kind,
                index,
                flags: 2,
                offset: 0,
                size: 0,
                alignment: 0,
                name: "x",
            })
        })
        .collect()
}

#[test]
fn cursor_keeps_original_prefix_duplicates_widths_and_reference_order() {
    for count in [0, 1, 2, 8, 9, 31, 32, 33, 128, 1024] {
        for coverage in 0..6 {
            for duplicates in [false, true] {
                for kind_mode in 0..4 {
                    let mut refs = Vec::new();
                    let mut edits = Vec::new();
                    for i in 0..count {
                        let kind = match kind_mode {
                            0 => 0,
                            1 => 2,
                            2 => 6,
                            _ => [0, 2, 6][i % 3],
                        };
                        let reference = || GlobalRef {
                            start: i * 7 + 1,
                            end: i * 7 + 2 + i % 5,
                            kind,
                            index: if kind == 6 {
                                i as u32 * 17
                            } else {
                                (i % 2) as u32
                            },
                        };
                        refs.push(reference());
                        if duplicates {
                            refs.push(reference());
                        }
                        if coverage == 1 || (coverage == 2 && i.is_multiple_of(2)) || coverage == 5
                        {
                            edits.push((
                                Reloc {
                                    offset: i * 7 + 1,
                                    kind: 9,
                                    index: 99,
                                    addend: i as i64,
                                },
                                4,
                            ));
                            if coverage == 5 {
                                edits.push((
                                    Reloc {
                                        offset: i * 7 + 1,
                                        kind: 6,
                                        index: 13,
                                        addend: -7,
                                    },
                                    8,
                                ));
                            }
                        }
                    }
                    if coverage == 3 {
                        edits.insert(
                            0,
                            (
                                Reloc {
                                    offset: 0,
                                    kind: 7,
                                    index: 2,
                                    addend: 3,
                                },
                                5,
                            ),
                        );
                    } else if coverage == 4 {
                        edits.push((
                            Reloc {
                                offset: usize::MAX,
                                kind: 7,
                                index: 2,
                                addend: 3,
                            },
                            5,
                        ));
                    }
                    let object = Object {
                        symbols: symbols(),
                        global_refs: vec![refs],
                        ..Object::default()
                    };
                    let mut expected = edits.clone();
                    original(&object, &mut expected).unwrap();
                    ordered_global_edits(&object, 0, &mut edits).unwrap();
                    assert_eq!(
                        snapshot(&edits),
                        snapshot(&expected),
                        "count={count} coverage={coverage} duplicates={duplicates} kind={kind_mode}"
                    );
                }
            }
        }
    }
}

#[test]
fn cursor_keeps_missing_symbol_errors_and_ignores_covered_invalid_references() {
    for duplicate in [false, true] {
        for covered in [false, true] {
            for position in [0, 1, 17, 63] {
                let refs: Vec<_> = (0..64)
                    .flat_map(|i| {
                        (0..if duplicate { 2 } else { 1 }).map(move |_| GlobalRef {
                            start: i * 7 + 1,
                            end: i * 7 + 2,
                            kind: 2,
                            index: if i == position { 999 } else { 0 },
                        })
                    })
                    .collect();
                let object = Object {
                    symbols: symbols(),
                    global_refs: vec![refs],
                    ..Object::default()
                };
                let mut edits = if covered {
                    vec![(
                        Reloc {
                            offset: position * 7 + 1,
                            kind: 7,
                            index: 0,
                            addend: 0,
                        },
                        5,
                    )]
                } else {
                    vec![]
                };
                let mut expected = edits.clone();
                let old = original(&object, &mut expected).map_err(|e| format!("{e:#}"));
                let new =
                    ordered_global_edits(&object, 0, &mut edits).map_err(|e| format!("{e:#}"));
                assert_eq!(new, old);
                assert_eq!(new.is_ok(), covered);
                assert_eq!(snapshot(&edits), snapshot(&expected));
            }
        }
    }
}
