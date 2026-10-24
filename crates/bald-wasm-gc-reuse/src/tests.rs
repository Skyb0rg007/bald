use super::{Seeds, key, seed_json};
use bald_wasm_const_expr::global::GlobalRef;
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_object::object::relocations::{Representation, Wide};
use bald_wasm_object::object::{Chunk, Comdat, Object, Reloc, Symbol};
use bald_wasm_values::reachable::Reachable;
use std::collections::BTreeSet;

#[test]
fn seed_json_preserves_discovery_order_and_dense_bitmap_coordinates() {
    let positions = [(3, 128), (0, 64), (2, 127), (0, 0), (3, 0), (2, 0)];
    for mode in 0..3 {
        for count in [0, 1, positions.len()] {
            let mut seeds = if mode == 2 {
                Reachable::from_bits(vec![(0, 65), (2, 0), (2, 128), (4, 129)], vec![0; 7])
            } else {
                Reachable::new([65, 0, 128, 129], mode == 1)
            };
            for _ in 0..2 {
                for &position in &positions[..count] {
                    seeds.insert(position);
                }
            }
            let expected: &[u8] = match count {
                0 => b"[]",
                1 => b"[[3,128]]",
                _ if mode == 0 => b"[[3,128],[0,64],[2,127],[0,0],[3,0],[2,0]]",
                _ => b"[[0,0],[0,64],[2,0],[2,127],[3,0],[3,128]]",
            };
            assert_eq!(seed_json(&seeds), expected, "mode={mode} count={count}");
        }
    }
    let mut seeds = Reachable::new([0, 10001], false);
    seeds.insert((1, 10000));
    assert_eq!(seed_json(&seeds), b"[[1,10000]]");
}

fn fixture() -> Object<'static> {
    let mut chunk = Chunk::new(&[0; 32], 0);
    chunk.relocs = 0..2;
    Object {
        name: "fixture".into(),
        symbols: vec![
            Symbol {
                kind: 1,
                flags: 0,
                index: 0,
                offset: 8,
                size: 16,
                alignment: 2,
                name: "data",
            },
            Symbol {
                kind: 0,
                flags: 0,
                index: 0,
                offset: 0,
                size: 0,
                alignment: 0,
                name: "callee",
            },
        ],
        code: vec![chunk],
        data: vec![Chunk::new(&[7; 32], 0)],
        relocations: Wide::finish(vec![
            Reloc {
                kind: 5,
                index: 0,
                offset: 0,
                addend: 4,
            },
            Reloc {
                kind: 6,
                index: 99,
                offset: 8,
                addend: 0,
            },
        ]),
        global_refs: vec![vec![GlobalRef {
            kind: 0,
            index: 0,
            start: 1,
            end: 2,
        }]],
        constructors: vec![(1, 1)],
        ..Object::default()
    }
}
fn proof(object: &Object<'_>) -> [u8; 16] {
    key(
        std::slice::from_ref(object),
        &Definitions::new(),
        &[true],
        Seeds {
            code: &Reachable::new([1], false),
            data: &Reachable::new([1], false),
            globals: &BTreeSet::new(),
            tags: &BTreeSet::new(),
        },
        b"policy",
    )
}
#[test]
fn geometry_payload_and_unconsumed_runtime_positions_are_not_graph_dependencies() {
    let original = proof(&fixture());
    let mut object = fixture();
    object.symbols[0].offset = u64::MAX;
    object.symbols[0].size = 0;
    object.symbols[0].alignment = 63;
    object.code[0].bytes = &[0; 64];
    object.code[0].start = 999;
    object.data[0].bytes = &[99; 128];
    object.data[0].alignment_and_flags = 63;
    object.code_data_refs = vec![vec![(4, 6)]];
    object.code_element_refs = vec![vec![(6, 9)]];
    object.runtime_data_segments = vec![true];
    object.runtime_element_segments = true;
    object.constructors[0].0 = u32::MAX;
    object.global_refs[0][0].start = 100;
    object.global_refs[0][0].end = 200;
    object.global_refs[0].push(GlobalRef {
        kind: 6,
        index: 88,
        start: 3,
        end: 4,
    });
    assert_eq!(original, proof(&object));
}
#[test]
fn relocation_positions_addends_and_non_type_encoding_changes_preserve_edges() {
    let original = proof(&fixture());
    for kind in (0..28).filter(|&k| !matches!(k, 6 | 9)) {
        let mut object = fixture();
        object.relocations = Wide::finish(vec![
            Reloc {
                kind,
                index: 0,
                offset: 31,
                addend: i64::MIN,
            },
            Reloc {
                kind: 6,
                index: 0,
                offset: 2,
                addend: 88,
            },
        ]);
        assert_eq!(original, proof(&object), "kind={kind}");
    }
}
#[test]
fn changed_targets_type_to_symbol_and_ordered_edges_invalidate_the_closure() {
    let original = proof(&fixture());
    let mut seen = BTreeSet::new();
    for records in [
        vec![
            Reloc {
                kind: 5,
                index: 1,
                offset: 0,
                addend: 4,
            },
            Reloc {
                kind: 6,
                index: 99,
                offset: 8,
                addend: 0,
            },
        ],
        vec![
            Reloc {
                kind: 5,
                index: 0,
                offset: 0,
                addend: 4,
            },
            Reloc {
                kind: 0,
                index: 1,
                offset: 8,
                addend: 0,
            },
        ],
        vec![
            Reloc {
                kind: 0,
                index: 1,
                offset: 8,
                addend: 0,
            },
            Reloc {
                kind: 5,
                index: 0,
                offset: 0,
                addend: 4,
            },
        ],
    ] {
        let mut object = fixture();
        object.relocations = Wide::finish(records);
        let current = proof(&object);
        assert_ne!(original, current);
        assert!(
            seen.insert(current),
            "edge order and multiplicity must remain distinct"
        );
    }
}
#[test]
fn root_classification_discard_policy_and_initializer_bindings_remain_proved() {
    let original = proof(&fixture());
    for change in 0..10 {
        let mut object = fixture();
        match change {
            0 => object.symbols[0].flags |= 0x10,
            1 => object.symbols[0].index += 1,
            2 => object.data[0].discarded = true,
            3 => object.data[0].retain = true,
            4 => object.lazy = true,
            5 => object.global_refs[0][0].index += 1,
            6 => object.global_refs[0][0].kind = 2,
            7 => object.comdats.push(Comdat {
                name: "group",
                entries: vec![(0, 0)],
            }),
            8 => object.constructors[0].1 = 0,
            _ => object.symbols[0].name = "other",
        }
        assert_ne!(original, proof(&object), "change={change}");
    }
}

#[test]
fn global_relocation_matching_and_section_only_edges_invalidate() {
    let mut object = fixture();
    let mut global = Chunk::new(&[0; 32], 0);
    global.relocs = 0..1;
    object.defined_globals.push(global);
    let records = |offset, kind| {
        Wide::finish(vec![
            Reloc {
                kind,
                index: 0,
                offset,
                addend: 0,
            },
            Reloc {
                kind: 6,
                index: 99,
                offset: 8,
                addend: 0,
            },
        ])
    };
    object.relocations = records(1, 7);
    let original = proof(&object);
    object.relocations = records(2, 7);
    assert_ne!(original, proof(&object));
    object.relocations = records(1, 9);
    assert_ne!(original, proof(&object));
}
