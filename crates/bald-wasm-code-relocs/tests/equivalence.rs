mod reference;
use bald_wasm_code_relocs::code_relocs::check_code_relocations;
use bald_wasm_object::object::relocations::{Representation, Wide};
use bald_wasm_object::object::{Chunk, Object, Reloc, Symbol};

fn object<'a>(bodies: &[(&'a [u8], Vec<Reloc>)]) -> Object<'a> {
    let mut rows = Vec::new();
    let code = bodies
        .iter()
        .map(|(bytes, relocs)| {
            let mut chunk = Chunk::new(bytes, 0);
            let start = rows.len();
            rows.extend(relocs.iter().cloned());
            chunk.relocs = start..rows.len();
            chunk
        })
        .collect();
    let mut object = Object {
        code,
        relocations: Wide::finish(rows),
        data: vec![Chunk::new(&[], 0)],
        runtime_data_segments: vec![true],
        symbols: vec![Symbol {
            kind: 0,
            flags: 0,
            index: 0,
            offset: 0,
            size: 0,
            alignment: 0,
            name: "function",
        }],
        code_data_refs: vec![vec![(99, 99)]],
        code_element_refs: vec![vec![(88, 88)]],
        ..Object::default()
    };
    object.type_info.read(&[1, 0x60, 0, 0]).unwrap();
    object
}

#[test]
fn deferred_maps_match_the_original_across_bodies_errors_and_duplicate_starts() {
    let relocation = |kind, offset, index| Reloc {
        kind,
        offset,
        index,
        addend: 0,
    };
    let ordinary = &[0, 0x10, 0x80, 0x80, 0x80, 0x80, 0, 0x0b][..];
    let typed = &[0, 0x02, 0x80, 0x80, 0x80, 0x80, 0, 0x0b, 0x0b][..];
    let function = &[0, 0xd2, 0x80, 0x80, 0x80, 0x80, 0, 0x1a, 0x0b][..];
    let segment = &[0, 0xfc, 9, 0, 0x0b][..];
    let cases = [
        (ordinary, vec![relocation(0, 2, 0)]),
        (&[0, 0x0b], vec![]),
        (typed, vec![relocation(6, 2, 0)]),
        (typed, vec![]),
        (typed, vec![relocation(6, 2, 0), relocation(6, 2, 1)]),
        (function, vec![relocation(0, 2, 0)]),
        (function, vec![]),
        (segment, vec![]),
        (segment, vec![relocation(4, 3, 0)]),
        (&[0, 0xfc, 9, 1, 0x0b], vec![]),
        (&[0, 0xff], vec![relocation(0, 1, 0)]),
    ];
    for case in cases {
        let inputs = [(ordinary, vec![relocation(0, 2, 0)]), case];
        let mut actual = object(&inputs);
        let mut expected = object(&inputs);
        assert_eq!(
            check_code_relocations(&mut actual).map_err(|e| e.to_string()),
            reference::check_code_relocations(&mut expected).map_err(|e| e.to_string())
        );
        assert_eq!(actual.code_data_refs, expected.code_data_refs);
        assert_eq!(actual.code_element_refs, expected.code_element_refs);
    }
}
