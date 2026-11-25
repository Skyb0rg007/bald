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
        symbols: vec![Symbol { kind: 0, flags: 0, index: 0, offset: 0, size: 0, alignment: 0, name: "function" }],
        code_data_refs: vec![vec![(99, 99)]],
        code_element_refs: vec![vec![(88, 88)]],
        ..Object::default()
    };
    object.type_info.read(&[1, 0x60, 0, 0]).unwrap();
    object
}

/// The data-segment reads recorded for the second body, or the error.
type Expected = Result<Vec<(usize, usize)>, String>;

#[test]
fn operands_are_checked_against_relocations_and_segment_reads_recorded_per_body() {
    let relocation = |kind, offset, index| Reloc { kind, offset, index, addend: 0 };
    let ordinary = &[0, 0x10, 0x80, 0x80, 0x80, 0x80, 0, 0x0b][..];
    let typed = &[0, 0x02, 0x80, 0x80, 0x80, 0x80, 0, 0x0b, 0x0b][..];
    let function = &[0, 0xd2, 0x80, 0x80, 0x80, 0x80, 0, 0x1a, 0x0b][..];
    let segment = &[0, 0xfc, 9, 0, 0x0b][..];
    let ok = Ok;
    let err = |message: &str| Err(message.to_owned());
    let cases: [(&[u8], _, Expected); 11] = [
        (ordinary, vec![relocation(0, 2, 0)], ok(vec![])),
        (&[0, 0x0b], vec![], ok(vec![])),
        (typed, vec![relocation(6, 2, 0)], ok(vec![])),
        (typed, vec![], err("GC/typed-reference code type index requires a padded R_WASM_TYPE_INDEX_LEB relocation")),
        // Of two relocations at one offset, the last is the operand's.
        (typed, vec![relocation(6, 2, 0), relocation(6, 2, 1)], err("code type index and relocation disagree")),
        (function, vec![relocation(0, 2, 0)], ok(vec![])),
        (function, vec![], err("ref.func requires a function-index relocation")),
        (segment, vec![], ok(vec![(3, 0)])),
        (segment, vec![relocation(4, 3, 0)], err("runtime data index overlaps a relocation")),
        (&[0, 0xfc, 9, 1, 0x0b], vec![], err("invalid runtime data segment index")),
        (&[0, 0xff], vec![relocation(0, 1, 0)], err("unsupported or malformed instruction")),
    ];
    for (bytes, relocs, expected) in cases {
        let inputs = [(ordinary, vec![relocation(0, 2, 0)]), (bytes, relocs)];
        let mut object = object(&inputs);
        let result = check_code_relocations(&mut object).map_err(|e| e.to_string());
        match expected {
            Ok(data) => {
                assert_eq!(result, Ok(()), "{bytes:?}");
                assert_eq!((object.code_data_refs, object.code_element_refs), (vec![vec![], data], vec![vec![]; 2]));
            }
            Err(message) => {
                assert_eq!(result, Err(message), "{bytes:?}");
                // A rejected object keeps its earlier maps.
                assert_eq!(
                    (object.code_data_refs, object.code_element_refs),
                    (vec![vec![(99, 99)]], vec![vec![(88, 88)]])
                );
            }
        }
    }
}
