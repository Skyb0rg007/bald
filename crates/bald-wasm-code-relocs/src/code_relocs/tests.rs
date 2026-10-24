use super::*;
use bald_wasm_const_expr::Element;
use bald_wasm_object::object::relocations::{Representation, Wide};

fn object<'a>(bytes: &'a [u8], rows: Vec<Reloc>) -> Object<'a> {
    let mut code = Chunk::new(bytes, 0);
    code.relocs = 0..rows.len();
    Object {
        code: vec![code],
        relocations: Wide::finish(rows),
        data: vec![Chunk::new(&[], 0)],
        runtime_data_segments: vec![true],
        elements: vec![Some(Element {
            ty: 0x70,
            values: Vec::new(),
        })],
        ..Object::default()
    }
}

#[test]
fn bounded_queries_match_linear_scans_for_all_widths_and_orders() {
    // This invariant must be updated with the probe bound if new fields widen.
    for kind in 0..=u8::MAX {
        assert!(Reloc::width_for(kind) <= 10);
    }
    let mut comparisons = 0;
    for count in [0usize, 1, 32, 128, 129, 257] {
        for shape in 0..3 {
            let rows: Vec<_> = (0..count)
                .map(|i| Reloc {
                    kind: (i % 28) as u8,
                    offset: match shape {
                        0 => (i * 37 % count) * 16,
                        1 => count - 1 - i,
                        _ => i % 32,
                    },
                    index: 0,
                    addend: 0,
                })
                .collect();
            let object = object(&[], rows);
            let rows = object.relocs(&object.code[0]);
            let indexed = rows.iter().map(|r| (r.offset, r)).collect();
            for start in 0..count * 16 + 16 {
                for len in [0, 1, 2, 5, 17] {
                    let end = start + len;
                    let expected = rows
                        .iter()
                        .any(|r| r.offset < end && start < r.offset + r.width());
                    assert_eq!(
                        overlaps(rows, &indexed, start, end),
                        expected,
                        "count={count} shape={shape} start={start} len={len}"
                    );
                    comparisons += 1;
                }
            }
        }
    }
    assert_eq!(comparisons, 132720);
}

#[test]
fn segment_checks_preserve_boundaries_diagnostics_and_publication() {
    let mut bytes = vec![0];
    let mut rows = Vec::new();
    for _ in 0..129 {
        bytes.push(0x41);
        rows.push(Reloc {
            kind: 4,
            offset: bytes.len(),
            index: 0,
            addend: 0,
        });
        bytes.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0]);
    }
    bytes.extend_from_slice(&[0xfc, 9]); // data.drop with a padded zero index.
    let start = bytes.len();
    bytes.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0, 0x0b]);
    for element in [false, true] {
        let mut bytes = bytes.clone();
        bytes[start - 1] = if element { 13 } else { 9 };
        let label = if element { "element" } else { "data" };
        for kind in 0..28 {
            let width = Reloc::width_for(kind);
            for offset in [
                start - width,
                start - width + 1,
                start,
                start + 4,
                start + 5,
            ] {
                let mut rows = rows.clone();
                rows.push(Reloc {
                    kind,
                    offset,
                    index: 0,
                    addend: 0,
                });
                let mut object = object(&bytes, rows);
                let result = check_code_relocations(&mut object);
                if offset < start + 5 && offset + width > start {
                    assert_eq!(
                        result.unwrap_err().to_string(),
                        format!("runtime {label} index overlaps a relocation")
                    );
                    assert!(object.code_data_refs.is_empty());
                    assert!(object.code_element_refs.is_empty());
                    // Segment validity errors must still precede overlap errors.
                    if element {
                        object.elements[0] = None;
                    } else {
                        object.runtime_data_segments[0] = false;
                    }
                    assert_eq!(
                        check_code_relocations(&mut object).unwrap_err().to_string(),
                        format!("runtime {label} indices require passive {label} segments")
                    );
                    if element {
                        object.elements.clear();
                    } else {
                        object.data.clear();
                    }
                    assert_eq!(
                        check_code_relocations(&mut object).unwrap_err().to_string(),
                        format!("invalid runtime {label} segment index")
                    );
                } else {
                    result.unwrap();
                    let refs = if element {
                        &object.code_element_refs
                    } else {
                        &object.code_data_refs
                    };
                    assert_eq!(refs, &[vec![(start, 0)]]);
                }
            }
        }
    }
}
