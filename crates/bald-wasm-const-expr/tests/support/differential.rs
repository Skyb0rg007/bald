use crate::support::{Element, Expression};
use anyhow::Result;
use bald_wasm_binary::binary::Reader;
use bald_wasm_const_expr as current;

pub fn compare(bytes: &[u8], passive: bool) {
    let mut old_reader = Reader::new(bytes);
    let mut new_reader = Reader::new(bytes);
    let old = Expression::read(&mut old_reader, passive);
    let new = current::Expression::read(&mut new_reader, passive);
    assert_eq!(
        old.is_ok(),
        new.is_ok(),
        "parse mismatch: {bytes:?}, passive={passive}: old={:?}, new={:?}",
        old.as_ref().err(),
        new.as_ref().err()
    );
    let (Ok(mut old), Ok(mut new)) = (old, new) else {
        return;
    };
    assert_eq!(old_reader.pos, new_reader.pos, "{bytes:?}");
    for counts in [(0, 0, 0), (1, 2, 3), (8, 8, 8)] {
        assert_eq!(
            old.validate_indices(counts.0, counts.1, counts.2).is_ok(),
            new.validate_indices(counts.0, counts.1, counts.2).is_ok(),
            "bounds: {bytes:?}"
        );
    }
    let symbols: hashbrown::HashMap<_, _> = [0, 2]
        .into_iter()
        .flat_map(|kind| {
            (0..8).map(move |index| ((kind, index), 128 + index + u32::from(kind) * 8))
        })
        .collect();
    let old_result = old.bind(&symbols, 8);
    let new_result = new.bind(&symbols, 8);
    assert_eq!(old_result.is_ok(), new_result.is_ok(), "bind: {bytes:?}");
    if old_result.is_err() {
        return;
    }
    assert_eq!(old.symbols, new.symbols, "references: {bytes:?}");
    for ty in [0x70, 0x6b] {
        let old = Element {
            ty,
            values: vec![Expression::read(&mut Reader::new(bytes), passive).unwrap()],
        };
        let new = current::Element {
            ty,
            values: vec![current::Expression::read(&mut Reader::new(bytes), passive).unwrap()],
        };
        compare_output(&old, &new, bytes);
    }
    compare_output(
        &Element {
            ty: 0x70,
            values: vec![old],
        },
        &current::Element {
            ty: 0x70,
            values: vec![new],
        },
        bytes,
    );
}
fn compare_output(old: &Element, new: &current::Element, input: &[u8]) {
    for grow in [false, true] {
        let types: Vec<u32> = (0..8).map(|i| if grow { 65_536 + i } else { i }).collect();
        let symbol =
            |index: u32| -> Result<u32> { Ok(if grow { index * 129 + 8192 } else { index }) };
        let mut a = Vec::new();
        let mut b = Vec::new();
        let ra = old.write(&mut a, &types, symbol);
        let rb = new.write(&mut b, &types, symbol);
        assert_eq!(ra.is_ok(), rb.is_ok(), "emit: {input:?}");
        if ra.is_ok() {
            assert_eq!(a, b, "emit: {input:?}");
        }
    }
}
