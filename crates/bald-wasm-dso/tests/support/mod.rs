#![allow(dead_code)]
// Frozen DSO interface reader from 03cc7c24, development-only oracle.
pub mod old;
use bald_wasm_binary::binary::{Reader, section};
use bald_wasm_dso::dso::Library;
use std::path::Path;

pub fn module(sections: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    section(&mut bytes, 0, b"\x08dylink.0\x01\x04\0\0\0\0");
    for &(id, payload) in sections {
        section(&mut bytes, id, payload);
    }
    bytes
}
pub fn compare(bytes: &[u8]) {
    let path = Path::new("fixture.so");
    let old = old::Library::parse(path, bytes);
    let new = Library::parse(path, bytes);
    assert_eq!(
        old.is_ok(),
        new.is_ok(),
        "bytes={bytes:02x?}, old={:?}, new={:?}",
        old.as_ref().err(),
        new.as_ref().err()
    );
    if let (Ok(old), Ok(new)) = (old, new) {
        assert_eq!(old.is_some(), new.is_some());
        if let (Some(old), Some(new)) = (old, new) {
            assert_eq!(old.name, new.name);
            assert_eq!(old.memory64, new.memory64);
            assert_eq!(old.types.section().unwrap(), new.types.section().unwrap());
            assert_eq!(old.exports.len(), new.exports.len());
            for (name, a) in old.exports {
                let b = &new.exports[&name];
                assert_eq!(
                    (a.kind as u8, a.type_index, a.ty, a.flags),
                    (b.kind as u8, b.type_index, b.ty, b.flags)
                );
            }
        }
    }
}
pub fn expression(bytes: &[u8]) {
    let mut old = wasmparser::BinaryReader::new(bytes, 0);
    let a = old.read::<wasmparser::ConstExpr<'_>>();
    let mut new = Reader::new(bytes);
    let b = bald_wasm_instructions::skip_expression(&mut new);
    assert_eq!(
        a.is_ok(),
        b.is_ok(),
        "expression={bytes:02x?}, old={a:?}, new={b:?}"
    );
    if a.is_ok() {
        assert_eq!(old.original_position(), new.pos as u64);
    }
}
pub fn fuzz(bytes: &[u8]) {
    compare(bytes);
    expression(bytes);
    let mut expr = bytes.to_vec();
    expr.push(0x0b);
    expression(&expr);
    let Some((&first, tail)) = bytes.split_first() else {
        return;
    };
    let id = [2, 3, 4, 5, 6, 7, 13][first as usize % 7];
    compare(&module(&[(1, &[1, 0x60, 0, 0]), (id, tail)]));
    let mut payload = vec![1];
    payload.extend_from_slice(tail);
    compare(&module(&[(1, &[1, 0x60, 0, 0]), (id, &payload)]));
    // Ensure import payloads and initializer operands receive deep mutations.
    let mut import = vec![1, 1, b'm', 1, b'n', first % 5];
    import.extend_from_slice(tail);
    compare(&module(&[(1, &[1, 0x60, 0, 0]), (2, &import)]));
    let mut global = vec![1, 0x7f, 0];
    global.extend_from_slice(&expr);
    compare(&module(&[(6, &global)]));
}
