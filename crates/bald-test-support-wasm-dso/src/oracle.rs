//! Differential entry points shared by the tests and the `wasm_dso` fuzz target.
use crate::{compare, module};
use bald_wasm_binary::binary;

pub fn expression(bytes: &[u8]) {
    let mut old = wasmparser::BinaryReader::new(bytes, 0);
    let a = old.read::<wasmparser::ConstExpr<'_>>();
    if a.as_ref().err().is_some_and(bald_test_support_wasm_instructions::unsupported_fp16) {
        return;
    }
    let mut new = binary::Reader::new(bytes);
    let b = bald_wasm_instructions::skip_expression(&mut new);
    assert_eq!(a.is_ok(), b.is_ok(), "expression={bytes:02x?}, old={a:?}, new={b:?}");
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
