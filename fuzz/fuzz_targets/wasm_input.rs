#![no_main]
use libfuzzer_sys::fuzz_target;

fn uint(out: &mut Vec<u8>, mut value: u32) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    uint(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

fn section(out: &mut Vec<u8>, kind: u8, bytes: &[u8]) {
    out.push(kind);
    blob(out, bytes);
}

/// A small valid LLVM-style relocatable object gives structure-aware mutations
/// immediate access to linking metadata and relocation handling.
fn seed() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    section(&mut wasm, 1, &[1, 0x60, 0, 1, 0x7f]);
    section(&mut wasm, 3, &[1, 0]);
    section(&mut wasm, 5, &[1, 0, 1]);
    section(&mut wasm, 10, &[1, 4, 0, 0x41, 42, 0x0b]);
    section(
        &mut wasm,
        11,
        &[1, 0, 0x41, 0, 0x0b, 4, 0, 0, 0, 0],
    );

    let mut symbols = vec![2, 0, 0, 0];
    blob(&mut symbols, b"result");
    symbols.extend_from_slice(&[1, 0]);
    blob(&mut symbols, b"value");
    symbols.extend_from_slice(&[0, 0, 4]);
    let mut linking = vec![7];
    linking.extend_from_slice(b"linking");
    linking.extend_from_slice(&[2, 8]);
    blob(&mut linking, &symbols);
    section(&mut wasm, 0, &linking);

    let mut reloc = vec![10];
    reloc.extend_from_slice(b"reloc.DATA");
    reloc.extend_from_slice(&[4, 1, 5, 6, 1, 0]);
    section(&mut wasm, 0, &reloc);
    wasm
}

/// Recursive GC types plus signed heaptype and unsigned struct type operands.
/// This reaches group validation and the GC relocation contract on every run.
fn gc_seed() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    section(&mut wasm, 1, &[2, 0x4e, 1, 0x5f, 1, 0x63, 0, 0, 0x60, 0, 1, 0x7f]);
    section(&mut wasm, 3, &[1, 1]);
    let body = [0, 0xd0, 0x80, 0x80, 0x80, 0x80, 0,
        0xfb, 0, 0x80, 0x80, 0x80, 0x80, 0,
        0xfb, 2, 0x80, 0x80, 0x80, 0x80, 0, 0, 0xd1, 0x41, 41, 0x6a, 0x0b];
    let mut code = vec![1];
    blob(&mut code, &body);
    section(&mut wasm, 10, &code);
    let mut symbols = vec![1, 0, 0, 0];
    blob(&mut symbols, b"result");
    let mut linking = Vec::new();
    blob(&mut linking, b"linking");
    linking.extend([2, 8]);
    blob(&mut linking, &symbols);
    section(&mut wasm, 0, &linking);
    let mut reloc = Vec::new();
    blob(&mut reloc, b"reloc.CODE");
    reloc.extend([2, 3, 6, 4, 0, 6, 11, 0, 6, 18, 0]);
    section(&mut wasm, 0, &reloc);
    wasm
}

/// Shared GC type identity and atomic type-index relocation.
fn shared_gc_seed() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    section(&mut wasm, 1, &[2, 0x65, 0x5f, 1, 0x7f, 1, 0x60, 0, 1, 0x7f]);
    section(&mut wasm, 3, &[1, 1]);
    let body = [0, 0x41, 42, 0xfb, 0, 0x80, 0x80, 0x80, 0x80, 0,
        0xfe, 0x5c, 0, 0x80, 0x80, 0x80, 0x80, 0, 0, 0x0b];
    let mut code = vec![1];
    blob(&mut code, &body);
    section(&mut wasm, 10, &code);
    let mut symbols = vec![1, 0, 0, 0];
    blob(&mut symbols, b"result");
    let mut linking = Vec::new();
    blob(&mut linking, b"linking");
    linking.extend([2, 8]);
    blob(&mut linking, &symbols);
    section(&mut wasm, 0, &linking);
    let mut reloc = Vec::new();
    blob(&mut reloc, b"reloc.CODE");
    reloc.extend([2, 2, 6, 7, 0, 6, 15, 0]);
    section(&mut wasm, 0, &reloc);
    wasm
}

fn shared_table_seed() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    section(&mut wasm, 1, &[1, 0x60, 0, 1, 0x7f]);
    section(&mut wasm, 3, &[1, 0]);
    section(&mut wasm, 4, &[1, 0x65, 0x6e, 3, 1, 2]);
    let body = [0, 0x41, 0, 0xfe, 0x58, 0, 0x80, 0x80, 0x80, 0x80, 0,
        0xd1, 0x41, 41, 0x6a, 0x0b];
    let mut code = vec![1];
    blob(&mut code, &body);
    section(&mut wasm, 10, &code);
    let mut symbols = vec![2, 0, 0, 0];
    blob(&mut symbols, b"result");
    symbols.extend([5, 0, 0]);
    blob(&mut symbols, b"custom");
    let mut linking = Vec::new();
    blob(&mut linking, b"linking");
    linking.extend([2, 8]);
    blob(&mut linking, &symbols);
    section(&mut wasm, 0, &linking);
    let mut reloc = Vec::new();
    blob(&mut reloc, b"reloc.CODE");
    reloc.extend([3, 1, 20, 8, 1]);
    section(&mut wasm, 0, &reloc);
    wasm
}

/// Passive segment indices are padded but are not symbol relocations.
fn passive_gc_seed() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    section(&mut wasm, 1, &[2, 0x5e, 0x7f, 1, 0x60, 0, 1, 0x7f]);
    section(&mut wasm, 3, &[1, 1]);
    section(&mut wasm, 12, &[1]);
    let mut body = vec![0, 0x41, 0, 0x41, 1, 0xfb, 9];
    let first = body.len() as u8 + 2;
    body.extend([0x80, 0x80, 0x80, 0x80, 0]);
    body.extend([0x80, 0x80, 0x80, 0x80, 0]);
    body.extend([0x41, 0, 0xfb, 11]);
    let second = body.len() as u8 + 2;
    body.extend([0x80, 0x80, 0x80, 0x80, 0, 0x0b]);
    let mut code = vec![1];
    blob(&mut code, &body);
    section(&mut wasm, 10, &code);
    section(&mut wasm, 11, &[1, 1, 4, 42, 0, 0, 0]);
    let mut symbols = vec![1, 0, 0, 0];
    blob(&mut symbols, b"result");
    let mut linking = Vec::new();
    blob(&mut linking, b"linking");
    linking.extend([2, 8]);
    blob(&mut linking, &symbols);
    section(&mut wasm, 0, &linking);
    let mut reloc = Vec::new();
    blob(&mut reloc, b"reloc.CODE");
    reloc.extend([3, 2, 6, first, 0, 6, second, 0]);
    section(&mut wasm, 0, &reloc);
    wasm
}

/// Constructed passive elements exercise nested type and symbol references.
fn element_gc_seed() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    section(&mut wasm, 1, &[3, 0x60, 0, 1, 0x7f, 0x5f, 1, 0x63, 0, 0, 0x5e, 0x63, 1, 1]);
    section(&mut wasm, 3, &[2, 0, 0]);
    section(&mut wasm, 9, &[1, 5, 0x63, 1, 1, 0xd2, 0, 0xfb, 0, 1, 0x0b]);
    let mut body = vec![0, 0x41, 0, 0x41, 1, 0xfb, 10];
    let first = body.len() as u8 + 7;
    body.extend([0x82, 0x80, 0x80, 0x80, 0]);
    body.extend([0x80, 0x80, 0x80, 0x80, 0]);
    body.extend([0x41, 0, 0xfb, 11]);
    let second = body.len() as u8 + 7;
    body.extend([0x82, 0x80, 0x80, 0x80, 0, 0xfb, 2]);
    let third = body.len() as u8 + 7;
    body.extend([0x81, 0x80, 0x80, 0x80, 0, 0, 0xd4, 0x14]);
    let fourth = body.len() as u8 + 7;
    body.extend([0x80, 0x80, 0x80, 0x80, 0, 0x0b]);
    let mut code = vec![2, 4, 0, 0x41, 42, 0x0b];
    blob(&mut code, &body);
    section(&mut wasm, 10, &code);
    let mut symbols = vec![2, 0, 0, 0];
    blob(&mut symbols, b"hidden");
    symbols.extend([0, 0, 1]);
    blob(&mut symbols, b"result");
    let mut linking = Vec::new();
    blob(&mut linking, b"linking");
    linking.extend([2, 8]);
    blob(&mut linking, &symbols);
    section(&mut wasm, 0, &linking);
    let mut reloc = Vec::new();
    blob(&mut reloc, b"reloc.CODE");
    reloc.extend([3, 4, 6, first, 2, 6, second, 2, 6, third, 1, 6, fourth, 0]);
    section(&mut wasm, 0, &reloc);
    wasm
}

fn continuation_seed() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    section(&mut wasm, 1, &[2, 0x60, 0, 1, 0x7f, 0x5d, 0]);
    section(&mut wasm, 3, &[2, 0, 0]);
    let body = [0, 0xd2, 0x80, 0x80, 0x80, 0x80, 0,
        0xe0, 0x81, 0x80, 0x80, 0x80, 0,
        0xe3, 0x81, 0x80, 0x80, 0x80, 0, 0, 0x0b];
    let mut code = vec![2, 4, 0, 0x41, 42, 0x0b];
    blob(&mut code, &body);
    section(&mut wasm, 10, &code);
    let mut symbols = vec![2, 0, 0, 0];
    blob(&mut symbols, b"hidden");
    symbols.extend([0, 0, 1]);
    blob(&mut symbols, b"result");
    let mut linking = Vec::new();
    blob(&mut linking, b"linking");
    linking.extend([2, 8]);
    blob(&mut linking, &symbols);
    section(&mut wasm, 0, &linking);
    let mut reloc = Vec::new();
    blob(&mut reloc, b"reloc.CODE");
    reloc.extend([2, 3, 0, 9, 0, 6, 15, 1, 6, 21, 1]);
    section(&mut wasm, 0, &reloc);
    wasm
}

fn descriptor_seed() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    section(&mut wasm, 1, &[2, 0x4e, 2, 0x4d, 1, 0x5f, 1, 0x7f, 0, 0x4c, 0, 0x5f, 1, 0x7f, 0, 0x60, 0, 1, 0x7f]);
    section(&mut wasm, 3, &[1, 2]);
    let mut body = vec![0, 0x41, 42, 0x41, 7, 0xfb, 0];
    let first = body.len() as u8 + 2;
    body.extend([0x81, 0x80, 0x80, 0x80, 0, 0xfb, 32]);
    let second = body.len() as u8 + 2;
    body.extend([0x80, 0x80, 0x80, 0x80, 0, 0xfb, 2]);
    let third = body.len() as u8 + 2;
    body.extend([0x80, 0x80, 0x80, 0x80, 0, 0, 0x0b]);
    let mut code = vec![1];
    blob(&mut code, &body);
    section(&mut wasm, 10, &code);
    let mut symbols = vec![1, 0, 0, 0];
    blob(&mut symbols, b"result");
    let mut linking = Vec::new();
    blob(&mut linking, b"linking");
    linking.extend([2, 8]);
    blob(&mut linking, &symbols);
    section(&mut wasm, 0, &linking);
    let mut reloc = Vec::new();
    blob(&mut reloc, b"reloc.CODE");
    reloc.extend([2, 3, 6, first, 1, 6, second, 0, 6, third, 0]);
    section(&mut wasm, 0, &reloc);
    wasm
}

fuzz_target!(|data: &[u8]| {
    // Raw input covers magic detection, shared modules, and arbitrary framing.
    bald_wasm::fuzz_input(data);

    // Keeping the header fixed spends mutations on section decoding instead of
    // repeatedly rediscovering the eight-byte Wasm preamble.
    let mut framed = b"\0asm\x01\0\0\0".to_vec();
    framed.extend_from_slice(data);
    bald_wasm::fuzz_input(&framed);

    // XOR bounded fuzzer data through a valid object so coverage can progress
    // into symbol, relocation, and cross-section consistency checks.
    for mut structured in [seed(), gc_seed(), shared_gc_seed(), shared_table_seed(), passive_gc_seed(), element_gc_seed(), continuation_seed(), descriptor_seed()] {
        for (index, byte) in data.iter().take(4096).enumerate() {
            let offset = index % structured.len();
            structured[offset] ^= byte;
        }
        bald_wasm::fuzz_input(&structured);
    }
});
