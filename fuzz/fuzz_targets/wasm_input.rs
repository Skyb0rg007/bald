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
    let mut structured = seed();
    for (index, byte) in data.iter().take(4096).enumerate() {
        let offset = index % structured.len();
        structured[offset] ^= byte;
    }
    bald_wasm::fuzz_input(&structured);
});
