#![no_main]
#[path = "../../crates/bald-wasm-const-expr/tests/support/differential.rs"]
mod differential;
#[path = "../../crates/bald-wasm-const-expr/tests/support/global.rs"]
mod previous_global;
#[path = "../../crates/bald-wasm-const-expr/tests/support/mod.rs"]
mod support;
use libfuzzer_sys::fuzz_target;
fuzz_target!(|bytes: &[u8]| {
    previous_global::compare(bytes);
    for passive in [false, true] {
        differential::compare(bytes, passive);
    }
    if let Some((&first, rest)) = bytes.split_first() {
        let opcodes = [0x23, 0x41, 0x42, 0x43, 0x44, 0xd0, 0xd2, 0xfb, 0xfd];
        let mut prefixed = vec![opcodes[first as usize % opcodes.len()]];
        prefixed.extend_from_slice(rest);
        prefixed.push(0x0b);
        differential::compare(&prefixed, true);
        previous_global::compare(&prefixed);
    }
});
