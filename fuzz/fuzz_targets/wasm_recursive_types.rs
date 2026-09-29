#![no_main]
use bald_wasm_binary::binary;
#[path = "../../crates/bald-wasm-types/tests/support/structured.rs"]
mod structured;
#[path = "../../crates/bald-wasm-types/tests/support/mod.rs"]
mod support;
use libfuzzer_sys::fuzz_target;
fuzz_target!(|bytes: &[u8]| {
    // Bound the differential oracle's all-pairs comparisons and allocation.
    if bytes.len() > 4096 {
        return;
    }
    support::compare(bytes);
    support::compare(&structured::structured(bytes));
    let mut section = vec![1, 0x4e, 1];
    section.extend_from_slice(bytes);
    support::compare(&section);
});
