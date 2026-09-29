#![no_main]
use bald_wasm_binary::binary;
use bald_wasm_types::types;
#[path = "../../crates/bald-wasm-dso/tests/support/oracle.rs"]
mod oracle;
#[path = "../../crates/bald-wasm-dso/tests/support/mod.rs"]
mod support;
use libfuzzer_sys::fuzz_target;
fuzz_target!(|bytes: &[u8]| {
    if bytes.len() <= 4096 {
        oracle::fuzz(bytes);
    }
});
