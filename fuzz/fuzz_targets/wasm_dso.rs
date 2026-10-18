#![no_main]
use bald_test_support_wasm_dso::oracle;
use libfuzzer_sys::fuzz_target;
fuzz_target!(|bytes: &[u8]| {
    if bytes.len() <= 4096 {
        oracle::fuzz(bytes);
    }
});
