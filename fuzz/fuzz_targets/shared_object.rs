#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

fuzz_target!(|data: &[u8]| {
    let _ = bald_dynamic::SharedObject::parse(
        "fuzz.so".to_string(),
        std::path::Path::new("fuzz.so"),
        common::leak_aligned(data),
        false,
    );
});
