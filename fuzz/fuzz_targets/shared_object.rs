#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

fuzz_target!(|data: &[u8]| {
    let data = common::AlignedBytes::new(data);
    let storage = bald_input_storage::LinkStorage::new();
    let _ = bald_dynamic::SharedObject::parse(
        &storage,
        "fuzz.so".to_string(),
        "fuzz.so",
        data.as_slice(),
        false,
    );
});
