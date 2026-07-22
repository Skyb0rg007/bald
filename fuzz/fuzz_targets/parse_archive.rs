#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let thin = data[0] & 1 != 0;
    let _ = bald_input::archive::parse_archive("fuzz.a", common::leak_aligned(&data[1..]), thin);
});
