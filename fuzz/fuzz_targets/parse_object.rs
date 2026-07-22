#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

fuzz_target!(|data: &[u8]| {
    let _ = bald_input::ObjectFile::parse("fuzz.o", common::leak_aligned(data));
});
