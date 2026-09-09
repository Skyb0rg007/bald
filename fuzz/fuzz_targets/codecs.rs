#![no_main]

#[path = "codecs/contracts.rs"]
mod contracts;

libfuzzer_sys::fuzz_target!(|data: &[u8]| contracts::check(data));
