#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

fuzz_target!(|data: &[u8]| {
    bald_input::cache::fuzz_decoders(common::leak_aligned(data));
});
