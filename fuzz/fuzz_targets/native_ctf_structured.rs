#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    bald_fuzz::native_ctf_structured::exercise(data);
});
