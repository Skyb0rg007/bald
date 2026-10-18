#![no_main]

use bald_test_support_codecs as contracts;

libfuzzer_sys::fuzz_target!(|data: &[u8]| contracts::check(data));
