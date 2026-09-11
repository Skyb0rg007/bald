#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| bald_pe_pdb::fuzz_decoders(data));
