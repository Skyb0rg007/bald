#![no_main]
#[path = "../../crates/bald-wasm-value-types/tests/support/mod.rs"]
mod previous;
use bald_wasm_binary::binary::Reader;
use libfuzzer_sys::fuzz_target;

fn compare(bytes: &[u8]) {
    for global in [false, true] {
        let mut old = Reader::new(bytes);
        let mut new = Reader::new(bytes);
        let expected = if global {
            previous::read_global(&mut old)
        } else {
            previous::read_value(&mut old)
        };
        let actual = if global {
            bald_wasm_value_types::read_global(&mut new)
        } else {
            bald_wasm_value_types::read_value(&mut new)
        };
        assert_eq!(actual.is_ok(), expected.is_ok());
        if let (Ok(a), Ok(b)) = (actual, expected) {
            assert_eq!((a, new.pos), (b, old.pos));
        }
    }
}
fuzz_target!(|bytes: &[u8]| {
    compare(bytes);
    // Exercise the reference-index decoder instead of rejecting the first byte.
    for prefix in [0x63, 0x64] {
        let mut reference = vec![prefix];
        reference.extend_from_slice(&bytes[..bytes.len().min(8)]);
        compare(&reference);
    }
});
