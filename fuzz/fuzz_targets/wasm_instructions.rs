#![no_main]
#[path = "../../crates/bald-wasm-instructions/tests/support/mod.rs"]
mod previous;
use libfuzzer_sys::fuzz_target;
fuzz_target!(|bytes: &[u8]| {
    previous::compare(bytes);
    let mut body = vec![0];
    body.extend_from_slice(bytes);
    body.push(0x0b);
    previous::compare(&body);
    if let Some((&first, tail)) = bytes.split_first() {
        body.clear();
        body.extend([
            0,
            [0xfb, 0xfc, 0xfd, 0xfe, 2, 0x1c, 0xd0][first as usize % 7],
        ]);
        body.extend_from_slice(tail);
        body.push(0x0b);
        previous::compare(&body);
    }
});
