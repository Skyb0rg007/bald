#![no_main]
use libfuzzer_sys::fuzz_target;

fn compare(bytes: &[u8]) {
    let mut expected = Vec::new();
    let mut valid = true;
    for item in wasmparser::Parser::new(0).parse_all(bytes) {
        match item {
            Ok(payload) => {
                if let Some((id, range)) = payload.as_section() {
                    expected.push((id, range.start as usize, range.end as usize));
                }
            }
            Err(_) => {
                valid = false;
                break;
            }
        }
    }
    let actual = bald_wasm_sections::Sections::new(bytes).and_then(|sections| {
        sections
            .map(|section| section.map(|s| (s.id(), s.offset(), s.offset() + s.data().len())))
            .collect::<Result<Vec<_>, _>>()
    });
    assert_eq!(actual.is_ok(), valid);
    if let Ok(actual) = actual {
        assert_eq!(actual, expected);
    }
}
fuzz_target!(|data: &[u8]| {
    // Core modules only: components are deliberately outside the framer's API.
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    bytes.extend_from_slice(data);
    compare(&bytes);
    if data.starts_with(b"\0asm\x01\0\0\0") {
        compare(data);
    }
});
