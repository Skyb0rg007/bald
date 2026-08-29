#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

fuzz_target!(|data: &[u8]| {
    let data = common::AlignedBytes::new(data);
    let data = data.as_slice();

    if let Ok(object) = bald_macho_input::parse_bytes("fuzz.o".to_owned(), data) {
        for section in &object.sections {
            let _ = object.section_bytes(section);
        }
        for symbol in &object.symbols {
            let _ = object.sym_name(symbol);
        }
    }

    for cputype in [bald_macho::CPU_TYPE_X86_64, bald_macho::CPU_TYPE_ARM64] {
        let _ = bald_macho_fat::fat_slice("fuzz", data, cputype);
        let _ = bald_macho_input::parse_dylib_bytes("fuzz.dylib", data, cputype);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = bald_macho_input::parse_tbd_text::<true>(text, None, &|_| true);
        let _ = bald_macho_input::parse_tbd_text::<false>(text, Some("arm64"), &|_| false);
    }
});
