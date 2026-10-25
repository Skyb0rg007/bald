#![no_main]
use libfuzzer_sys::fuzz_target;
mod common;

fuzz_target!(|data: &[u8]| {
    let data = common::AlignedBytes::new(data);
    let data = data.as_slice();
    let summary = bald_macho_input::archive::scan_archive_symbols("fuzz.o", data);

    if let Ok(object) = bald_macho_input::parse_bytes("fuzz.o".to_owned(), data) {
        if let Some(summary) = summary.expect("a valid object must allow archive analysis") {
            let mut defined = Vec::new();
            let mut undefined = Vec::new();
            for symbol in &object.symbols {
                if symbol.is_stab() || !symbol.is_ext() {
                    continue;
                }
                if symbol.is_defined_sect() || symbol.is_common() || symbol.is_absolute() {
                    defined.push(object.sym_name(symbol));
                } else if symbol.is_undef() {
                    undefined.push(object.sym_name(symbol));
                }
            }
            assert_eq!(summary.defined, defined);
            assert_eq!(summary.undefined, undefined);
        }
        for section in &object.sections {
            let _ = object.section_bytes(section);
        }
        for symbol in &object.symbols {
            let _ = object.sym_name(symbol);
        }
    }

    for cputype in [
        bald_macho_types::CPU_TYPE_X86_64,
        bald_macho_types::CPU_TYPE_ARM64,
    ] {
        let _ = bald_macho_fat::fat_slice("fuzz", data, cputype);
        let _ = bald_macho_dylib::parse_dylib_bytes("fuzz.dylib", data, cputype, None);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = bald_macho_dylib::parse_tbd_text::<true>(text, None, &|_| true);
        let _ = bald_macho_dylib::parse_tbd_text::<false>(text, Some("arm64"), &|_| false);
    }
});
