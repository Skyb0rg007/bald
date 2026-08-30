#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(object) = bald_coff::CoffObject::parse("fuzz.obj", data) {
        for symbol in &object.symbols {
            let _ = object.symbol_name(symbol);
        }
        for (section_index, section) in object.sections.iter().enumerate() {
            let _ = object.section_name(section);
            let _ = object.section_data(section);
            for _ in object.relocs(section_index) {}
        }
        let _ = object.directives();
    }

    if let Ok(archive) = bald_coff_archive::Archive::parse(data) {
        for (_, member) in archive.members {
            if let bald_coff_archive::Member::Coff(body) = member {
                let _ = bald_coff::CoffObject::parse("fuzz-member.obj", body);
            }
        }
    }
    let _ = bald_coff_archive::parse_short_import(data);
});
