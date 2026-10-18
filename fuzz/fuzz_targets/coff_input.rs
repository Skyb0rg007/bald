#![no_main]
use libfuzzer_sys::fuzz_target;
mod coff_exercise;

fuzz_target!(|data: &[u8]| {
    coff_exercise::object(data);

    if let Ok(archive) = bald_coff_archive::Archive::parse(data) {
        for (_, member) in archive.members {
            if let bald_coff_archive::Member::Coff(body) = member {
                let _ = bald_coff::CoffObject::parse("fuzz-member.obj", body);
            }
        }
    }
    let _ = bald_coff_archive::parse_short_import(data);
});
