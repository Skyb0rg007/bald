//! Section symbols, empty and debug sections, layout files, machine-neutral
//! inputs and unsigned addends in raw COFF objects, against lld-link.

use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::u32_at;
use bald_test_support_pe::coff_object::DATA;
use bald_test_support_pe::coff_object::READ;
use bald_test_support_pe::coff_object::TEXT;
use bald_test_support_pe::coff_object::section;
use bald_test_support_pe::coff_object::sym;

#[test]
fn empty_output_sections_have_no_address() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    let reference = f.raw_reference("value", 0x8664, 0, 1, 8);
    let payload = f.object("data", &[section(".empty", b"payload", DATA, &[])], &[], 0x8664);
    for storage in [2, 3] {
        let empty = f.object("empty", &[section(".empty", b"", DATA, &[])], &[sym("value", 0, 1, storage)], 0x8664);
        // Local references must use the defining object's symbol index.
        let local = f.object(
            "local",
            &[section(".empty", b"", DATA, &[]), section(".rdata", &[0; 8], READ, &[(0, 0, 1)])],
            &[sym("value", 0, 1, storage)],
            0x8664,
        );
        for linker in LINKERS {
            f.raw(linker, &[&entry, &empty], &[]);
            f.raw_fails(linker, &[&entry, &local], &[]);
            if storage == 2 {
                f.raw_fails(linker, &[&entry, &empty, &reference], &[]);
                // A zero-sized contribution in a nonempty output section
                // can still mark a boundary, including the end of storage.
                for (inputs, offset) in [([&empty, &payload], 0), ([&payload, &empty], 7)] {
                    let image = f.raw(linker, &[&entry, inputs[0], inputs[1], &reference], &[]);
                    assert_eq!(image.pointer(), image.address(b".empty") + offset, "{linker:?}");
                }
            }
        }
    }
}

#[test]
fn section_class_symbols_name_the_group_start_after_merges() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    let grouped = f.object(
        "grouped",
        &[section(".mysect$z", b"zzz", DATA, &[]), section(".mysect$a", b"aaa", DATA, &[])],
        &[],
        0x8664,
    );
    let data = f.object("data", &[section(".data", b"12345678", DATA, &[])], &[], 0x8664);
    for spelling in [".mysect", ".mysect$other"] {
        let reference = f.object(
            "section-ref",
            &[section(".rdata", &[0; 8], READ, &[(0, 0, 1)])],
            &[sym(spelling, DATA, 0, 104)],
            0x8664,
        );
        for linker in LINKERS {
            for (flags, target, offset) in [(&[][..], &b".mysect"[..], 0), (&["/merge:.mysect=.data"], b".data", 8)] {
                let image = f.raw(linker, &[&entry, &reference, &data, &grouped], flags);
                assert_eq!(image.pointer(), image.address(target) + offset as u64, "{spelling} {flags:?} {linker:?}");
                assert_eq!(&image.section(target)[offset..offset + 6], b"aaazzz");
            }
        }
    }
    // An ordinary external with the same spelling stays undefined.
    let reference = f.raw_reference(".mysect$other", 0x8664, 0, 1, 8);
    f.raw_fails(Linker::Bald, &[&entry, &reference, &grouped], &[]);
}

#[test]
fn section_layout_files_order_sections_and_key_the_cache() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    f.cache = Some(f.path("bald.exe.cache"));
    let entry = f.raw_entry();
    let data = f.object("data", &[section(".data", &[0; 8], DATA, &[])], &[], 0x8664);
    let layout = f.path("layout.txt");
    let flag = format!("/sectionlayout:@{}", layout.display());
    for names in [".data\n.text\n", ".text\n.data\n"] {
        std::fs::write(&layout, names).unwrap();
        for linker in LINKERS {
            let image = f.raw(linker, &[&entry, &data], &[&flag]);
            assert_eq!(image.sections[0].name, names.lines().next().unwrap().as_bytes(), "{names:?} {linker:?}");
        }
    }
}

/// Every section's name and initialized bytes, except `.edata`.
fn contents(image: &Image) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut sections: Vec<_> = image
        .sections
        .iter()
        .filter(|s| s.name != b".edata")
        .map(|s| {
            let at = s.offset as usize;
            (s.name.clone(), image.data[at..at + s.size.min(s.raw) as usize].to_vec())
        })
        .collect();
    sections.sort();
    sections
}

#[test]
fn debug_section_names_flags_and_malformed_relocations_match_lld() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    let names = [
        ".debug",
        ".debugme",
        ".debug$S",
        ".debug$T",
        ".debug_info",
        ".debug_line",
        ".debug_infoX",
        ".debug$SX",
        ".zdebug_info",
        ".rdebug",
    ];
    for name in names {
        for chars in [READ, DATA, READ | 0x0200_0000] {
            for malformed in [false, true] {
                let relocations: &[_] = if malformed { &[(0, 0, 0xffff)] } else { &[] };
                let object = f.object(
                    "debugmatrix",
                    &[section(name, b"\x04\0\0\0payload!", chars, relocations)],
                    &[sym("entry", 0, 0, 2)],
                    0x8664,
                );
                for options in [&[][..], &["/opt:ref"], &["/merge:.debugme=.rdata"]] {
                    let [lld, bald] = [Linker::Lld, Linker::Bald].map(|linker| {
                        let (image, output) = f.try_link(
                            linker,
                            "matrix",
                            &[&entry, &object],
                            &[&["/nodefaultlib", "/opt:noref"], options].concat(),
                        );
                        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
                        assert!(!stderr.contains("panicked"), "{stderr}");
                        (image.as_ref().map(contents), stderr)
                    });
                    assert_eq!(lld.0, bald.0, "{name} {chars:#x} {malformed} {options:?}: {} / {}", lld.1, bald.1);
                }
            }
        }
    }
}

/// Live bytes and permissions of the sections a debug edit can move;
/// incremental images reserve tails.
fn payload(image: &Image) -> Vec<(Vec<u8>, Vec<u8>, u32)> {
    let mut sections: Vec<_> = image
        .sections
        .iter()
        .filter(|s| [&b".text"[..], b".data", b".debugme", b".debug"].contains(&s.name.as_slice()))
        .filter_map(|s| {
            let at = s.offset as usize;
            let bytes = &image.data[at..at + s.size.min(s.raw) as usize];
            let keep = if s.name == b".text" { 1 } else { 16 };
            (!bytes.is_empty())
                .then(|| (s.name.clone(), bytes[..keep.min(bytes.len())].to_vec(), s.characteristics & 0xe200_0000))
        })
        .collect();
    sections.sort();
    sections
}

#[test]
fn warm_debug_name_flag_and_strip_edits_match_fresh_and_lld() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    let entry = f.raw_entry();
    let cases = [
        (".debugme", READ, "none"),
        (".debug", READ, "none"),
        (".debug_info", READ, "none"),
        (".debug_info", READ | 0x0200_0000, "dwarf"),
        (".debugme", DATA, "dwarf"),
        (".debugme", DATA, "none"),
    ];
    for (name, chars, debug) in cases {
        let object = f.object("editdebug", &[section(name, &[0; 16], chars, &[])], &[], 0x8664);
        let debug = format!("/debug:{debug}");
        let options = ["/incremental", debug.as_str(), "/merge:.debugme=.data"];
        f.cache = Some(f.path("bald.exe.cache"));
        let cached = f.raw(Linker::Bald, &[&entry, &object], &options);
        f.cache = None;
        let fresh = f.raw(Linker::Bald, &[&entry, &object], &options);
        let reference = f.raw(Linker::Lld, &[&entry, &object], &options);
        assert_eq!(payload(&cached), payload(&fresh), "{name} {chars:#x} {debug}");
        assert_eq!(payload(&fresh), payload(&reference), "{name} {chars:#x} {debug}");
    }
}

#[test]
fn machine_neutral_objects_may_omit_the_symbol_table() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    let neutral = f.object("neutral", &[section(".data", b"neutral", DATA, &[])], &[], 0);
    let mut data = std::fs::read(&neutral).unwrap();
    // A COFF object without symbols can omit the symbol/string tables.
    let table = u32_at(&data, 8) as usize;
    data[8..16].fill(0);
    data.truncate(table);
    std::fs::write(&neutral, data).unwrap();
    let arm = f.object("arm", &[section(".data", b"arm", DATA, &[])], &[], 0xaa64);
    for linker in LINKERS {
        for inputs in [[&entry, &neutral], [&neutral, &entry]] {
            for flags in [&[][..], &["/machine:x64"]] {
                let image = f.raw(linker, &inputs, flags);
                assert_eq!(image.section(b".data"), b"neutral", "{linker:?} {flags:?}");
            }
            f.raw_fails(linker, &[inputs[0], inputs[1], &arm], &[]);
        }
    }
}

#[test]
fn unsigned_address_addends_wrap_at_thirty_two_bits() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let machines =
        [(0x8664, 2, "entry", &b"\xc3"[..]), (0xaa64, 1, "entry", b"\xc0\x03\x5f\xd6"), (0x14c, 6, "_entry", b"\xc3")];
    for (machine, kind, name, code) in machines {
        let entry = f.object("entry", &[section(".text", code, TEXT, &[])], &[sym(name, 0, 1, 2)], machine);
        for addend in [0x8000_0000u64, 0xffff_0000, 0xffff_ffff] {
            let reference = f.raw_reference(name, machine, addend, kind, 4);
            for linker in LINKERS {
                let image = f.raw(linker, &[&entry, &reference], &["/base:0x10000"]);
                assert_eq!(
                    image.pointer(),
                    (image.address(b".text") + addend) & 0xffff_ffff,
                    "{machine:#x} {addend:#x} {linker:?}"
                );
            }
        }
    }
}
