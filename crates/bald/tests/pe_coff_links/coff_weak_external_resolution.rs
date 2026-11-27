//! Weak externals, absolute and user definitions of linker names in raw COFF
//! objects: search kinds, fallbacks, duplicate diagnostics and warm edits,
//! against lld-link.

use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use bald_test_support_pe::coff_object::DATA;
use bald_test_support_pe::coff_object::READ;
use bald_test_support_pe::coff_object::TEXT;
use bald_test_support_pe::coff_object::section;
use bald_test_support_pe::coff_object::section_aux;
use bald_test_support_pe::coff_object::sym;
use bald_test_support_pe::coff_object::weak_aux;
use std::path::PathBuf;

/// `value`, weak with search kind 3, falling back to `fallback` at `value` in
/// `section` (absolute when not positive), optionally a COMDAT's leader.
fn weak(
    f: &Fixture,
    file: &str,
    fallback: &str,
    value: u32,
    section_number: i16,
    body: &[u8],
    comdat: bool,
) -> PathBuf {
    if comdat {
        let symbols = [
            sym("value", 0, 0, 105).aux(weak_aux(4, 3)),
            sym(".text", 0, 1, 3).aux(section_aux(0, 0, 2)),
            sym(fallback, value, section_number, 3),
        ];
        return f.object(file, &[section(".text", body, TEXT | 0x1000, &[])], &symbols, 0x8664);
    }
    let sections = if section_number > 0 { vec![section(".data", body, DATA, &[])] } else { Vec::new() };
    let symbols = [sym("value", 0, 0, 105).aux(weak_aux(2, 3)), sym(fallback, value, section_number, 3)];
    f.object(file, &sections, &symbols, 0x8664)
}

/// Two weak externals of `value` with the given search kinds, falling back
/// to absolutes 111 and 222 of `storage` class.
fn weak_pair(f: &Fixture, searches: [u32; 2], storage: u8) -> [PathBuf; 2] {
    std::array::from_fn(|i| {
        let symbols = [
            sym("value", 0, 0, 105).aux(weak_aux(2, searches[i])),
            sym(&format!("fallback{i}"), 111 * (i as u32 + 1), -1, storage),
        ];
        f.object(&format!("weak{i}"), &[], &symbols, 0x8664)
    })
}

#[test]
fn weak_search_kinds_choose_the_alias_fallback() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    let reference = f.raw_reference("value", 0x8664, 0, 1, 8);
    for first in 1..5 {
        for second in 1..5 {
            for storage in [2, 3] {
                let [a, b] = weak_pair(&f, [first, second], storage);
                let success = first == 4 || second == 4;
                for linker in LINKERS {
                    let (image, _) = f.raw_link(linker, &[&entry, &reference, &a, &b], &[], success);
                    if let Some(image) = image {
                        let expected = if first == 4 && second != 4 { 222 } else { 111 };
                        assert_eq!(image.pointer(), expected, "{first} {second} {storage} {linker:?}");
                    }
                }
            }
        }
    }
}

#[test]
fn warm_links_follow_weak_search_kind_edits() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    f.cache = Some(f.path("bald.exe.cache"));
    let entry = f.raw_entry();
    let reference = f.raw_reference("value", 0x8664, 0, 1, 8);
    for (first, second, expected) in [(4, 3, 222), (3, 4, 111), (4, 4, 111), (4, 3, 222)] {
        let [a, b] = weak_pair(&f, [first, second], 3);
        let image = f.raw(Linker::Bald, &[&entry, &reference, &a, &b], &["/incremental"]);
        assert_eq!(image.pointer(), expected, "{first} {second}");
    }
}

#[test]
fn absolute_definition_suppresses_duplicate_weak_diagnostics() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    let reference = f.raw_reference("value", 0x8664, 0, 1, 8);
    let strong = f.object("strong", &[], &[sym("value", 42, -1, 2)], 0x8664);
    let first = weak(&f, "weak1", "first", 0, -1, b"", false);
    let second = weak(&f, "weak2", "second", 1, -1, b"", false);
    let combined = f.object(
        "combined",
        &[],
        &[
            sym("value", 0, 0, 105).aux(weak_aux(4, 3)),
            sym("value", 0, 0, 105).aux(weak_aux(5, 3)),
            sym("first", 0, -1, 3),
            sym("second", 1, -1, 3),
            sym("value", 42, -1, 2),
        ],
        0x8664,
    );
    for linker in LINKERS {
        assert_eq!(f.raw(linker, &[&entry, &strong, &first, &second, &reference], &[]).pointer(), 42);
        assert_eq!(f.raw(linker, &[&entry, &combined, &reference], &[]).pointer(), 42);
    }
}

#[test]
fn object_local_fallbacks_of_one_name_are_distinct_duplicates() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    for section_number in [-1, 1] {
        let a = weak(&f, "weak1", "local", 0, section_number, b"A", false);
        let b = weak(&f, "weak2", "local", if section_number < 0 { 1 } else { 0 }, section_number, b"B", false);
        for linker in LINKERS {
            let stderr = f.raw_fails(linker, &[&entry, &a, &b], &[]);
            assert!(stderr.contains("duplicate symbol"), "{section_number} {linker:?}: {stderr}");
        }
    }
}

#[test]
fn real_weak_definition_replaces_optional_zero() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    let entry = f.raw_entry();
    let reference = f.raw_reference("value", 0x8664, 0, 1, 8);
    for comdat in [false, true] {
        for option in ["/lld-allow-duplicate-weak", "-lldmingw"] {
            let flags = [option, "/opt:ref"];
            let zero = weak(&f, "zero", "fallback0", 0, -1, b"", false);
            let real = weak(&f, "real", "fallback1", 0, 1, b"\xc3", comdat);
            let inputs = [&entry, &reference, &zero, &real];
            for linker in LINKERS {
                let image = f.raw(linker, &inputs, &flags);
                // The selected local COMDAT follows entry in .text.
                let name: &[u8] = if comdat { b".text" } else { b".data" };
                assert_eq!(image.pointer(), image.address(name) + u64::from(comdat), "{comdat} {option} {linker:?}");
            }
            if comdat {
                // GC plans must notice an absolute fallback changing from
                // nonzero to zero, making the other COMDAT reachable.
                f.cache = Some(f.path("bald.exe.cache"));
                weak(&f, "zero", "fallback0", 1, -1, b"", false);
                assert_eq!(f.raw(Linker::Bald, &inputs, &flags).pointer(), 1, "{option}");
                weak(&f, "zero", "fallback0", 0, -1, b"", false);
                let image = f.raw(Linker::Bald, &inputs, &flags);
                assert_eq!(image.pointer(), image.address(b".text") + 1, "{option}");
                f.cache = None;
            }
        }
    }
}

/// Many replacements stay linear, including local slots becoming external
/// definitions. Both phases must use the selected identity.
#[test]
fn many_optional_zero_weak_slots_take_real_definitions() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    let count = 256u32;
    for old_class in [2, 3] {
        for new_class in [2, 3] {
            let (mut optional, mut real, mut refs) = (Vec::new(), Vec::new(), Vec::new());
            for i in 0..count {
                let aux = weak_aux(3 * i + 2, 3);
                optional.extend([
                    sym(&format!("weak{i}"), 0, 0, 105).aux(aux.clone()),
                    sym(&format!("zero{i}"), 0, -1, old_class),
                ]);
                real.extend([
                    sym(&format!("weak{i}"), 0, 0, 105).aux(aux),
                    sym(&format!("real{i}"), i * 8, 1, new_class),
                ]);
                refs.push(sym(&format!("weak{i}"), 0, 0, 2));
            }
            let zero = f.object("zeros", &[], &optional, 0x8664);
            let body = vec![0; count as usize * 8];
            let strong = f.object("real", &[section(".data", &body, DATA, &[])], &real, 0x8664);
            let relocations: Vec<_> = (0..count).map(|i| (i * 8, i, 1)).collect();
            let references = f.object("references", &[section(".rdata", &body, READ, &relocations)], &refs, 0x8664);
            for linker in LINKERS {
                let image =
                    f.raw(linker, &[&entry, &zero, &strong, &references], &["/lld-allow-duplicate-weak", "/opt:ref"]);
                let values = image.section(b".rdata");
                for i in 0..count as usize {
                    let value = u64::from_le_bytes(values[i * 8..i * 8 + 8].try_into().unwrap());
                    assert_eq!(value, image.address(b".data") + i as u64 * 8, "{old_class} {new_class} {linker:?} {i}");
                }
            }
        }
    }
}

#[test]
fn shadowed_absolute_values_do_not_conflict() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let entry = f.raw_entry();
    let reference = f.raw_reference("value", 0x8664, 0, 1, 8);
    let data = [section(".data", &[0; 8], DATA, &[])];
    let strong = f.object("strong", &data, &[sym("value", 0, 1, 2)], 0x8664);
    let absolutes: Vec<_> = [42, 43]
        .iter()
        .enumerate()
        .map(|(i, &v)| f.object(&format!("abs{i}"), &[], &[sym("value", v, -1, 2)], 0x8664))
        .collect();
    let combined = [
        (vec![sym("value", 0, 1, 2), sym("value", 42, -1, 2), sym("value", 43, -1, 2)], true),
        (vec![sym("value", 42, -1, 2), sym("value", 43, -1, 2), sym("value", 0, 1, 2)], false),
    ];
    for linker in LINKERS {
        let image = f.raw(linker, &[&entry, &strong, &absolutes[0], &absolutes[1], &reference], &[]);
        assert_eq!(image.pointer(), image.address(b".data"), "{linker:?}");
        f.raw_fails(linker, &[&entry, &absolutes[0], &absolutes[1], &strong, &reference], &[]);
        for (symbols, success) in &combined {
            let object = f.object("combined", &data, symbols, 0x8664);
            f.raw_link(linker, &[&entry, &object, &reference], &[], *success);
        }
    }
}

#[test]
fn user_definitions_of_image_base_and_msvc_constructor_lists_win() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    let entry = f.raw_entry();
    let data = [section(".data", &[0; 8], DATA, &[])];
    for name in ["__ImageBase", "__CTOR_LIST__", "__DTOR_LIST__"] {
        let strong = f.object("strong", &data, &[sym(name, 0, 1, 2)], 0x8664);
        let reference = f.raw_reference(name, 0x8664, 0, 1, 8);
        for linker in LINKERS {
            let image = f.raw(linker, &[&entry, &strong, &reference], &[]);
            assert_eq!(image.pointer(), image.address(b".data"), "{name} {linker:?}");
        }
    }
    // Changed references must also obey precedence during incremental emission.
    let strong = f.object("strong", &data, &[sym("__ImageBase", 0, 1, 2)], 0x8664);
    f.cache = Some(f.path("bald.exe.cache"));
    for addend in [0, 8] {
        let reference = f.raw_reference("__ImageBase", 0x8664, addend, 1, 8);
        let image = f.raw(Linker::Bald, &[&entry, &strong, &reference], &["/incremental"]);
        assert_eq!(image.pointer(), image.address(b".data") + addend);
    }
}
