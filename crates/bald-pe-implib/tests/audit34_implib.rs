//! lld-link-style import libraries against the archives LLD 23's lld-link
//! `/implib` writes.

use bald_coff_types::IMAGE_FILE_MACHINE_AMD64;
use bald_pe_implib::lld_link_import_library;
use bald_pe_write_types::ExportSymbol;

fn symbol(name: &str) -> ExportSymbol {
    ExportSymbol {
        symbol: Some(name.to_owned().into()),
        name: name.to_owned().into(),
        ordinal: 1,
        explicit_ordinal: false,
        is_data: false,
        noname: false,
        private: false,
        is_constant: false,
        forwarder: None,
        renames: None,
    }
}

/// The first (big-endian) linker member's `(member offset, symbol)` list.
fn first_linker_member(archive: &[u8]) -> Vec<(u32, String)> {
    let header = &archive[8..68];
    assert_eq!(&header[..2], b"/ ");
    let body = &archive[68..];
    let count = u32::from_be_bytes(body[..4].try_into().unwrap()) as usize;
    let offsets = (0..count).map(|i| u32::from_be_bytes(body[4 + 4 * i..8 + 4 * i].try_into().unwrap()));
    let names = body[4 + 4 * count..].split(|&b| b == 0).map(|name| String::from_utf8_lossy(name).into_owned());
    offsets.zip(names).collect()
}

/// LLVM's archive writer lists a member's symbols in its symbol-table
/// order, and a short import's symbol 0 is `__imp_<name>`, symbol 1 the
/// `<name>` thunk.
#[test]
fn a34_implib_04_first_linker_member_lists_imp_slot_before_thunk() {
    let archive = lld_link_import_library(IMAGE_FILE_MACHINE_AMD64, b"a.dll", &[symbol("f1")], false).unwrap();
    let index = first_linker_member(&archive);
    let f1: Vec<&str> = index.iter().filter(|(_, name)| name.ends_with("f1")).map(|(_, name)| name.as_str()).collect();
    assert_eq!(f1, ["__imp_f1", "f1"]);
}

/// LLVM's COFF archive writer enters each symbol name once, for the first
/// member defining it. A librarian that binary-searches the second linker
/// member, as link.exe does, could otherwise bind the wrong member.
#[test]
fn a34_implib_05_archive_index_names_each_symbol_once() {
    let mut renamed = symbol("f5");
    renamed.renames =
        Some(Box::new(bald_pe_write_types::ExportRenames { export_as: Some("x4".into()), ..Default::default() }));
    let archive = lld_link_import_library(IMAGE_FILE_MACHINE_AMD64, b"t.dll", &[symbol("f5"), renamed], false).unwrap();
    let index = first_linker_member(&archive);
    let f5: Vec<&(u32, String)> = index.iter().filter(|(_, name)| name.ends_with("f5")).collect();
    assert_eq!(f5.len(), 2, "each of `f5` and `__imp_f5` once: {index:?}");
    assert_eq!(f5[0].0, f5[1].0, "both for the first member: {index:?}");
}

/// llvm's `writeImportLibrary` adds the bare `<name> -> <import>` weak alias
/// only for IMPORT_CODE: CONSTANT and DATA exports get just
/// `__imp_<name> -> __imp_<import>`.
#[test]
fn a34_implib_06_constant_import_name_alias_has_no_bare_alias() {
    let mut renamed = symbol("ren");
    renamed.symbol = Some("f3".into());
    renamed.is_constant = true;
    renamed.renames =
        Some(Box::new(bald_pe_write_types::ExportRenames { import_name: Some("f3".into()), ..Default::default() }));
    let archive = lld_link_import_library(IMAGE_FILE_MACHINE_AMD64, b"w.dll", &[symbol("f3"), renamed], false).unwrap();
    let names: Vec<String> = first_linker_member(&archive).into_iter().map(|(_, name)| name).collect();
    assert!(names.contains(&"__imp_ren".to_owned()), "{names:?}");
    assert!(!names.contains(&"ren".to_owned()), "{names:?}");
}
