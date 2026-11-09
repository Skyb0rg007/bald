//! Round-34 audit (IMPLIB) of lld-link-style import libraries against the
//! archives LLD 23's lld-link `/implib` writes.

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

/// Severity: wrong-output (archive bytes differ from LLD's; low).
/// Reference: LLVM's archive writer lists each member's symbols in the
/// first linker member in the member's own symbol-table order, and a short
/// import's (`COFFImportFile::printSymbolName`) symbol 0 is the
/// `__imp_<name>` slot, symbol 1 the `<name>` thunk. So LLD 23 (`lld-link
/// /dll a.obj /export:f1 /implib:a.lib`) lists `__imp_f1` then `f1` for
/// the same offset; bald lists `f1` then `__imp_f1` for every code import.
/// Offending code: `push_short_import` in crates/bald-pe-implib/src/lib.rs
/// (pushes the bare name before the `__imp_` one).
#[test]
fn a34_implib_04_first_linker_member_lists_imp_slot_before_thunk() {
    let archive = lld_link_import_library(IMAGE_FILE_MACHINE_AMD64, b"a.dll", &[symbol("f1")], false).unwrap();
    let index = first_linker_member(&archive);
    let f1: Vec<&str> = index.iter().filter(|(_, name)| name.ends_with("f1")).map(|(_, name)| name.as_str()).collect();
    assert_eq!(f1, ["__imp_f1", "f1"]);
}

/// Severity: wrong-output (duplicate archive-index entries; a librarian
/// that binary-searches the sorted second linker member, as link.exe
/// does, may bind `f5` to the EXPORTAS member and import `x4`).
/// Reference: LLVM's COFF archive writer (`getSymbols` with a `SymMap`)
/// enters each symbol name once, for the first member defining it, in both
/// linker members. Repro: `printf 'LIBRARY t.dll\nEXPORTS\n f5\n f5
/// EXPORTAS x4\n' > t.def; lld-link /dll /noentry o.obj /def:t.def
/// /implib:t.lib` (two exports: lld-link 23 uniquifies by export name,
/// `f5` and `x4`) -> LLD 23: 5 index symbols, `f5`/`__imp_f5` once, for
/// the first short member; bald: 7, `f5` and `__imp_f5` twice, once per
/// member. Offending code: `write_import_library` in
/// crates/bald-pe-implib/src/lib.rs (passes every member's symbols to
/// `bald_pe_implib_archive::write` without dropping repeated names).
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

/// Severity: wrong-output (a CONSTANT `name==import` export's bare name
/// binds to the code import's thunk instead of staying unoffered).
/// Reference: llvm's `writeImportLibrary` (used by lld-link 23) aliases an
/// export whose ImportName differs with weak externals, and adds the bare
/// `<name> -> <import>` one only for IMPORT_CODE: CONSTANT (and DATA)
/// exports get just `__imp_<name> -> __imp_<import>`. Repro:
/// `printf 'LIBRARY w.dll\nEXPORTS\n f3\n ren==f3 CONSTANT\n' > w.def;
/// lld-link /def:w.def /machine:x64 /out:w.dll` -> LLD 23: one weak-alias
/// member (`__imp_ren`); bald: two (`ren` and `__imp_ren`). Offending
/// code: the `renamed` loop of `import_members` in
/// crates/bald-pe-implib/src/lib.rs (skips the bare alias only for
/// `is_data`).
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
