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
