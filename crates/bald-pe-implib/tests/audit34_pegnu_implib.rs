//! GNU ld-style `--out-implib` archives against GNU ld 2.42's.

use bald_coff_types::IMAGE_FILE_MACHINE_I386;
use bald_pe_implib::{GnuExtras, gnu_import_library};
use bald_pe_write_types::ExportSymbol;

fn symbol(name: &str, symbol: &str) -> ExportSymbol {
    ExportSymbol {
        symbol: Some(symbol.to_owned().into()),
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

fn contains_symbol(archive: &[u8], name: &str) -> bool {
    let needle = [name.as_bytes(), b"\0"].concat();
    archive.windows(needle.len()).any(|window| window == needle.as_slice())
}

/// GNU ld's `--compat-implib` (`pe-dll.c` `make_one`) prefixes `___imp_` to
/// the export's C name, so on i386 `_cfun` gets `___imp_cfun`.
#[test]
fn i386_compat_implib_symbols_name_the_c_symbol() {
    let exports = [symbol("cfun", "_cfun"), symbol("sfun@8", "_sfun@8"), symbol("@ffun@8", "@ffun@8")];
    let extras = GnuExtras { compat: true, leading_underscore: true, objects: &[] };
    let archive = gnu_import_library(IMAGE_FILE_MACHINE_I386, b"s.dll", &exports, extras).unwrap();
    for name in ["__imp__cfun", "___imp_cfun", "___imp_sfun@8", "___imp_@ffun@8"] {
        assert!(contains_symbol(&archive, name), "{name}");
    }
    assert!(!contains_symbol(&archive, "___imp__cfun"));
}
