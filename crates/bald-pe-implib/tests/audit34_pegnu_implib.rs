//! Round-34 audit (PEGNU) of GNU ld-style `--out-implib` archives against
//! the ones GNU ld 2.42 (`i686-w64-mingw32-ld`) writes.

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

/// Severity: wrong-output (missing symbol). GNU ld's `--compat-implib`
/// (`pe-dll.c` `make_one`: `quick_symbol (abfd, "___imp_",
/// exp->internal_name, ...)`) adds `___imp_` before the export's C name, so
/// on i386 `cfun` (symbol `_cfun`) gets `___imp_cfun` beside `__imp__cfun`,
/// and `@ffun@8` `___imp_@ffun@8`. Repro: `i686-w64-mingw32-ld -shared
/// sc.o --compat-implib --out-implib libc.a` (sc.o defines `_cfun`,
/// `_sfun@8`, `@ffun@8`) -> GNU members define `___imp_cfun`,
/// `___imp_sfun@8`, `___imp_@ffun@8`; bald `___imp__cfun`,
/// `___imp__sfun@8` (the decorated symbol after `___imp_`). Offending
/// code: `members` in crates/bald-pe-implib/src/compat.rs
/// (`compat = "___imp_" + name` with i386's underscore kept).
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
