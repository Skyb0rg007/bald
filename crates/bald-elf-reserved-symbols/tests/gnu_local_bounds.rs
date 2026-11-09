//! A34-ARM32-04: which GNU-mode linker-defined bounds `.symtab` makes local.

use bald_elf_reserved_symbols::local_symbol;

/// Severity: wrong-output (low, `.symtab` metadata).
/// Reference: GNU ld's default scripts define `__exidx_start`/`__exidx_end`
/// (ARM, around `.ARM.exidx`) and `__rel_iplt_start`/`__rel_iplt_end`
/// (`__rela_iplt_*` on RELA targets) with `PROVIDE_HIDDEN`, so GNU ld 2.44
/// writes them `LOCAL DEFAULT` in `.symtab`, like `__init_array_start`.
/// Repro: a static `ld` link of an object naming `__exidx_start` and
/// `__rel_iplt_start`; bald writes `GLOBAL DEFAULT __exidx_start` and
/// `GLOBAL HIDDEN __rel_iplt_start` (`GLOBAL HIDDEN __rela_iplt_start` on
/// x86-64).
/// Offender: crates/bald-layout-assign-values/src/lib.rs (the GNU-mode
/// local list named only `__GNU_EH_FRAME_HDR` and the array bounds; this
/// crate's `local_symbol` lacked these names). Fixed.
#[test]
fn gnu_provide_hidden_bounds_are_local() {
    for name in [
        b"__exidx_start".as_slice(),
        b"__exidx_end",
        b"__rel_iplt_start",
        b"__rel_iplt_end",
        b"__rela_iplt_start",
        b"__rela_iplt_end",
        b"__init_array_start",
        b"__GNU_EH_FRAME_HDR",
    ] {
        assert!(local_symbol(name), "{}", String::from_utf8_lossy(name));
    }
    assert!(!local_symbol(b"__bss_start"));
    assert!(!local_symbol(b"_end"));
}
