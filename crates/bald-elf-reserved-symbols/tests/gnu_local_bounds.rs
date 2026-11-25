use bald_elf_reserved_symbols::local_symbol;

/// GNU ld's default scripts define `__exidx_start`/`__exidx_end`
/// (ARM, around `.ARM.exidx`) and `__rel_iplt_start`/`__rel_iplt_end`
/// (`__rela_iplt_*` on RELA targets) with `PROVIDE_HIDDEN`, so GNU ld 2.44
/// writes them `LOCAL DEFAULT` in `.symtab`, like `__init_array_start`.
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
