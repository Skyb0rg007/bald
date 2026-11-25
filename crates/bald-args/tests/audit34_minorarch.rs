mod support {
    pub mod checked;
}

use support::checked::checked;

/// GNU ld 2.44's m68k emulations (`m68kelf`,
/// ld/emultempl/m68kelf.em) take `--got=single|negative|multigot|target`; on
/// m68k-linux-gnu `target` means `single`, the default and the only GOT bald
/// builds (one GOT, `_GLOBAL_OFFSET_TABLE_` at its start, positive offsets).
#[test]
fn a34_minorarch_03_gnu_m68k_accepts_the_default_got_scheme_options() {
    for option in ["--got=single", "--got=target"] {
        checked("ld", &["-m", "m68kelf", option, "-shared", "g.o", "-o", "g.so"])
            .unwrap_or_else(|e| panic!("{option}: {e}"));
    }
    for option in ["--got=negative", "--got=multigot", "--got=bogus"] {
        let error = checked("ld", &["-m", "m68kelf", option, "-shared", "g.o", "-o", "g.so"]).unwrap_err();
        assert!(!error.contains("unknown flag"), "{option}: {error}");
    }
}
