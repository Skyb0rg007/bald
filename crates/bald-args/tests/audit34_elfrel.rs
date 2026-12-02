mod support {
    pub mod checked;
}

use support::checked::checked;

/// LLD 23 `checkOptions` (lld/ELF/Driver.cpp) refuses
/// `-r` together with `--export-dynamic`/`-E` ("-r and --export-dynamic may
/// not be used together"), as it does `-r` with `--gdb-index`, `--icf`,
/// `--debug-names`, `-shared` and `-pie` (bald already refuses those). GNU
/// ld 2.42 accepts the pair.
#[test]
fn a34_elfrel_02_lld_refuses_relocatable_export_dynamic() {
    for flag in ["--export-dynamic", "-E", "-export-dynamic"] {
        for argv in [&["-r", flag, "a.o"][..], &[flag, "-r", "a.o"]] {
            let error = checked("ld.lld", argv).expect_err(&format!("ld.lld {argv:?} was accepted"));
            assert!(error.contains("-r and --export-dynamic may not be used together"), "{argv:?}: {error}");
        }
    }
    // A later `--no-export-dynamic` cancels the request, and GNU ld accepts it.
    assert!(checked("ld.lld", &["-r", "-E", "--no-export-dynamic", "a.o"]).is_ok());
    assert!(checked("ld.bfd", &["-r", "-E", "a.o"]).is_ok());
}
