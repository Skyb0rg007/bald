//! Audit 34 (ELFREL): option checks specific to ELF relocatable (`-r`) links.
use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parsed(program: &str, argv: &[&str]) -> Result<(), String> {
    match parse_with_diagnostics_and_program(&Diagnostics::default(), argv.iter().copied(), Some(OsStr::new(program))) {
        Ok(ControlFlow::Continue(_)) => Ok(()),
        Ok(ControlFlow::Break(_)) => panic!("unexpected print request"),
        Err(error) => Err(error.to_string()),
    }
}

/// Severity: accepts-invalid (low).
///
/// Reference: LLD 23 `checkOptions` (lld/ELF/Driver.cpp) refuses
/// `-r` together with `--export-dynamic`/`-E` ("-r and --export-dynamic may
/// not be used together"), as it does `-r` with `--gdb-index`, `--icf`,
/// `--debug-names`, `-shared` and `-pie` (bald already refuses those). GNU
/// ld 2.42 accepts the pair.
///
/// Repro: `ld.lld -r -E a.o -o r.o` → LLD 23 exits 1 with the error above;
/// bald as `ld.lld` writes `r.o` and exits 0.
///
/// Offender: `bald-args-state` `ParseState::finish_options` (the ld.lld `-r`
/// branch checks only `--icf`/`--gdb-index` through `IcfArg::check_partial`).
#[test]
fn a34_elfrel_02_lld_refuses_relocatable_export_dynamic() {
    for flag in ["--export-dynamic", "-E", "-export-dynamic"] {
        for argv in [&["-r", flag, "a.o"][..], &[flag, "-r", "a.o"]] {
            let error = parsed("ld.lld", argv).expect_err(&format!("ld.lld {argv:?} was accepted"));
            assert!(error.contains("-r and --export-dynamic may not be used together"), "{argv:?}: {error}");
        }
    }
    // A later `--no-export-dynamic` cancels the request, and GNU ld accepts it.
    assert!(parsed("ld.lld", &["-r", "-E", "--no-export-dynamic", "a.o"]).is_ok());
    assert!(parsed("ld", &["-r", "-E", "a.o"]).is_ok());
}
