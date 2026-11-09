//! Audit 34 (MINORARCH): GNU ld 2.44 emulation options of the minor ELF
//! targets (LoongArch64, m68k, SH-4) that bald's GNU personality decides
//! differently.
use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parse(argv: &[&str]) -> Result<(), String> {
    match parse_with_diagnostics_and_program(&Diagnostics::default(), argv.iter().copied(), Some(OsStr::new("ld"))) {
        Ok(ControlFlow::Continue(_)) => Ok(()),
        Ok(ControlFlow::Break(_)) => panic!("unexpected print request"),
        Err(error) => Err(error.to_string()),
    }
}

/// Severity: rejection (valid GNU invocation refused).
///
/// Reference: GNU ld 2.44's m68k emulations (`m68kelf`,
/// ld/emultempl/m68kelf.em) take `--got=single|negative|multigot|target`; on
/// m68k-linux-gnu `target` means `single`, the default and the only GOT bald
/// builds (one GOT, `_GLOBAL_OFFSET_TABLE_` at its start, positive offsets).
/// Repro: `ld -m m68kelf --got=single -shared g.o` (or `--got=target`): GNU
/// links; bald failed "unknown flag: --got=single". The schemes bald does not
/// build (negative offsets, multi-GOT) are refused by name instead. Offending
/// code: `crates/bald-args-parse-c/src/compat.rs` `handle` (knew the PowerPC
/// and s390 emulation options, not m68k's).
#[test]
fn a34_minorarch_03_gnu_m68k_accepts_the_default_got_scheme_options() {
    for option in ["--got=single", "--got=target"] {
        parse(&["-m", "m68kelf", option, "-shared", "g.o", "-o", "g.so"]).unwrap_or_else(|e| panic!("{option}: {e}"));
    }
    for option in ["--got=negative", "--got=multigot", "--got=bogus"] {
        let error = parse(&["-m", "m68kelf", option, "-shared", "g.o", "-o", "g.so"]).unwrap_err();
        assert!(!error.contains("unknown flag"), "{option}: {error}");
    }
}
