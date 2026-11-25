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

/// GNU ld 2.44's m68k emulations (`m68kelf`,
/// ld/emultempl/m68kelf.em) take `--got=single|negative|multigot|target`; on
/// m68k-linux-gnu `target` means `single`, the default and the only GOT bald
/// builds (one GOT, `_GLOBAL_OFFSET_TABLE_` at its start, positive offsets).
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
