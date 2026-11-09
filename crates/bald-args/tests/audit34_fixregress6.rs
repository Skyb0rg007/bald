//! Audit 34 (round 8) FIXREGRESS6: argument-level checks of repairs landed
//! after FIXREGRESS5's base (`0d6ae9922b`).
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
/// Reference: GNU ld 2.44 (and 2.42) m68k emulations declare `--got` with a
/// required argument (ld/emultempl/m68kelf.em, `getopt_long`), so
/// `--got single` and `--got target` are the same options as `--got=single`
/// and `--got=target`. Repro: `ld -m m68kelf --got single -shared g.o`: GNU
/// 2.44 links; bald failed "unknown flag: --got". Incomplete A34-MINORARCH-03
/// repair (`e1fb797d8c` accepts only the joined spelling). Offending code:
/// `crates/bald-args-parse-c/src/lib.rs` `handle` (no separate-argument
/// `--got`). Fixed.
#[test]
fn a34_fixregress6_05_gnu_m68k_got_takes_a_separate_argument() {
    for value in ["single", "target"] {
        parse(&["-m", "m68kelf", "--got", value, "-shared", "g.o", "-o", "g.so"])
            .unwrap_or_else(|e| panic!("--got {value}: {e}"));
    }
    for value in ["negative", "multigot"] {
        let error = parse(&["-m", "m68kelf", "--got", value, "-shared", "g.o", "-o", "g.so"]).unwrap_err();
        assert!(error.contains("not implemented"), "--got {value}: {error}");
    }
    let error = parse(&["-m", "m68kelf", "-shared", "g.o", "-o", "g.so", "--got"]).unwrap_err();
    assert!(!error.contains("unknown flag"), "--got without a value: {error}");
}
