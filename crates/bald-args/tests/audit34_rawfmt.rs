//! Audit 34 (RAWFMT): `-b`/`--format` input-format state on the command
//! line, checked against GNU ld 2.42/2.44 and ld.lld 23.
use bald_args::parse_with_diagnostics_and_program;
use bald_args_common::InputKind;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parsed<'a>(program: &str, argv: &[&'a str]) -> Args<'a> {
    match parse_with_diagnostics_and_program(&Diagnostics::default(), argv.iter().copied(), Some(OsStr::new(program))) {
        Ok(ControlFlow::Continue(args)) => args,
        Ok(ControlFlow::Break(_)) => panic!("unexpected print request"),
        Err(error) => panic!("{program} {argv:?}: {error}"),
    }
}

/// Whether the file input `name` is read as `-b binary`.
fn binary(args: &Args<'_>, name: &str) -> bool {
    args.common
        .inputs
        .iter()
        .find(|input| matches!(&input.kind, InputKind::File(path) if path == name))
        .unwrap_or_else(|| panic!("no input {name}"))
        .binary
}

/// Severity: wrong-output (an input is read in the wrong format).
/// Reference: `--push-state`/`--pop-state` save and restore only the
/// input-file flags (GNU ld: `input_flags` — `--as-needed`, `-Bstatic`,
/// `--whole-archive`, `--copy-dt-needed-entries`; ld.lld 23: `asNeeded`,
/// `isStatic`, `inWholeArchive`). Neither saves the `-b`/`--format` input
/// format, so a `-b` inside the pair stays in effect after `--pop-state`.
/// Repro: `ld a.o -b binary --push-state -b elf64-x86-64 --pop-state blob`
/// (GNU 2.42 and 2.44: blob is read as ELF/script, "file format not
/// recognized"); `ld a.o --push-state -b binary --pop-state blob` (GNU and
/// ld.lld 23: blob is embedded as binary, defining `_binary_blob_start`);
/// bald restores the format and reads both the other way.
/// ld.lld 23 likewise leaves `--start-lib` (`inLib`) out:
/// `ld.lld x1.o --start-lib --push-state --end-lib --pop-state x2.o` loads
/// x2.o eagerly (duplicate-symbol error), bald keeps it lazy.
/// Offender: crates/bald-args-state/src/lib.rs `InputScope::push_state` /
/// `pop_state` (`binary_format` and `lazy_objects` are part of
/// `SavedInputState`).
#[test]
fn a34_rawfmt_push_state_does_not_save_the_input_format() {
    for program in ["ld", "ld.lld"] {
        let args = parsed(program, &["a.o", "--push-state", "-b", "binary", "--pop-state", "blob"]);
        assert!(binary(&args, "blob"), "{program}: -b binary must survive --pop-state");
        let args =
            parsed(program, &["a.o", "--format=binary", "--push-state", "--format=default", "--pop-state", "blob"]);
        assert!(!binary(&args, "blob"), "{program}: -b default must survive --pop-state");
    }
    let args = parsed("ld.lld", &["a.o", "--start-lib", "--push-state", "--end-lib", "--pop-state", "b.o"]);
    let b = args.common.inputs.iter().find(|input| matches!(&input.kind, InputKind::File(path) if path == "b.o"));
    assert!(!b.unwrap().lazy, "ld.lld: --end-lib must survive --pop-state");
}
