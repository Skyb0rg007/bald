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

fn binary(args: &Args<'_>, name: &str) -> bool {
    args.common
        .inputs
        .iter()
        .find(|input| matches!(&input.kind, InputKind::File(path) if path == name))
        .unwrap_or_else(|| panic!("no input {name}"))
        .binary
}

/// `--push-state`/`--pop-state` save and restore only the
/// input-file flags (GNU ld: `input_flags` — `--as-needed`, `-Bstatic`,
/// `--whole-archive`, `--copy-dt-needed-entries`; ld.lld 23: `asNeeded`,
/// `isStatic`, `inWholeArchive`). Neither saves the `-b`/`--format` input
/// format, so a `-b` inside the pair stays in effect after `--pop-state`.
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

fn parse_error(program: &str, argv: &[&str]) -> Option<String> {
    match parse_with_diagnostics_and_program(&Diagnostics::default(), argv.iter().copied(), Some(OsStr::new(program))) {
        Ok(_) => None,
        Err(error) => Some(error.to_string()),
    }
}

/// ld.lld 23 (`Driver.cpp`, `OPT_oformat`) sets binary output
/// for `binary`, ignores every value that starts with `elf`, and refuses
/// anything else: `ld.lld --oformat elfxyz a.o` and `--oformat elf_x86_64`
/// link; `ld.lld --oformat default a.o` fails "unknown --oformat value:
/// default".
/// bald run as ld.lld applies GNU's name check: it refuses `elfxyz` /
/// `elf_x86_64` ("not a format bald writes") and accepts `default`.
#[test]
fn a34_rawfmt_lld_oformat_accepts_any_elf_prefix_and_refuses_default() {
    for name in ["elfxyz", "elf_x86_64", "elf", "elf64-bogus"] {
        let joined = format!("--oformat={name}");
        assert_eq!(parse_error("ld.lld", &[joined.as_str(), "a.o"]), None, "ld.lld --oformat {name}");
    }
    for name in ["default", "ihex", "Binary"] {
        let joined = format!("--oformat={name}");
        assert!(parse_error("ld.lld", &[joined.as_str(), "a.o"]).is_some(), "ld.lld --oformat {name} must fail");
        assert!(parse_error("ld.lld", &["--oformat", name, "a.o"]).is_some(), "ld.lld --oformat {name} must fail");
    }
}
