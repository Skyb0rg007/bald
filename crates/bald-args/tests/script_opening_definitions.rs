use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;
#[test]
fn another_explicit_insert_does_not_reopen_earlier_providers() {
    let temp = tempfile::tempdir().unwrap();
    let first = temp.path().join("first.ld");
    let second = temp.path().join("second.ld");
    std::fs::write(
        &first,
        "SECTIONS { PROVIDE(xa = 0x1234); } INSERT AFTER .text;",
    )
    .unwrap();
    std::fs::write(&second, "SECTIONS { other = 7; } INSERT BEFORE .text;").unwrap();
    let argv = [
        "-T",
        first.to_str().unwrap(),
        "user.o",
        "-T",
        second.to_str().unwrap(),
        "lib.a",
    ];
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        argv.into_iter(),
        Some(OsStr::new("ld")),
    )
    .unwrap() else {
        panic!("expected a link");
    };
    let named: Vec<_> = args
        .elf
        .dynamic
        .extraction_definitions
        .iter()
        .map(|(name, position, provide, _)| (name.as_slice(), *position, *provide))
        .collect();
    assert_eq!(
        named,
        [(b"xa".as_slice(), 0, true), (b"other".as_slice(), 1, false)]
    );
}

#[test]
fn duplicate_providers_keep_each_scripts_input_boundary() {
    let temp = tempfile::tempdir().unwrap();
    let first = temp.path().join("first.ld");
    let second = temp.path().join("second.ld");
    std::fs::write(
        &first,
        "SECTIONS { PROVIDE(p = 16); PROVIDE(p = 32); } INSERT AFTER .text;",
    )
    .unwrap();
    std::fs::write(
        &second,
        "SECTIONS { PROVIDE(p = 48); } INSERT BEFORE .text;",
    )
    .unwrap();
    let argv = [
        "-T",
        first.to_str().unwrap(),
        "user.o",
        "-T",
        second.to_str().unwrap(),
        "lib.a",
    ];
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        argv.into_iter(),
        Some(OsStr::new("ld")),
    )
    .unwrap() else {
        panic!("expected a link");
    };
    let records: Vec<_> = args
        .elf
        .dynamic
        .extraction_definitions
        .iter()
        .map(|(name, position, provide, _)| (name.as_slice(), *position, *provide))
        .collect();
    assert_eq!(
        records,
        [
            (b"p".as_slice(), 0, true),
            (b"p".as_slice(), 0, true),
            (b"p".as_slice(), 1, true)
        ]
    );
}
