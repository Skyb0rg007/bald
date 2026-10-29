use bald_args::parse_with_diagnostics_and_program;
use bald_args_common::InputKind;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn strict_gnu_clusters_keep_warning_policy_and_pe_long_option_precedence() {
    for (flag, warnings) in [("-sx", 1), ("-ss", 0)] {
        let diagnostics = Diagnostics::default();
        let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
            &diagnostics,
            [flag, "input.o"].into_iter(),
            Some(OsStr::new("ld")),
        )
        .unwrap() else {
            panic!()
        };
        assert!(args.common.strip_all);
        assert_eq!(diagnostics.warnings(), warnings);
    }
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        [
            "-m",
            "i386pep",
            "-disable-nxcompat",
            "-heap",
            "0x200000",
            "input.o",
        ]
        .into_iter(),
        Some(OsStr::new("ld")),
    )
    .unwrap() else {
        panic!()
    };
    assert!(!args.pe.nx_compat);
    assert_eq!(args.pe.heap_reserve, 0x200000);
    for (program, flag) in [("ld", "-sLfoo"), ("ld.lld", "-sx"), ("ld", "-sectcreate")] {
        assert!(
            parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                [flag, "input.o"].into_iter(),
                Some(OsStr::new(program)),
            )
            .is_err(),
            "{program} {flag}"
        );
    }
}

#[test]
fn native_separator_keeps_literal_files_but_strict_gnu_discards_the_tail() {
    for (program, count) in [("bald", 3), ("ld", 1)] {
        let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["input.o", "--", "--not-an-option", "tail.o"].into_iter(),
            Some(OsStr::new(program)),
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(args.common.inputs.len(), count);
        assert!(matches!(&args.common.inputs[0].kind, InputKind::File(name) if name == "input.o"));
        if count == 3 {
            assert!(
                matches!(&args.common.inputs[1].kind, InputKind::File(name) if name == "--not-an-option")
            );
            assert!(
                matches!(&args.common.inputs[2].kind, InputKind::File(name) if name == "tail.o")
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn gnu_discarded_native_tail_is_accounted_without_weakening_operand_validation() {
    use bald_native_argv::transport;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let tail = OsString::from_vec(b"-ignored-\xff.o".to_vec());
    let argv = transport(vec!["input.o".into(), "--".into(), tail]).unwrap();
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        argv.iter().map(String::as_str),
        Some(OsStr::new("ld")),
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!(args.common.inputs.len(), 1);
    for option in ["-o", "-e", "--library"] {
        let operand = OsString::from_vec(b"invalid-operand-\xff".to_vec());
        let argv = transport(vec![
            option.into(),
            operand,
            "input.o".into(),
            "--".into(),
            "ignored.o".into(),
        ])
        .unwrap();
        assert!(
            parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                argv.iter().map(String::as_str),
                Some(OsStr::new("ld")),
            )
            .is_err(),
            "{option}"
        );
    }
}
