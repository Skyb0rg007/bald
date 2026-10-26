use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::BuildId;
use bald_args_types::Args;
use std::{ffi::OsStr, ops::ControlFlow};

fn parse_as<'a>(program: &str, options: &'a [&'a str]) -> anyhow::Result<Args<'a>> {
    match parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        options.iter().copied(),
        Some(OsStr::new(program)),
    )? {
        ControlFlow::Continue(args) => Ok(args),
        ControlFlow::Break(_) => panic!("unexpected informational option"),
    }
}

#[test]
fn quoted_assignment_names_keep_identity_in_both_option_forms() {
    for program in ["ld", "ld.lld"] {
        for name in ["", "foo", "a=b", "a b", "a;b", "\u{a0}foo\u{a0}", "f\\oo"] {
            for rhs in ["42", "(40+2)"] {
                let assignment = format!("\"{name}\"={rhs}");
                let joined = format!("--defsym={assignment}");
                for options in [
                    vec![joined.as_str(), "a.o"],
                    vec!["--defsym", &assignment, "a.o"],
                ] {
                    let args = parse_as(program, &options).unwrap();
                    assert_eq!(
                        args.elf.dynamic.defsyms,
                        [(name.to_string(), 42)],
                        "{program} {assignment}"
                    );
                }
            }
            let assignment = format!("--defsym=\"{name}\"=other");
            let options = [&*assignment, "a.o"];
            let args = parse_as(program, &options).unwrap();
            assert_eq!(
                args.elf.dynamic.defsym_aliases,
                [(name.to_string(), "other".to_string())]
            );
        }
        for assignment in [
            "\x0b\"foo\"\x0b=42",
            "\"foo\" /*hi*/ =42",
            "/* leading */ \"foo\" /*hi*/ =42",
        ] {
            let options = ["--defsym", assignment, "a.o"];
            let args = parse_as(program, &options).unwrap();
            assert_eq!(args.elf.dynamic.defsyms, [("foo".to_owned(), 42)]);
        }
        for assignment in ["\"foo=42", "\"foo\"bar=42", "\"foo\" 42"] {
            assert!(parse_as(program, &["--defsym", assignment, "a.o"]).is_err());
        }
        let args = parse_as(program, &["--defsym=\"foo\"=1", "--defsym=foo=2", "a.o"]).unwrap();
        assert_eq!(
            args.elf.dynamic.defsyms,
            [("foo".to_string(), 1), ("foo".to_string(), 2)]
        );
    }
}

#[test]
fn explicit_build_ids_follow_frontend_hex_spelling() {
    for (style, expected) in [
        ("0x", vec![]),
        ("0x1", vec![1]),
        ("0x123", vec![0x12, 3]),
        ("0xabcde", vec![0xab, 0xcd, 0xe]),
    ] {
        let option = format!("--build-id={style}");
        let options = [&*option, "a.o"];
        let args = parse_as("ld.lld", &options).unwrap();
        assert_eq!(args.elf.layout.build_id, Some(BuildId::Hex(expected)));
        assert_eq!(parse_as("ld", &options).unwrap().elf.layout.build_id, None);
    }
    for style in ["0X12", "0XABCD"] {
        let option = format!("--build-id={style}");
        assert!(parse_as("ld.lld", &[&option, "a.o"]).is_err());
        assert!(parse_as("ld", &[&option, "a.o"]).is_ok());
    }
    for program in ["ld", "ld.lld"] {
        for (style, expected) in [
            ("0x00", vec![0]),
            ("0x12", vec![0x12]),
            ("0x1234", vec![0x12, 0x34]),
            ("0xABCD", vec![0xab, 0xcd]),
        ] {
            let option = format!("--build-id={style}");
            let options = [&*option, "a.o"];
            assert_eq!(
                parse_as(program, &options).unwrap().elf.layout.build_id,
                Some(BuildId::Hex(expected))
            );
        }
        for style in ["0xgg", "0x1g"] {
            let option = format!("--build-id={style}");
            assert_eq!(
                parse_as(program, &[&option, "a.o"]).is_err(),
                program == "ld.lld"
            );
        }
    }
}

#[test]
fn gnu_build_id_warning_follows_final_style_and_warning_policy() {
    for (options, ignored) in [
        (vec!["--build-id=bad"], true),
        (vec!["--build-id=0x"], true),
        (vec!["--build-id=0X12"], true),
        (vec!["--build-id=bad", "--build-id=0x12"], false),
        (vec!["--build-id=bad", "--build-id=none"], false),
        (vec!["--build-id=bad", "--build-id"], false),
        (vec!["--build-id=0x12", "--build-id=bad"], true),
        (vec!["--build-id=bad", "--fatal-warnings"], true),
        (vec!["--build-id=bad", "-w"], false),
        (vec!["-w", "--build-id=bad", "--fatal-warnings"], false),
    ] {
        let diagnostics = Diagnostics::default();
        let args = parse_with_diagnostics_and_program(
            &diagnostics,
            options.iter().copied().chain(["a.o"]),
            Some(OsStr::new("ld")),
        )
        .unwrap();
        assert!(matches!(args, ControlFlow::Continue(_)));
        assert_eq!(diagnostics.warnings(), u64::from(ignored), "{options:?}");
    }
}

#[test]
fn only_the_selected_build_id_style_can_fail() {
    for program in ["ld", "ld.lld"] {
        for first in ["--build-id=bad", "--build-id=0xgg", "--build-id=0X12"] {
            for (last, expected) in [
                ("--build-id=0x12", Some(BuildId::Hex(vec![0x12]))),
                ("--build-id", Some(BuildId::Hash(20))),
                ("--build-id=none", None),
            ] {
                let options = [first, last, "a.o"];
                let args = parse_as(program, &options).unwrap();
                assert_eq!(args.elf.layout.build_id, expected);
            }
        }
    }
    assert!(parse_as("ld.lld", &["--build-id=0x12", "--build-id=bad", "a.o"]).is_err());
}
