use bald_args::parse_with_diagnostics_and_program;

fn parse<'a>(args: impl Iterator<Item = &'a str>) -> bald_error_core::Result<bald_args::ParseOutcome<'a>> {
    parse_with_diagnostics_and_program(
        &bald_args_diagnostics::Diagnostics::default(),
        args,
        Some(std::ffi::OsStr::new("ld.bfd")),
    )
}
use bald_args_types::Args;
use std::ops::ControlFlow;

fn parsed<'a>(options: &'a [&'a str]) -> Args<'a> {
    match parse(options.iter().copied()).unwrap() {
        ControlFlow::Continue(args) => args,
        ControlFlow::Break(_) => panic!("unexpected informational option"),
    }
}

#[test]
fn octal_definitions_use_the_same_values_as_script_expressions() {
    for (text, value) in [("020", 16), ("+020", 16), ("000777", 511), ("01777777777777777777777", u64::MAX)] {
        let option = format!("--defsym=result={text}");
        assert_eq!(parsed(&[&option, "a.o"]).elf.dynamic.defsyms, [("result".to_string(), value)]);
    }
}

#[test]
fn overwritten_invalid_expressions_are_still_rejected() {
    for value in ["1/0", "(1+)", "1.5", "foo("] {
        let earlier = format!("--defsym=result={value}");
        assert!(parse([earlier.as_str(), "--defsym=result=2", "a.o"].into_iter()).is_err());
    }
}

#[test]
fn assignment_names_obey_script_token_boundaries() {
    use bald_args::parse_with_diagnostics_and_program;
    use bald_args_diagnostics::Diagnostics;
    use std::ffi::OsStr;
    fn parse_one<'a>(program: &str, text: &'a str) -> anyhow::Result<ControlFlow<String, Args<'a>>> {
        Ok(parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["--defsym", text, "a.o"].into_iter(),
            Some(OsStr::new(program)),
        )?)
    }
    for program in ["ld.bfd", "ld.lld"] {
        for text in ["foo /* comment */ =42", "foo# comment\n=42", "foo\n/* comment */=42"] {
            let ControlFlow::Continue(args) = parse_one(program, text).unwrap() else { panic!() };
            assert_eq!(args.elf.dynamic.defsyms, [("foo".to_owned(), 42)]);
        }
        for text in ["foo bar=42", "foo;bar=42", "foo\tbar=42"] {
            assert!(parse_one(program, text).is_err(), "{program}: {text}");
        }
        for op in ["+", "-", "*", " /", "&", "|", "<<", ">>", "^"] {
            let text = format!("foo{op}=3");
            assert_eq!(parse_one(program, &text).is_ok(), program == "ld.bfd", "{program}: {text}");
        }
    }
}

#[test]
fn gnu_invalid_name_bytes_warn_without_joining_tokens() {
    use bald_args::parse_with_diagnostics_and_program;
    use bald_args_diagnostics::Diagnostics;
    use std::ffi::OsStr;
    for text in ["fooé=42", "éfoo=42", "foo@=42"] {
        let diagnostics = Diagnostics::default();
        let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
            &diagnostics,
            ["--defsym", text, "a.o"].into_iter(),
            Some(OsStr::new("ld.bfd")),
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(args.elf.dynamic.defsyms, [("foo".to_owned(), 42)]);
        assert!(diagnostics.warnings() > 0);
    }
    for text in ["fooébar=42", "foo@bar=42"] {
        assert!(
            parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                ["--defsym", text, "a.o"].into_iter(),
                Some(OsStr::new("ld.bfd"))
            )
            .is_err()
        );
    }
}
