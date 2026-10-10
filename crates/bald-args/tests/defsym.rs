use bald_args::parse;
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
    for (text, value) in [
        ("020", 16),
        ("+020", 16),
        ("000777", 511),
        ("01777777777777777777777", u64::MAX),
    ] {
        let option = format!("--defsym=result={text}");
        assert_eq!(
            parsed(&[&option, "a.o"]).elf.dynamic.defsyms,
            [("result".to_string(), value)]
        );
    }
}

#[test]
fn overwritten_invalid_expressions_are_still_rejected() {
    for value in ["1/0", "(1+)", "1.5", "foo("] {
        let earlier = format!("--defsym=result={value}");
        assert!(parse([earlier.as_str(), "--defsym=result=2", "a.o"].into_iter()).is_err());
    }
}
