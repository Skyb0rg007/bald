use bald_script_parse::{parse_linking_bytes_for, parse_linking_for};
use bald_script_sections::{Command, SecCommand};

#[test]
fn nested_sort_grammar_is_frontend_specific() {
    let parse = |expression: &str, lld| {
        parse_linking_for(
            &format!("SECTIONS {{ .data : {{ *({expression}) }} }}"),
            None,
            false,
            lld,
        )
    };
    for expression in [
        "SORT_BY_NAME(SORT_BY_NAME(REVERSE(.data.*)))",
        "SORT_BY_NAME(SORT_BY_ALIGNMENT(REVERSE(.data.*)))",
        "SORT_BY_ALIGNMENT(SORT_BY_NAME(REVERSE(.data.*)))",
        "SORT_BY_ALIGNMENT(SORT_BY_ALIGNMENT(REVERSE(.data.*)))",
    ] {
        assert!(parse(expression, false).is_ok(), "{expression}");
        assert!(parse(expression, true).is_err(), "{expression}");
    }
    for expression in [
        "SORT_NONE(SORT_BY_NAME(.data.*))",
        "SORT_NONE(SORT_NONE(.data.*))",
        "REVERSE(SORT_BY_ALIGNMENT(.data.*))",
        "SORT_BY_NAME(SORT_BY_INIT_PRIORITY(.data.*))",
        "SORT_BY_INIT_PRIORITY(SORT_BY_NAME(.data.*))",
        "SORT_BY_NAME(.data.a .data.b)",
    ] {
        assert!(parse(expression, false).is_err(), "{expression}");
        assert!(parse(expression, true).is_ok(), "{expression}");
    }
    for lld in [false, true] {
        assert!(parse("SORT_BY_NAME(SORT_BY_ALIGNMENT(.data.a) .data.b)", lld).is_err());
    }
}

#[test]
fn native_file_tokens_survive_exact_exclusion_and_gnu_file_sort_parsing() {
    for lld in [false, true] {
        for input in [
            b"\"a\xff.o\"(.data)".as_slice(),
            b"EXCLUDE_FILE(\"a\xff.o\") *(.data)",
            b"*(EXCLUDE_FILE(\"a\xff.o\") .data)",
        ] {
            let mut text = b"SECTIONS { .data : { ".to_vec();
            text.extend_from_slice(input);
            text.extend_from_slice(b" } }");
            assert!(
                parse_linking_bytes_for(&text, None, false, lld).is_ok(),
                "{input:?}"
            );
        }
    }
    let script = parse_linking_bytes_for(
        b"SECTIONS { .data : { SORT_BY_NAME(\"a\xff.o\")(.data) } }",
        None,
        false,
        false,
    )
    .unwrap();
    let Command::Output(output) = &script.sections.unwrap().commands[0] else {
        panic!()
    };
    let SecCommand::Input(input) = &output.body[0] else {
        panic!()
    };
    assert!(input.file.named_identity().is_some());
}
