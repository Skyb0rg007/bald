use bald_script_parse::{parse, parse_expression, parse_with};

#[test]
fn unterminated_trailing_comments_are_rejected() {
    for text in [
        "/*",
        "ENTRY(main) /*",
        "SECTIONS { .text : { *(.text) } } /*",
    ] {
        assert!(parse(text).is_err(), "accepted {text}");
    }
}

#[test]
fn unterminated_expression_comments_are_rejected() {
    assert!(parse_expression("42 /*").is_err());
}

#[test]
fn unterminated_comments_in_included_scripts_are_rejected() {
    let load = |_: &std::path::Path| Ok(b"ENTRY(main) /*".to_vec());
    let error = parse_with("INCLUDE child.ld", Some(&load)).unwrap_err();
    assert!(error.to_string().contains("child.ld"));
}

#[test]
fn comments_separate_pattern_words_without_surrounding_whitespace() {
    let script = parse("INPUT(first.o/**/second.o) EXTERN(foo/**/bar)").unwrap();
    assert_eq!(
        script
            .inputs
            .iter()
            .map(|input| input.path.to_str().unwrap())
            .collect::<Vec<_>>(),
        ["first.o", "second.o"]
    );
    assert_eq!(script.externs, ["foo", "bar"]);
}

#[test]
fn comment_markers_in_quoted_names_are_literal() {
    let script = parse("INPUT(\"first/*literal*/.o\")").unwrap();
    assert_eq!(
        script.inputs[0].path.to_str().unwrap(),
        "first/*literal*/.o"
    );
}

#[test]
fn recursive_includes_are_bounded_before_exhausting_the_stack() {
    let calls = std::cell::Cell::new(0);
    let load = |_: &std::path::Path| {
        calls.set(calls.get() + 1);
        if calls.get() > 128 {
            return Err(bald_error::message(
                bald_error::ErrorKind::MalformedInput,
                "test loader limit",
            ));
        }
        Ok(b"INCLUDE cycle.ld".to_vec())
    };
    let error = parse_with("INCLUDE cycle.ld", Some(&load)).unwrap_err();
    assert!(error.to_string().contains("maximum include depth"));
    assert_eq!(calls.get(), 128);
}

#[test]
fn include_budget_is_restored_between_sibling_includes() {
    let calls = std::cell::Cell::new(0);
    let load = |_: &std::path::Path| {
        calls.set(calls.get() + 1);
        Ok(b"ENTRY(main)".to_vec())
    };
    let script = "INCLUDE leaf.ld\n".repeat(256);
    assert_eq!(
        parse_with(&script, Some(&load)).unwrap().entry.as_deref(),
        Some(b"main".as_slice())
    );
    assert_eq!(calls.get(), 256);
}
