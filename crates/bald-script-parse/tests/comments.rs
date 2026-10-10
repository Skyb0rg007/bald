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
    let load = |_: &str| Ok("ENTRY(main) /*".to_string());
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
            .map(|input| input.path.as_str())
            .collect::<Vec<_>>(),
        ["first.o", "second.o"]
    );
    assert_eq!(script.externs, ["foo", "bar"]);
}

#[test]
fn comment_markers_in_quoted_names_are_literal() {
    let script = parse("INPUT(\"first/*literal*/.o\")").unwrap();
    assert_eq!(script.inputs[0].path, "first/*literal*/.o");
}
