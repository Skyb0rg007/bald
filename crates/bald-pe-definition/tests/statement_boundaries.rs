mod common;
use bald_pe_definition::parse_module_definition;

#[test]
fn statements_and_operands_can_share_or_cross_lines() {
    for text in [
        "LIBRARY foo\nEXPORTS\nfoo\n",
        "LIBRARY foo EXPORTS foo",
        "LIBRARY\nfoo\nEXPORTS\nfoo",
    ] {
        let d = parse_module_definition("statements.def", text.as_bytes(), false).unwrap();
        assert_eq!(
            d.name.as_ref().map(|s| s.to_string()).as_deref(),
            Some("foo")
        );
        assert_eq!(common::specs(&d.exports), ["foo"]);
    }
    for text in [
        "EXPORTS foo\nSTACKSIZE 8192\n",
        "EXPORTS foo STACKSIZE 8192",
        "STACKSIZE\n8192\nEXPORTS\nfoo",
    ] {
        let d = parse_module_definition("statements.def", text.as_bytes(), false).unwrap();
        assert_eq!(d.stack, Some((8192, None)));
        assert_eq!(common::specs(&d.exports), ["foo"]);
    }
    let d = parse_module_definition(
        "statements.def",
        b"LIBRARY foo\nVERSION 1.2 EXPORTS foo",
        false,
    )
    .unwrap();
    assert_eq!(d.image_version, Some((1, 2)));
    assert_eq!(common::specs(&d.exports), ["foo"]);
}

#[test]
fn attributes_quotes_comments_and_section_lines_keep_their_roles() {
    let d = parse_module_definition(
        "statements.def",
        b"EXPORTS foo\nDATA\nSTACKSIZE ; comment\n8192,\n4096 HEAPSIZE 16384,8192 VERSION\n1.2\n",
        false,
    )
    .unwrap();
    assert_eq!(common::specs(&d.exports), ["foo,DATA"]);
    assert_eq!(d.stack, Some((8192, Some(4096))));
    assert_eq!(d.heap, Some((16384, Some(8192))));
    let sections = parse_module_definition(
        "sections.def",
        b"SECTIONS\n.one READ WRITE\n.two READ\n",
        true,
    )
    .unwrap();
    assert_eq!(sections.directives, ["/section:.one,RW", "/section:.two,R"]);
    let d =
        parse_module_definition("quoted.def", b"EXPORTS \"STACKSIZE\" \"VERSION\"", false).unwrap();
    assert_eq!(common::specs(&d.exports), ["STACKSIZE", "VERSION"]);
}

#[test]
fn missing_operands_do_not_swallow_the_next_statement() {
    for text in [
        "STACKSIZE EXPORTS foo",
        "VERSION EXPORTS foo",
        "HEAPSIZE\nEXPORTS foo",
    ] {
        assert!(parse_module_definition("missing.def", text.as_bytes(), false).is_err());
    }
    let error = parse_module_definition(
        "lines.def",
        b"; comment\nSTACKSIZE\ninvalid\nEXPORTS foo",
        false,
    )
    .unwrap_err();
    assert!(error.to_string().contains("lines.def:2:"));
}

#[test]
fn multiline_export_errors_keep_the_token_line() {
    let error = parse_module_definition("lines.def", b"EXPORTS\nfoo\nNONAME\n", false).unwrap_err();
    assert!(error.to_string().contains("lines.def:3:"), "{error}");
}

#[test]
fn quoted_exports_span_lines_without_losing_bytes() {
    for name in ["foo\nbar", "foo\r\nbar", "foo\rbar", "foo bar"] {
        let text = format!("EXPORTS \"{name}\"=impl STACKSIZE 8192");
        let d = parse_module_definition("multi.def", text.as_bytes(), false).unwrap();
        assert_eq!(common::specs(&d.exports), [format!("{name}=impl")]);
        assert_eq!(d.stack, Some((8192, None)));
    }
}

#[test]
fn diagnostics_after_multiline_quotes_keep_physical_locations() {
    let error = parse_module_definition("multi.def", b"EXPORTS\n\"a\nb\"=foo\nNONAME\n", false)
        .unwrap_err();
    assert!(error.to_string().contains("multi.def:4:"), "{error}");
    assert_eq!(
        common::specs(
            &parse_module_definition("gnu.def", b"EXPORTS\n\"a\nb\"=foo", true)
                .unwrap()
                .exports
        ),
        ["a\nb=foo"]
    );
}
