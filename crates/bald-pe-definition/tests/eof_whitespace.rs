mod common;
use bald_pe_definition::parse_module_definition;

#[test]
fn llvm_trims_file_ending_whitespace_without_rewriting_interior_names() {
    for text in [
        "EXPORTS\na\u{c}\n",
        "EXPORTS\na\u{c}",
        "EXPORTS\na\u{c} \t\r\n",
        "EXPORTS\na\u{c}\u{b}\n",
    ] {
        let def = parse_module_definition("end.def", text.as_bytes(), false).unwrap();
        assert_eq!(common::specs(&def.exports), ["a"], "{text:?}");
    }
    for text in [
        "EXPORTS\na=foo\u{c}\n",
        "EXPORTS\na=foo\u{c} \t\n",
        "EXPORTS\na=foo\u{c}\r\n",
    ] {
        let def = parse_module_definition("end.def", text.as_bytes(), false).unwrap();
        assert_eq!(common::specs(&def.exports), ["a=foo"], "{text:?}");
    }
    for (text, expected) in [
        ("EXPORTS\n\"a\u{c}\"=foo\n", "a\u{c}=foo"),
        ("EXPORTS\na\u{c}b=foo\n", "a\u{c}b=foo"),
        ("EXPORTS\na\u{c}=foo\n", "a\u{c}=foo"),
        ("EXPORTS\na=\"foo\u{c}\"\n", "a=foo\u{c}"),
        ("EXPORTS\na=foo\u{c}\n; comment\n", "a=foo\u{c}"),
        ("EXPORTS\na=foo\u{c}\nSTACKSIZE 8192\n", "a=foo\u{c}"),
    ] {
        let def = parse_module_definition("end.def", text.as_bytes(), false).unwrap();
        assert_eq!(common::specs(&def.exports), [expected], "{text:?}");
    }
}
