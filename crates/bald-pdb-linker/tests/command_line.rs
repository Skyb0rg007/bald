use bald_pdb_linker::command_line;

/// lld-link's rendering: arguments joined by spaces (nothing before the first
/// nonempty text), and one containing a space or quote is quoted with its
/// quotes doubled. Other whitespace and control characters stay bare.
#[test]
fn rendering_keeps_empty_arguments_and_escapes_quotes() {
    let cases: [(&[&str], &str); 8] = [
        (&[], ""),
        (&[""], ""),
        (&["", "", "a"], "a"),
        (&["a", "", "b", ""], "a  b "),
        (&["", "", "a", "", "b", ""], "a  b "),
        (&["\"", " ", "\"\"", "a\"b\"c"], "\"\"\"\" \" \" \"\"\"\"\"\" \"a\"\"b\"\"c\""),
        (&["a\tb", "\n", "\r", "\0", "\\\"", "目录/对象.obj"], "a\tb \n \r \0 \"\\\"\"\" 目录/对象.obj"),
        (&["dir with spaces/x.obj", "/define:A=\"v\""], r#""dir with spaces/x.obj" "/define:A=""v""""#),
    ];
    for (args, expected) in cases {
        assert_eq!(command_line(args), expected, "{args:?}");
    }
}

#[test]
fn rendering_preserves_every_unicode_scalar() {
    for value in 0..=0x10ffff {
        if let Some(ch) = char::from_u32(value) {
            let word = format!("prefix{ch}\"后缀");
            let quoted = word.replace('"', "\"\"");
            assert_eq!(command_line(&["", &word, "next"]), format!("\"{quoted}\" next"));
        }
    }
}
