use bald_wasm_args::parse;

#[test]
fn wasm_integer_options_reject_signs_and_whitespace() {
    for (option, value) in [
        ("--initial-memory", "131072"),
        ("--max-memory", "131072"),
        ("--initial-heap", "131072"),
        ("--table-base", "1"),
        ("--global-base", "1024"),
        ("--page-size", "65536"),
        ("--error-limit", "1"),
        ("--threads", "1"),
        ("--thinlto-jobs", "1"),
        ("--lto-O", "1"),
        ("--lto-CGO", "1"),
        ("-O", "1"),
    ] {
        assert!(
            parse(&[option, value, "input.o"], false).is_ok(),
            "{option}"
        );
        for malformed in [
            format!("+{value}"),
            format!("-{value}"),
            format!(" {value}"),
            format!("{value} "),
            format!("\u{a0}{value}"),
            String::new(),
            format!("{value}junk"),
        ] {
            let negative_error_limit = option == "--error-limit" && malformed.starts_with('-');
            assert_eq!(
                parse(&[option, &malformed, "input.o"], false).is_ok(),
                negative_error_limit,
                "{option} {malformed:?}"
            );
            assert_eq!(
                parse(&[&format!("{option}={malformed}"), "input.o"], false).is_ok(),
                negative_error_limit,
                "{option}={malformed:?}"
            );
        }
    }
}
