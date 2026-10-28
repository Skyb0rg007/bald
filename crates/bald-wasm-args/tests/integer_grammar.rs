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
        let joined_only = matches!(
            option,
            "--initial-memory"
                | "--max-memory"
                | "--initial-heap"
                | "--table-base"
                | "--page-size"
                | "--thinlto-jobs"
        );
        assert_eq!(
            parse(&["-o", "test.wasm", option, value, "input.o"], false).is_ok(),
            !joined_only,
            "{option}"
        );
        assert!(
            parse(
                &["-o", "test.wasm", &format!("{option}={value}"), "input.o"],
                false
            )
            .is_ok()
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
            let negative_error_limit =
                matches!(option, "--error-limit" | "-O") && malformed.starts_with('-');
            assert_eq!(
                parse(&["-o", "test.wasm", option, &malformed, "input.o"], false).is_ok(),
                negative_error_limit,
                "{option} {malformed:?}"
            );
            assert_eq!(
                parse(
                    &[
                        "-o",
                        "test.wasm",
                        &format!("{option}={malformed}"),
                        "input.o"
                    ],
                    false
                )
                .is_ok(),
                negative_error_limit,
                "{option}={malformed:?}"
            );
        }
    }
}
