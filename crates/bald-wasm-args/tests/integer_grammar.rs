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
            "--initial-memory" | "--max-memory" | "--initial-heap" | "--table-base" | "--page-size" | "--thinlto-jobs"
        );
        assert_eq!(parse(&["-o", "test.wasm", option, value, "input.o"], false).is_ok(), !joined_only, "{option}");
        assert!(parse(&["-o", "test.wasm", &format!("{option}={value}"), "input.o"], false).is_ok());
        for malformed in [
            format!("+{value}"),
            format!("-{value}"),
            format!(" {value}"),
            format!("{value} "),
            format!("\u{a0}{value}"),
            String::new(),
            format!("{value}junk"),
        ] {
            let negative_error_limit = matches!(option, "--error-limit" | "-O") && malformed.starts_with('-');
            assert_eq!(
                parse(&["-o", "test.wasm", option, &malformed, "input.o"], false).is_ok(),
                negative_error_limit,
                "{option} {malformed:?}"
            );
            assert_eq!(
                parse(&["-o", "test.wasm", &format!("{option}={malformed}"), "input.o"], false).is_ok(),
                negative_error_limit,
                "{option}={malformed:?}"
            );
        }
    }
}

#[test]
fn wasm_thread_count_has_the_native_bound() {
    let max = bald_env::MAX_THREADS;
    assert!(parse(&["-o", "test.wasm", &format!("--threads={max}"), "input.o"], false).is_ok());
    let Err(error) = parse(&["-o", "test.wasm", &format!("--threads={}", max + 1), "input.o"], false) else {
        panic!("--threads={} accepted", max + 1);
    };
    assert!(error.to_string().contains(&format!("expected a count in 1..={max}")), "{error}");
}
