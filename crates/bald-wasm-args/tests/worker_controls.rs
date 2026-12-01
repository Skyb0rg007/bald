use bald_wasm_args::parse;

#[test]
fn no_threads_is_one_worker_and_the_last_worker_control_wins() {
    for (flags, expected) in [
        (vec!["--no-threads"], 1),
        (vec!["--threads=2", "--no-threads"], 1),
        (vec!["--no-threads", "--threads=2"], 2),
        (vec!["--threads=0x2", "--no-threads"], 1),
    ] {
        let args = [&["-o", "out.wasm", "a.o"], flags.as_slice()].concat();
        assert_eq!(parse(&args, false).unwrap().unwrap().0.threads, Some(expected), "{flags:?}");
    }
    assert!(parse(&["-o", "out.wasm", "a.o", "--no-threads=true"], false).is_err());
}

#[test]
fn the_no_threads_literal_remains_an_operand() {
    let (opts, _) = parse(&["-o", "--no-threads", "a.o", "--threads=2"], false).unwrap().unwrap();
    assert_eq!(opts.threads, Some(2));
    assert_eq!(opts.output.to_str(), Some("--no-threads"));
}
