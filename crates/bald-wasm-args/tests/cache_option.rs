use bald_wasm_args::parse;

/// `--cache` takes what `BALD_CACHE` takes, joined or separate.
#[test]
fn cache_option_takes_zero_or_a_path() {
    let cache = |args: &[&str]| {
        let mut argv = vec!["-o", "test.wasm"];
        argv.extend_from_slice(args);
        argv.push("input.o");
        parse(&argv, false).map(|parsed| parsed.map(|(options, _)| options.cache))
    };
    assert_eq!(cache(&[]).unwrap(), Some(None));
    assert_eq!(cache(&["--cache=0"]).unwrap(), Some(Some("0".to_owned())));
    assert_eq!(cache(&["--cache", "dir/link.cache"]).unwrap(), Some(Some("dir/link.cache".to_owned())));
    for refused in ["on", "1", "OFF", ""] {
        let Err(error) = cache(&[&format!("--cache={refused}")]) else {
            panic!("--cache={refused:?} accepted");
        };
        assert!(error.to_string().contains("expected 0 or a path"), "{refused:?}: {error}");
    }
}
