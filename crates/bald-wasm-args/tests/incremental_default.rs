use bald_wasm_args::parse;

#[test]
fn incremental_is_the_default_except_for_release_like_links() {
    let incremental = |flags: &[&str]| {
        let args: Vec<_> = ["-o", "test.wasm"].into_iter().chain(flags.iter().copied()).chain(["a.o"]).collect();
        parse(&args, false).unwrap().unwrap().0.incremental
    };
    assert!(incremental(&[]));
    assert!(incremental(&["-O0"]));
    assert!(incremental(&["-O1"]));
    assert!(incremental(&["--strip-debug"]));
    assert!(!incremental(&["-O2"]));
    assert!(!incremental(&["--strip-all"]));
    assert!(incremental(&["-O3", "--incremental"]));
    assert!(incremental(&["--lto-O0"]));
    assert!(!incremental(&["--lto-O2"]));
    assert!(!incremental(&["--no-incremental"]));
}
