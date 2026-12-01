#[test]
fn requested_layout_stands_for_the_options() {
    let incremental = |flags: &[&str], requested: Option<bool>, allowed: bool| {
        let args: Vec<_> = ["-o", "test.wasm"].into_iter().chain(flags.iter().copied()).chain(["a.o"]).collect();
        super::parse_with(&args, false, requested, allowed, None, None).unwrap().unwrap().0.incremental
    };
    for allowed in [true, false] {
        assert!(incremental(&["-O2"], Some(true), allowed));
        assert!(!incremental(&[], Some(false), allowed));
        assert!(!incremental(&["--no-incremental"], Some(true), allowed));
        assert!(incremental(&["--incremental"], Some(false), allowed));
    }
}
#[test]
fn objects_decide_when_nothing_else_does() {
    let incremental = |flags: &[&str], probe: super::DebugProbe| {
        let args: Vec<_> = ["-o", "test.wasm"].into_iter().chain(flags.iter().copied()).chain(["a.o"]).collect();
        super::parse_with(&args, false, None, true, Some(probe), None).unwrap().unwrap().0.incremental
    };
    let debug: super::DebugProbe = |_| Some(true);
    let release: super::DebugProbe = |_| Some(false);
    let unread: super::DebugProbe = |_| None;
    assert!(incremental(&[], debug));
    assert!(!incremental(&[], release));
    assert!(incremental(&[], unread));
    assert!(incremental(&["--incremental"], release));
    assert!(!incremental(&["-O2"], debug));
    let paths: super::DebugProbe = |paths| {
        assert_eq!(paths, [std::path::Path::new("b.o"), std::path::Path::new("a.o")]);
        Some(false)
    };
    assert!(!incremental(&["b.o"], paths));
}
