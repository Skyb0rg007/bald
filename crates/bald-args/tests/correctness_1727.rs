use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::PathBuf;

#[test]
fn gnu_joined_y_sets_the_default_search_path() {
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        ["-Y/usr/lib", "a.o"].into_iter(),
        Some(OsStr::new("ld")),
    )
    .unwrap() else {
        panic!("unexpected print request");
    };
    assert_eq!(args.common.lib_dirs, [PathBuf::from("/usr/lib")]);
}
