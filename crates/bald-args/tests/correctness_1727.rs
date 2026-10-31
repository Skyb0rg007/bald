use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;

#[test]
fn gnu_joined_compat_options() {
    for flags in [vec!["-G8"], vec!["-Y/usr/lib"]] {
        let mut argv = flags;
        argv.push("a.o");
        let _ = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            argv.into_iter(),
            Some(OsStr::new("ld")),
        )
        .unwrap();
    }
}
