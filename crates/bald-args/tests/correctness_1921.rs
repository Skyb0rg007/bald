use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::Path;

#[test]
fn empty_pe_output_resets_explicit_output() {
    for (program, options, expected) in [
        ("lld-link", vec!["c.obj", "/entry:main", "/out:"], "c.exe"),
        (
            "lld-link",
            vec!["c.obj", "/dll", "/out:x.dll", "/out:"],
            "c.dll",
        ),
        ("lld-link", vec!["c.obj", "/out:", "/out:x.exe"], "x.exe"),
        ("ld.lld", vec!["-m", "i386pep", "c.obj", "-o", ""], "c.exe"),
        (
            "ld.lld",
            vec!["-m", "i386pep", "c.obj", "--output="],
            "c.exe",
        ),
    ] {
        let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            options.into_iter(),
            Some(OsStr::new(program)),
        )
        .unwrap() else {
            panic!("unexpected early exit")
        };
        assert_eq!(args.common.output, Path::new(expected), "{program}");
    }
}
