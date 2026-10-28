use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn accepted(program: &str, options: &[&str]) -> bool {
    parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        options.iter().copied().chain(["input.o"]),
        Some(OsStr::new(program)),
    )
    .is_ok()
}
#[test]
fn gnu_equals_short_words_resolve_long_prefixes_before_short_fallback() {
    for flag in ["-o=out", "-e=f", "-u=g", "-h=x", "-f=x"] {
        assert!(!accepted("ld", &[flag]), "{flag}");
    }
    for flag in ["-b=sha1", "-L=x", "-l=x", "-ofoo=bar", "-eNTRy=f"] {
        assert!(accepted("ld", &[flag]), "{flag}");
    }
    for flag in ["-o=out", "-e=f", "-u=g", "-h=x"] {
        assert!(accepted("ld.lld", &[flag]), "{flag}");
    }
}
#[test]
fn gnu_required_definitions_are_not_rejected_as_foreign_options() {
    assert!(accepted("ld", &["--require-defined", "foo"]));
    assert!(accepted("ld", &["--require-defined=foo"]));
    assert!(!accepted("ld.lld", &["--require-defined=foo"]));
}
#[test]
fn lld_call_graph_defaults_preserve_explicit_algorithm_selection() {
    for (program, flags, expected) in [
        ("ld.lld", vec![], "Cdsort"),
        ("ld", vec![], "Hfsort"),
        ("ld.lld", vec!["--call-graph-profile-sort=hfsort"], "Hfsort"),
        ("ld.lld", vec!["--call-graph-profile-sort=cdsort"], "Cdsort"),
    ] {
        let parsed = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            flags.into_iter().chain(["input.o"]),
            Some(OsStr::new(program)),
        )
        .unwrap();
        let ControlFlow::Continue(args) = parsed else {
            panic!("unexpected printing")
        };
        assert_eq!(
            format!("{:?}", args.elf.optimization.call_graph_profile_sort),
            expected
        );
    }
}
