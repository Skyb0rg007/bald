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

#[test]
fn lld_plugin_aliases_select_linker_owned_artifacts_in_every_accepted_spelling() {
    for (name, expected) in [
        ("emit-asm", "bald-lld-emit-asm"),
        ("emit-llvm", "emit-llvm"),
        ("thinlto-emit-index-files", "bald-thinlto-emit-index-files"),
    ] {
        for options in [
            vec![format!("--plugin-opt={name}")],
            vec![format!("-plugin-opt={name}")],
            vec!["--plugin-opt".into(), name.into()],
            vec!["-plugin-opt".into(), name.into()],
        ] {
            let parsed = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                options.iter().map(String::as_str).chain(["input.o"]),
                Some(OsStr::new("ld.lld")),
            )
            .unwrap();
            let ControlFlow::Continue(args) = parsed else {
                panic!("unexpected printing")
            };
            assert_eq!(args.elf.linking.plugin_opts, [expected]);
        }
    }
    for option in ["--plugin-opt", "-plugin-opt"] {
        assert!(
            parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                [option].into_iter(),
                Some(OsStr::new("ld.lld"))
            )
            .is_err()
        );
    }
    let parsed = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        ["--plugin-opt=time-trace=trace.json", "input.o"].into_iter(),
        Some(OsStr::new("ld.lld")),
    )
    .unwrap();
    let ControlFlow::Continue(args) = parsed else {
        panic!("unexpected printing")
    };
    assert_eq!(
        args.common.time_trace.as_deref(),
        Some(std::path::Path::new("trace.json"))
    );
    assert!(args.elf.linking.plugin_opts.is_empty());
}

#[test]
fn gnu_remap_scope_distinguishes_repeated_occurrences_of_the_same_path() {
    for program in ["ld", "ld.lld"] {
        let parsed = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["a.o", "--remap-inputs=a.o=b.o", "a.o"].into_iter(),
            Some(OsStr::new(program)),
        )
        .unwrap();
        let ControlFlow::Continue(args) = parsed else {
            panic!("unexpected printing")
        };
        let remap = args.elf.optimization.input_remap().unwrap();
        assert_eq!(
            remap(std::path::Path::new("a.o"), 0),
            (program == "ld.lld").then(|| std::path::PathBuf::from("b.o"))
        );
        assert_eq!(
            remap(std::path::Path::new("a.o"), 1),
            Some(std::path::PathBuf::from("b.o"))
        );
        assert_eq!(remap(std::path::Path::new("other.o"), 1), None);
    }
}
