use bald_args::parse;
use bald_args_types::Args;
use std::ops::ControlFlow;

fn parsed<'a>(argv: &[&'a str]) -> Args<'a> {
    match parse(argv.iter().copied()).unwrap() {
        ControlFlow::Continue(args) => args,
        ControlFlow::Break(_) => panic!("unexpected print request"),
    }
}

#[test]
fn single_dash_elf_options_reach_the_same_handlers() {
    for prefix in ["-", "--"] {
        let fix = format!("{prefix}fix-cortex-a53-843419=adrp");
        let save = format!("{prefix}save-temps");
        let disable = format!("{prefix}disable-verify");
        let args = parsed(&[&fix, &save, &disable, "a.o"]);
        assert!(args.elf.optimization.fix_cortex_a53_843419);
        assert!(!args.elf.optimization.fix_cortex_a53_843419_adr);
        assert!(args.elf.diagnostics.save_temps);
        assert!(
            args.elf
                .linking
                .plugin_opts
                .iter()
                .any(|s| s == "disable-verify")
        );
        let unsupported = format!("{prefix}split-stack-adjust-size=4096");
        let error = parse([unsupported.as_str(), "a.o"].into_iter())
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("does not implement split stacks"), "{error}");
    }
}

#[test]
fn save_temps_keeps_macho_lto_diagnostic() {
    for argv in [
        ["-arch", "arm64", "-save-temps", "a.o"],
        ["-save-temps", "-arch", "arm64", "a.o"],
    ] {
        let error = parse(argv.into_iter()).err().unwrap().to_string();
        assert!(
            error.contains("Mach-O LTO keeps no intermediate files"),
            "{error}"
        );
    }
}

#[test]
fn graph_files_and_native_def_paths_accept_each_option_spelling() {
    let root = std::env::temp_dir().join(format!("bald-lit-options-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let graph = root.join("graph.txt");
    std::fs::write(&graph, "a b 42\n").unwrap();
    for prefix in ["-", "--"] {
        let flag = format!("{prefix}call-graph-ordering-file={}", graph.display());
        assert_eq!(
            parsed(&[&flag, "a.o"])
                .elf
                .optimization
                .call_graph_order
                .len(),
            1
        );
    }
    let definition = root.join("exports.def");
    std::fs::write(&definition, "EXPORTS\nfoo\n").unwrap();
    for prefix in ["-", "/"] {
        let flag = format!("{prefix}def:{}", definition.display());
        let outcome = bald_args::parse_with_diagnostics_and_program(
            &bald_args_diagnostics::Diagnostics::default(),
            [flag.as_str(), "a.obj"].into_iter(),
            Some(std::ffi::OsStr::new("lld-link")),
        )
        .unwrap();
        let ControlFlow::Continue(args) = outcome else {
            panic!("print request")
        };
        assert!(args.pe.definitions.contains(&definition));
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn lld_two_dash_only_names_keep_short_joined_interpretations() {
    for program in ["ld.lld", "ld.lld-23", "ld.lld.exe"] {
        let argv = [
            "-output=a.out",
            "-library-path=/tmp",
            "-library=foo",
            "-lto-partitions=2",
            "a.o",
        ];
        let outcome = bald_args::parse_with_diagnostics_and_program(
            &bald_args_diagnostics::Diagnostics::default(),
            argv.into_iter(),
            Some(std::ffi::OsStr::new(program)),
        )
        .unwrap();
        let ControlFlow::Continue(args) = outcome else {
            panic!("print request")
        };
        assert_eq!(args.common.output, std::path::Path::new("utput=a.out"));
        assert!(args.common.inputs.iter().any(
            |input| matches!(&input.kind, bald_args_common::InputKind::Lib(name) if name == "foo")
        ));
        assert!(args.elf.linking.plugin_opts.is_empty());
        assert!(args.common.inputs.iter().any(|input|
            matches!(&input.kind, bald_args_common::InputKind::Lib(name) if name == "to-partitions=2")));
    }
}

#[test]
fn gcc_plugin_options_keep_their_single_dash_parser_form() {
    for prefix in ["-", "--"] {
        let option = format!("{prefix}plugin-opt=/path/to/lto-wrapper");
        let args = parsed(&[&option, "a.o"]);
        assert_eq!(args.elf.linking.plugin_opts, ["/path/to/lto-wrapper"]);
    }
}

#[test]
fn start_stop_gc_uses_driver_default_and_last_explicit_option() {
    for program in ["ld", "ld.lld"] {
        for (flags, expected) in [
            (vec![], program == "ld.lld"),
            (vec!["-z", "start-stop-gc"], true),
            (vec!["-z", "nostart-stop-gc"], false),
            (vec!["-z", "start-stop-gc", "-z", "nostart-stop-gc"], false),
        ] {
            let outcome = bald_args::parse_with_diagnostics_and_program(
                &bald_args_diagnostics::Diagnostics::default(),
                flags.iter().copied().chain(["a.o"]),
                Some(std::ffi::OsStr::new(program)),
            )
            .unwrap();
            let ControlFlow::Continue(args) = outcome else {
                panic!("print request")
            };
            assert_eq!(args.elf.linking.z_flags.symbols.start_stop_gc, expected);
        }
    }
}
