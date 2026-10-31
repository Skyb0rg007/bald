//! Repeated and conflicting options: which one wins, and where GNU ld and
//! ld.lld (or lld-link) read them differently.
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::PathBuf;

use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{BuildId, OutputKind, Unresolved};
use bald_args_types::Args;

fn parse_as<'arg>(program: &str, argv: &'arg [&'arg str]) -> anyhow::Result<Args<'arg>> {
    let parsed = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        argv.iter().copied(),
        Some(OsStr::new(program)),
    )?;
    match parsed {
        ControlFlow::Continue(args) => Ok(args),
        ControlFlow::Break(_) => anyhow::bail!("unexpected print request"),
    }
}

fn gnu<'arg>(argv: &'arg [&'arg str]) -> Args<'arg> {
    parse_as("ld", argv).unwrap()
}

fn lld<'arg>(argv: &'arg [&'arg str]) -> Args<'arg> {
    parse_as("ld.lld", argv).unwrap()
}

#[test]
fn lld_link_reads_only_the_last_stack_heap_and_subsystem() {
    let args = parse_as(
        "lld-link",
        &[
            "/stack:0x100000,0x2000",
            "/stack:0x300000",
            "/heap:0x100000,0x2000",
            "/heap:0x300000",
            "/subsystem:windows,6.2",
            "/subsystem:console",
            "a.obj",
        ],
    )
    .unwrap();
    assert_eq!(
        (args.pe.stack_reserve, args.pe.stack_commit),
        (0x300000, 0x1000)
    );
    assert_eq!(
        (args.pe.heap_reserve, args.pe.heap_commit),
        (0x300000, 0x1000)
    );
    assert_eq!(args.pe.subsystem.as_deref(), Some("console"));
    assert_eq!(args.pe.subsystem_version, (6, 0));
}

#[test]
fn the_last_section_start_for_a_section_wins() {
    let args = gnu(&[
        "-Ttext=0x600000",
        "--section-start=.text=0x500000",
        "-Tdata",
        "0x1000",
        "--section-start",
        ".data=0x2000",
        "-Tbss=0x3000",
        "-Tbss=0x4000",
        "a.o",
    ]);
    assert_eq!(
        args.elf.layout.section_start,
        [
            (".text".to_string(), 0x500000),
            (".data".to_string(), 0x2000),
            (".bss".to_string(), 0x4000)
        ]
    );
}

#[test]
fn no_undefined_and_unresolved_symbols_take_the_later_one() {
    for parse in [gnu, lld] {
        let args = parse(&["--unresolved-symbols=ignore-all", "--no-undefined", "a.o"]);
        assert!(args.elf.linking.no_undefined);
        assert_eq!(args.elf.linking.unresolved, Unresolved::IgnoreInSharedLibs);
        let args = parse(&[
            "--unresolved-symbols=ignore-in-object-files",
            "-z",
            "defs",
            "a.o",
        ]);
        assert!(args.elf.linking.no_undefined);
        assert_eq!(args.elf.linking.unresolved, Unresolved::ReportAll);
        let args = parse(&["--no-undefined", "--unresolved-symbols=ignore-all", "a.o"]);
        assert!(!args.elf.linking.no_undefined);
        assert_eq!(args.elf.linking.unresolved, Unresolved::IgnoreAll);
        let args = parse(&[
            "-z",
            "defs",
            "--unresolved-symbols=ignore-in-shared-libs",
            "a.o",
        ]);
        assert!(args.elf.linking.no_undefined);
    }
}

#[test]
fn lld_ignores_strip_options_in_a_relocatable_link() {
    let args = lld(&["-r", "-s", "a.o"]);
    assert!(!args.common.strip_all);
    let args = lld(&["-r", "-S", "a.o"]);
    assert!(!args.common.strip_debug);
    assert!(gnu(&["-r", "-s", "a.o"]).common.strip_all);
    assert!(lld(&["-s", "a.o"]).common.strip_all);
}

#[test]
fn gnu_keeps_only_the_last_filter() {
    let argv = ["-F", "a.so", "--filter=b.so", "-Fc.so", "a.o"];
    assert_eq!(gnu(&argv).elf.dynamic.filter, ["c.so"]);
    assert_eq!(
        lld(&["-F", "a.so", "--filter=b.so", "-F", "c.so", "a.o"])
            .elf
            .dynamic
            .filter,
        ["a.so", "b.so", "c.so"]
    );
}

#[test]
fn bare_build_id_is_sha1_for_both_drivers() {
    assert_eq!(
        lld(&["--build-id", "a.o"]).elf.layout.build_id,
        Some(BuildId::Hash(20))
    );
    assert_eq!(
        gnu(&["--build-id", "a.o"]).elf.layout.build_id,
        Some(BuildId::Hash(20))
    );
}

#[test]
fn lld_r_names_an_rpath_even_for_an_existing_file() {
    for argv in [&["-R", "Cargo.toml", "a.o"][..], &["-RCargo.toml", "a.o"]] {
        let args = lld(argv);
        assert_eq!(args.common.rpath, ["Cargo.toml"]);
        assert!(args.elf.linking.just_symbols.is_empty());
        let args = gnu(argv);
        assert!(args.common.rpath.is_empty());
        assert_eq!(args.elf.linking.just_symbols, ["Cargo.toml"]);
    }
}

#[test]
fn lld_defaults_to_no_undefined_version() {
    assert!(lld(&["a.o"]).elf.dynamic.no_undefined_version);
    assert!(
        !lld(&["--undefined-version", "a.o"])
            .elf
            .dynamic
            .no_undefined_version
    );
    assert!(!gnu(&["a.o"]).elf.dynamic.no_undefined_version);
}

#[test]
fn gnu_y_appends_the_last_default_search_path_after_every_l() {
    let args = gnu(&["-La", "-Y", "/old", "-Y", "P,/x:/y", "-Lb", "a.o"]);
    let dirs: Vec<PathBuf> = ["a", "b", "/x", "/y"].map(PathBuf::from).into();
    assert_eq!(args.common.lib_dirs, dirs);
}

#[test]
fn gnu_takes_a_joined_auxiliary_name() {
    assert_eq!(
        gnu(&["-flibaux.so", "a.o"]).elf.dynamic.auxiliary,
        ["libaux.so"]
    );
    assert!(parse_as("ld.lld", &["-flibaux.so", "a.o"]).is_err());
}

#[test]
fn lld_keeps_shared_beside_no_pie_and_refuses_it_with_pie() {
    for argv in [
        &["-shared", "-no-pie", "a.o"][..],
        &["-no-pie", "-shared", "a.o"],
        &["-Bshareable", "-no-pie", "a.o"],
        &["-shared", "-pie", "-no-pie", "a.o"],
    ] {
        assert_eq!(lld(argv).elf.output_kind, OutputKind::Shared, "{argv:?}");
    }
    for argv in [
        &["-shared", "-pie", "a.o"][..],
        &["-pie", "-shared", "a.o"],
        &["-shared", "-no-pie", "-pie", "a.o"],
    ] {
        let error = parse_as("ld.lld", argv).err().expect("refused");
        assert!(format!("{error:#}").contains("-shared and -pie may not be used together"));
    }
    // GNU ld takes the last of them.
    assert_eq!(
        gnu(&["-shared", "-no-pie", "a.o"]).elf.output_kind,
        OutputKind::Executable
    );
    assert_eq!(
        gnu(&["-shared", "-pie", "a.o"]).elf.output_kind,
        OutputKind::Pie
    );
    assert_eq!(
        gnu(&["-pie", "-shared", "a.o"]).elf.output_kind,
        OutputKind::Shared
    );
}

#[test]
fn gnu_plugin_options_stay_with_the_plugin_they_follow() {
    let args = parse_as(
        "ld",
        &[
            "-plugin",
            "gcc.so",
            "-plugin-opt=first",
            "-plugin",
            "llvm.so",
            "--plugin-opt",
            "second",
            "a.o",
        ],
    )
    .unwrap();
    assert_eq!(
        args.elf.linking.plugins,
        [("gcc.so".to_string(), vec!["first".to_string()])]
    );
    assert_eq!(args.elf.linking.plugin.as_deref(), Some("llvm.so"));
    assert_eq!(args.elf.linking.plugin_opts, ["second"]);
}

#[test]
fn lld_ignores_collect2_plugin_routing_but_keeps_llvm_options() {
    let args = parse_as(
        "ld.lld",
        &[
            "-plugin",
            "gcc.so",
            "-plugin-opt=/gcc/lto-wrapper",
            "-plugin-opt=-fresolution=x",
            "-plugin-opt=-pass-through=-lgcc",
            "-plugin-opt=O2",
            "a.o",
        ],
    )
    .unwrap();
    assert!(args.elf.linking.plugins.is_empty());
    assert!(args.elf.linking.plugin.is_none());
    assert_eq!(args.elf.linking.plugin_opts, ["O2"]);
}

#[test]
fn gnu_no_pie_selects_executable_but_retains_relocatable_conflicts() {
    assert_eq!(
        gnu(&["-r", "-no-pie", "a.o"]).elf.output_kind,
        OutputKind::Executable
    );
    assert_eq!(
        gnu(&["-no-pie", "-r", "a.o"]).elf.output_kind,
        OutputKind::Relocatable
    );
    for argv in [
        &["-r", "-no-pie", "-pie", "a.o"][..],
        &["-r", "-shared", "a.o"],
        &["-shared", "-r", "-no-pie", "a.o"],
        &["-pie", "-r", "-no-pie", "a.o"],
    ] {
        assert!(parse_as("ld", argv).is_err(), "{argv:?}");
    }
}

#[test]
fn remaps_prefer_last_exact_before_globs_and_keep_backslashes_literal() {
    for rules in [
        vec!["--remap-inputs=x.o=a.o", "--remap-inputs=x.o=b.o"],
        vec!["--remap-inputs=x.*=a.o", "--remap-inputs=x.o=b.o"],
    ] {
        let mut argv = rules;
        argv.push("x.o");
        let args = lld(&argv);
        let remap = args.elf.optimization.input_remap().unwrap();
        assert_eq!(
            remap(std::path::Path::new("x.o"), usize::MAX),
            Some(PathBuf::from("b.o"))
        );
    }
    for rule in [r"--remap-inputs=\x.o=a.o", r"--remap-inputs=x\.o=a.o"] {
        let argv = [rule, "x.o"];
        let args = lld(&argv);
        assert_eq!(
            args.elf.optimization.input_remap().unwrap()(std::path::Path::new("x.o"), usize::MAX),
            None
        );
    }
}
