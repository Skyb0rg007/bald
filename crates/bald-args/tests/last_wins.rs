use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::PathBuf;

use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{BuildId, OutputKind, UndefAction, Unresolved};
use bald_args_types::Args;

fn parse_as<'arg>(program: &str, argv: &'arg [&'arg str]) -> anyhow::Result<Args<'arg>> {
    let parsed =
        parse_with_diagnostics_and_program(&Diagnostics::default(), argv.iter().copied(), Some(OsStr::new(program)))?;
    match parsed {
        ControlFlow::Continue(args) => Ok(args),
        ControlFlow::Break(_) => anyhow::bail!("unexpected print request"),
    }
}

fn gnu<'arg>(argv: &'arg [&'arg str]) -> Args<'arg> {
    parse_as("ld.bfd", argv).unwrap()
}

fn lld<'arg>(argv: &'arg [&'arg str]) -> Args<'arg> {
    parse_as("ld.lld", argv).unwrap()
}

#[test]
fn no_undefined_and_unresolved_symbols_take_the_later_one() {
    for parse in [gnu, lld] {
        let args = parse(&["--unresolved-symbols=ignore-all", "--no-undefined", "a.o"]);
        assert!(args.elf.linking.no_undefined);
        assert_eq!(args.elf.linking.unresolved, Unresolved::IgnoreInSharedLibs);
        let args = parse(&["--unresolved-symbols=ignore-in-object-files", "-z", "defs", "a.o"]);
        assert!(args.elf.linking.no_undefined);
        assert_eq!(args.elf.linking.unresolved, Unresolved::ReportAll);
        let args = parse(&["--no-undefined", "--unresolved-symbols=ignore-all", "a.o"]);
        assert!(!args.elf.linking.no_undefined);
        assert_eq!(args.elf.linking.unresolved, Unresolved::IgnoreAll);
        let args = parse(&["-z", "defs", "--unresolved-symbols=ignore-in-shared-libs", "a.o"]);
        assert!(args.elf.linking.no_undefined);
    }
}

#[test]
fn lld_muldefs_survives_disabling_the_long_option() {
    assert!(lld(&["-z", "muldefs", "--no-allow-multiple-definition", "a.o"]).common.allow_multiple_def);
    assert!(lld(&["--no-allow-multiple-definition", "-zmuldefs", "a.o"]).common.allow_multiple_def);
    assert!(!lld(&["--allow-multiple-definition", "--no-allow-multiple-definition", "a.o"]).common.allow_multiple_def);
}

#[test]
fn lld_copyreloc_can_reenable_copy_relocations() {
    assert!(lld(&["-z", "nocopyreloc", "a.o"]).elf.linking.z_flags.no_copy_reloc);
    assert!(!lld(&["-z", "nocopyreloc", "-z", "copyreloc", "a.o"]).elf.linking.z_flags.no_copy_reloc);
}

#[test]
fn forced_output_keeps_the_drivers_unresolved_severity() {
    let args = gnu(&["--warn-unresolved-symbols", "--noinhibit-exec", "a.o"]);
    assert!(args.elf.linking.noinhibit_exec);
    assert_eq!(args.elf.linking.undef_action, UndefAction::Warn);
    let args = lld(&["--noinhibit-exec", "--error-unresolved-symbols", "a.o"]);
    assert_eq!(args.elf.linking.undef_action.diagnostic(true), UndefAction::Warn);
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
    assert_eq!(lld(&["-F", "a.so", "--filter=b.so", "-F", "c.so", "a.o"]).elf.dynamic.filter, ["a.so", "b.so", "c.so"]);
}

#[test]
fn bare_build_id_is_sha1_for_both_drivers() {
    assert_eq!(lld(&["--build-id", "a.o"]).elf.layout.build_id, Some(BuildId::Hash(20)));
    assert_eq!(gnu(&["--build-id", "a.o"]).elf.layout.build_id, Some(BuildId::Hash(20)));
}

#[test]
fn gnu_y_appends_the_last_default_search_path_after_every_l() {
    let args = gnu(&["-La", "-Y", "/old", "-Y", "P,/x:/y", "-Lb", "a.o"]);
    let dirs: Vec<PathBuf> = ["a", "b", "/x", "/y"].map(PathBuf::from).into();
    assert_eq!(args.common.lib_dirs, dirs);
}

#[test]
fn gnu_takes_a_joined_auxiliary_name() {
    assert_eq!(gnu(&["-flibaux.so", "a.o"]).elf.dynamic.auxiliary, ["libaux.so"]);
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
    for argv in [&["-shared", "-pie", "a.o"][..], &["-pie", "-shared", "a.o"], &["-shared", "-no-pie", "-pie", "a.o"]] {
        let error = parse_as("ld.lld", argv).err().expect("refused");
        assert!(format!("{error:#}").contains("-shared and -pie may not be used together"));
    }
    // GNU ld takes the last of them.
    assert_eq!(gnu(&["-shared", "-no-pie", "a.o"]).elf.output_kind, OutputKind::Executable);
    assert_eq!(gnu(&["-shared", "-pie", "a.o"]).elf.output_kind, OutputKind::Pie);
    assert_eq!(gnu(&["-pie", "-shared", "a.o"]).elf.output_kind, OutputKind::Shared);
}

#[test]
fn gnu_plugin_options_stay_with_the_plugin_they_follow() {
    let args = parse_as(
        "ld.bfd",
        &["-plugin", "gcc.so", "-plugin-opt=first", "-plugin", "llvm.so", "--plugin-opt", "second", "a.o"],
    )
    .unwrap();
    assert_eq!(args.elf.linking.plugins, [("gcc.so".to_string(), vec!["first".to_string()])]);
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
fn gnu_no_pie_replaces_relocatable_like_any_other_output_type() {
    // GNU ld keeps one output type: -no-pie replaces -r, so a later -pie
    // only replaces a position-dependent executable.
    let args = gnu(&["-lr0", "-r", "-no-pie", "-lr1", "-Bdynamic", "-lr2"]);
    assert_eq!(args.elf.output_kind, OutputKind::Executable);
    assert_eq!(args.common.inputs.iter().map(|i| i.link_static).collect::<Vec<_>>(), [false, true, false]);
    assert_eq!(gnu(&["-no-pie", "-r", "a.o"]).elf.output_kind, OutputKind::Relocatable);
    assert_eq!(gnu(&["-r", "-no-pie", "-pie", "a.o"]).elf.output_kind, OutputKind::Pie);
    for argv in [
        &["-r", "-pie", "a.o"][..],
        &["-r", "-no-pie", "-r", "-pie", "a.o"],
        &["-r", "-shared", "a.o"],
        &["-shared", "-r", "-no-pie", "a.o"],
        &["-pie", "-r", "-no-pie", "a.o"],
    ] {
        assert!(parse_as("ld.bfd", argv).is_err(), "{argv:?}");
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
        assert_eq!(remap(std::path::Path::new("x.o"), usize::MAX), Some(PathBuf::from("b.o")));
    }
    for rule in [r"--remap-inputs=\x.o=a.o", r"--remap-inputs=x\.o=a.o"] {
        let argv = [rule, "x.o"];
        let args = lld(&argv);
        assert_eq!(args.elf.optimization.input_remap().unwrap()(std::path::Path::new("x.o"), usize::MAX), None);
    }
}
