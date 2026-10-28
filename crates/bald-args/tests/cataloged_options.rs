use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::{OutputKind, Unresolved};
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::PathBuf;

fn parse<'a>(program: &str, options: &[&'a str]) -> Args<'a> {
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        options.iter().copied().chain(["input.o"]),
        Some(OsStr::new(program)),
    )
    .unwrap() else {
        panic!("unexpected print request");
    };
    args
}

#[test]
fn x8_4_pe_optional_values_belong_to_the_last_option() {
    let args = parse(
        "lld-link",
        &[
            "/stack:0x200000,0x2000",
            "/stack:0x300000",
            "/heap:0x400000,0x3000",
            "/heap:0x500000",
            "/subsystem:console,10.2",
            "/subsystem:windows",
        ],
    );
    assert_eq!(
        (args.pe.stack_reserve, args.pe.stack_commit),
        (0x300000, 0x1000)
    );
    assert_eq!(
        (args.pe.heap_reserve, args.pe.heap_commit),
        (0x500000, 0x1000)
    );
    assert_eq!(args.pe.subsystem.as_deref(), Some("windows"));
    assert_eq!(args.pe.subsystem_version, (6, 0));
    let args = parse("lld-link", &["/stack:0x300000", "/stack:0x200000,0x2000"]);
    assert_eq!(
        (args.pe.stack_reserve, args.pe.stack_commit),
        (0x200000, 0x2000)
    );
}

#[test]
fn x8_6_section_addresses_use_the_last_spelling() {
    for program in ["bald", "ld.lld"] {
        let args = parse(
            program,
            &[
                "--section-start=.text=0x10000",
                "-Ttext",
                "0x20000",
                "-Ttext=0x30000",
                "--section-start",
                ".text=0x40000",
                "-Tdata=0x50000",
                "--section-start=.data=0x60000",
                "-Tbss",
                "0x70000",
                "-Tbss=0x80000",
            ],
        );
        assert_eq!(
            args.elf.layout.section_start,
            [
                (
                    ".text".into(),
                    if program == "ld.lld" {
                        0x30000
                    } else {
                        0x40000
                    }
                ),
                (
                    ".data".into(),
                    if program == "ld.lld" {
                        0x50000
                    } else {
                        0x60000
                    }
                ),
                (".bss".into(), 0x80000),
            ]
        );
    }
}

#[test]
fn x8_7_no_undefined_overrides_an_earlier_ignore_policy() {
    for program in ["bald", "ld.lld"] {
        for strict in [vec!["--no-undefined"], vec!["-z", "defs"], vec!["-zdefs"]] {
            let mut options = vec!["-shared", "--unresolved-symbols=ignore-all"];
            options.extend_from_slice(&strict);
            let args = parse(program, &options);
            assert!(args.elf.linking.no_undefined);
            assert_eq!(args.elf.linking.unresolved, Unresolved::IgnoreInSharedLibs);
            let mut options = vec!["-shared"];
            options.extend_from_slice(&strict);
            options.push("--unresolved-symbols=ignore-all");
            assert_eq!(
                parse(program, &options).elf.linking.unresolved,
                Unresolved::IgnoreAll
            );
        }
    }
}

#[test]
fn x8_9_gnu_filters_replace_while_lld_filters_accumulate() {
    let options = [
        "-Ffirst.so",
        "--filter",
        "second.so",
        "-F",
        "third.so",
        "--filter=last.so",
    ];
    assert_eq!(parse("bald", &options).elf.dynamic.filter, ["last.so"]);
    assert_eq!(
        parse(
            "ld.lld",
            &[
                "-F",
                "first.so",
                "--filter",
                "second.so",
                "-F",
                "third.so",
                "--filter=last.so"
            ]
        )
        .elf
        .dynamic
        .filter,
        ["first.so", "second.so", "third.so", "last.so"]
    );
}

#[test]
fn x8_11_lld_r_is_always_an_rpath_even_for_existing_files() {
    let path = std::env::current_exe().unwrap();
    let path = path.to_str().unwrap();
    let joined = format!("-R{path}");
    for options in [vec!["-R", path], vec![joined.as_str()]] {
        let args = parse("ld.lld", &options);
        assert_eq!(args.common.rpath, [path]);
        assert!(args.elf.linking.just_symbols.is_empty());
        let args = parse("bald", &options);
        assert_eq!(args.elf.linking.just_symbols, [path]);
        assert!(args.common.rpath.is_empty());
    }
}

#[test]
fn x8_12_lld_requires_versioned_symbols_unless_overridden() {
    assert!(parse("ld.lld", &[]).elf.dynamic.no_undefined_version);
    assert!(!parse("bald", &[]).elf.dynamic.no_undefined_version);
    for program in ["bald", "ld.lld"] {
        assert!(
            !parse(program, &["--no-undefined-version", "--undefined-version"])
                .elf
                .dynamic
                .no_undefined_version
        );
        assert!(
            parse(program, &["--undefined-version", "--no-undefined-version"])
                .elf
                .dynamic
                .no_undefined_version
        );
    }
}

#[test]
fn x8_14_y_adds_colon_separated_search_directories() {
    let args = parse("bald", &["-Lbefore", "-Y", "first:second", "-Lafter"]);
    assert_eq!(
        args.common.lib_dirs,
        ["before", "after", "first", "second"].map(PathBuf::from)
    );
}

#[test]
fn x8_16_joined_auxiliary_is_a_loader_name() {
    let args = parse(
        "bald",
        &["-ffirst.so", "--auxiliary=second.so", "-f", "third.so"],
    );
    assert_eq!(
        args.elf.dynamic.auxiliary,
        ["first.so", "second.so", "third.so"]
    );
}

#[test]
fn x19_2_lld_warning_defaults_allow_explicit_overrides() {
    let args = parse("ld.lld", &[]);
    assert!(args.elf.diagnostics.warn_execstack);
    assert!(!args.elf.diagnostics.warn_rwx_segments);
    let args = parse("ld.lld", &["--warn-execstack"]);
    assert!(args.elf.diagnostics.warn_execstack);
    assert!(
        parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["--warn-rwx-segments", "input.o"].into_iter(),
            Some(OsStr::new("ld.lld"))
        )
        .is_err()
    );
    let args = parse("bald", &[]);
    assert!(args.elf.diagnostics.warn_execstack);
    assert!(args.elf.diagnostics.warn_rwx_segments);
}

#[test]
fn x19_4_lld_shared_and_pie_are_independent_options() {
    for options in [
        vec!["-shared", "-no-pie"],
        vec!["-no-pie", "-shared"],
        vec!["-shared", "-pie", "-no-pie"],
        vec!["-pie", "-no-pie", "-shared"],
    ] {
        assert_eq!(
            parse("ld.lld", &options).elf.output_kind,
            OutputKind::Shared
        );
    }
    assert_eq!(
        parse("bald", &["-shared", "-no-pie"]).elf.output_kind,
        OutputKind::Executable
    );
    for options in [vec!["-shared", "-pie"], vec!["-pie", "-shared"]] {
        assert!(
            parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                options.iter().copied().chain(["input.o"]),
                Some(OsStr::new("ld.lld"))
            )
            .is_err()
        );
    }
}

#[test]
fn x8_13_lld_explicit_export_survives_exclusion_in_both_orders() {
    for options in [
        ["--export-all-symbols", "--exclude-all-symbols"],
        ["--exclude-all-symbols", "--export-all-symbols"],
    ] {
        let args = parse("ld.lld", &[&["-m", "i386pep"][..], &options[..]].concat());
        assert!(args.pe.export_all_symbols && args.pe.exclude_all_symbols);
    }
}

#[test]
fn y4_2_branch_to_branch_follows_the_o_level_only_as_ld_lld() {
    let b2b = |program, options: &[&str]| parse(program, options).elf.optimization.branch_to_branch;
    assert!(!b2b("ld.lld", &[]));
    assert!(!b2b("ld.lld", &["-O1"]));
    assert!(b2b("ld.lld", &["-O2"]));
    assert!(b2b("ld.lld", &["-O", "3"]));
    assert!(!b2b("ld.lld", &["-O2", "--no-branch-to-branch"]));
    assert!(b2b("ld.lld", &["--branch-to-branch", "-O0"]));
    // The last level wins whichever spelling each one uses.
    assert!(!b2b("ld.lld", &["-O", "2", "-O0"]));
    assert!(b2b("ld.lld", &["-O0", "-O", "2"]));
    assert!(!b2b("ld.lld", &["-O", "3", "-O10", "-O1"]));
    assert!(!b2b("bald", &["-O2"]));
}

#[test]
fn f131_gnu_no_pie_exits_relocatable_mode_but_does_not_erase_conflicts() {
    assert_eq!(
        parse("ld", &["-r", "-no-pie"]).elf.output_kind,
        OutputKind::Executable
    );
    assert_eq!(
        parse("ld", &["-r", "-no-pie", "-shared"]).elf.output_kind,
        OutputKind::Shared
    );
    assert_eq!(
        parse("ld.lld", &["-r", "-no-pie"]).elf.output_kind,
        OutputKind::Relocatable
    );
    for options in [
        ["-shared", "-r", "-no-pie"],
        ["-r", "-shared", "-no-pie"],
        ["-pie", "-r", "-no-pie"],
        ["-r", "-pie", "-no-pie"],
    ] {
        assert!(
            parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                options.into_iter().chain(["input.o"]),
                Some(OsStr::new("ld")),
            )
            .is_err()
        );
    }
}
