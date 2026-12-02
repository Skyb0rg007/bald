use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn compatible_driver_help_uses_the_selected_format() {
    for (program, format, option) in [
        ("/tools/ld64.lld", "Mach-O", "-platform_version"),
        ("aarch64-apple-darwin-ld", "Mach-O", "-platform_version"),
        ("/tools/lld-link", "PE/COFF", "/machine:"),
        ("LiNk.ExE", "PE/COFF", "/machine:"),
        ("bald-macho", "Mach-O", "-platform_version"),
        ("bald-pe", "PE/COFF", "/machine:"),
    ] {
        for flag in ["--help", "--help-all", "--help-hidden"] {
            let parsed = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                [flag].into_iter(),
                Some(OsStr::new(program)),
            )
            .unwrap();
            let ControlFlow::Break(help) = parsed else { panic!("{program} {flag} did not return help") };
            assert!(help.lines().next().unwrap().contains(format), "{program}: {help}");
            assert!(help.contains(option), "{program}: {help}");
            assert!(!help.contains("elf64-x86-64"), "{program}: {help}");
            assert!(!help.contains("/?machine:"), "{program}: duplicate COFF spellings");
            assert!(help.contains("--cache=0|<path>"), "{program}: missing cache controls");
        }
    }
    for program in ["ld.lld", "ld64.lld", "lld-link"] {
        let ControlFlow::Break(version) = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["--version"].into_iter(),
            Some(OsStr::new(program)),
        )
        .unwrap() else {
            panic!("{program} did not return a version")
        };
        assert!(version.contains("LLD"), "{program}: {version}");
    }
}

#[test]
fn mingw_help_uses_the_selected_grammar_and_format() {
    for (program, flags) in [
        ("bald", &["-m", "i386pep"][..]),
        ("bald-pe", &["-m", "i386pe"][..]),
        ("ld", &["-m", "i386pep"][..]),
        ("ld.lld", &["-m", "arm64pe"][..]),
        ("x86_64-w64-mingw32-ld", &[][..]),
    ] {
        for flag in ["--help", "--help-all", "--help-hidden"] {
            for arguments in [[flags, &[flag]].concat(), [&[flag], flags].concat()] {
                let ControlFlow::Break(help) = parse_with_diagnostics_and_program(
                    &Diagnostics::default(),
                    arguments.into_iter(),
                    Some(OsStr::new(program)),
                )
                .unwrap() else {
                    panic!("{program} {flag} did not return help")
                };
                assert!(help.lines().next().unwrap().contains("GNU-style PE/COFF"), "{program}: {help}");
                assert!(help.contains("--out-implib="), "{program}: {help}");
                for foreign in ["DT_RUNPATH", "elf64-x86-64", "/machine:", "lib<name>.so"] {
                    assert!(!help.contains(foreign), "{program}: {foreign} in MinGW help");
                }
            }
        }
    }
}

#[test]
fn conventional_ld_help_uses_the_darwin_driver_selected_by_options() {
    for flags in [["-arch", "x86_64", "--help"], ["--help", "-arch", "x86_64"]] {
        let ControlFlow::Break(help) =
            parse_with_diagnostics_and_program(&Diagnostics::default(), flags.into_iter(), Some(OsStr::new("ld")))
                .unwrap()
        else {
            panic!("ld did not return help")
        };
        assert!(help.contains("Mach-O") && help.contains("-platform_version"), "{help}");
        assert!(!help.contains("elf64-x86-64"), "{help}");
    }
}

#[test]
fn macho_output_switches_replace_the_kind_but_reject_conflicting_pie_controls() {
    for program in ["bald", "ld", "ld64.lld"] {
        let parse = |flags: &[&'static str]| {
            parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                flags.iter().copied().chain(["-arch", "x86_64", "a.o"]),
                Some(OsStr::new(program)),
            )
        };
        let ControlFlow::Continue(executable) = parse(&["-r", "-execute"]).unwrap() else {
            panic!("unexpected print request");
        };
        assert!(!executable.common.relocatable && !executable.common.shared, "{program}");
        let ControlFlow::Continue(object) = parse(&["-bundle", "-r"]).unwrap() else {
            panic!("unexpected print request");
        };
        assert!(object.common.relocatable && !object.common.shared && !object.macho.bundle, "{program}");
        for flags in [["-pie", "-no_pie"], ["-no_pie", "-pie"]] {
            let error = parse(&flags).err().expect("contradictory PIE options should fail");
            assert!(error.to_string().contains("-pie and -no_pie"), "{program}: {error}");
        }
    }
}

#[test]
fn retained_program_name_selects_mingw_defaults() {
    let diagnostics = Diagnostics::default();
    let argv = ["-base-file", "a.base", "a.o"];
    let parsed = parse_with_diagnostics_and_program(
        &diagnostics,
        argv.into_iter(),
        Some(OsStr::new("/tools/x86_64-w64-mingw32-ld")),
    )
    .unwrap();
    let ControlFlow::Continue(args) = parsed else {
        panic!("unexpected print request");
    };
    assert_eq!(args.pe.base_file.as_deref(), Some(std::path::Path::new("a.base")));
    for program in [None, Some(OsStr::new("bald")), Some(OsStr::new("/mingw32/bald"))] {
        assert!(parse_with_diagnostics_and_program(&diagnostics, argv.into_iter(), program).is_err());
    }
}

#[test]
fn explicit_emulation_works_without_a_mingw_program_name() {
    let argv = ["-m", "i386pep", "-heap", "0x200000", "a.o"];
    let parsed =
        parse_with_diagnostics_and_program(&Diagnostics::default(), argv.into_iter(), Some(OsStr::new("bald")))
            .unwrap();
    let ControlFlow::Continue(args) = parsed else {
        panic!("unexpected print request");
    };
    assert_eq!(args.pe.heap_reserve, 0x20_0000);
}

#[test]
fn supplied_lld_names_preserve_dash_options_and_defaults() {
    let argv = ["-debug", "-out:a.exe", "a.obj"];
    for program in ["/tools/lld-link", "LiNk.ExE"] {
        let parsed =
            parse_with_diagnostics_and_program(&Diagnostics::default(), argv.into_iter(), Some(OsStr::new(program)))
                .unwrap();
        let ControlFlow::Continue(args) = parsed else {
            panic!("unexpected print request");
        };
        assert!(args.pe.lld_link && args.pe.debug);
        assert!(!args.elf.layout.gc_sections);
    }
    let parsed =
        parse_with_diagnostics_and_program(&Diagnostics::default(), argv.into_iter(), Some(OsStr::new("bald")))
            .unwrap();
    let ControlFlow::Continue(args) = parsed else {
        panic!("unexpected print request");
    };
    assert!(!args.pe.lld_link);
}

#[test]
fn ld_lld_keeps_the_stack_non_executable_unless_asked() {
    fn parse<'a>(program: &str, argv: &[&'a str]) -> bald_args_types::Args<'a> {
        let parsed = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            argv.iter().copied(),
            Some(OsStr::new(program)),
        )
        .unwrap();
        let ControlFlow::Continue(args) = parsed else {
            panic!("unexpected print request");
        };
        args
    }
    let execstack = |program: &str, argv: &[&str]| parse(program, argv).elf.layout.execstack;
    assert_eq!(execstack("ld.lld", &["a.o"]), Some(false));
    assert_eq!(execstack("ld.lld", &["-z", "execstack", "a.o"]), Some(true));
    assert_eq!(execstack("ld.lld", &["-z", "execstack-if-needed", "a.o"]), Some(false));
    // GNU ld follows the inputs' `.note.GNU-stack`.
    assert_eq!(execstack("ld.bfd", &["a.o"]), None);
    // LLD disables RWX warnings; executable-stack diagnostics remain enabled.
    let lld = parse("ld.lld", &["a.o"]).elf.diagnostics;
    assert!(lld.warn_execstack && !lld.warn_rwx_segments);
    let gnu = parse("ld.bfd", &["a.o"]).elf.diagnostics;
    assert!(gnu.warn_execstack && gnu.warn_rwx_segments);
    // The last of -z execstack/noexecstack/nognustack wins in ld.lld; GNU ld
    // ignores -z nognustack.
    let nognustack = |program: &str, argv: &[&str]| parse(program, argv).elf.linking.z_flags.nognustack;
    assert!(!nognustack("ld.lld", &["-z", "nognustack", "-z", "execstack", "a.o"]));
    assert!(nognustack("ld.lld", &["-z", "noexecstack", "-z", "nognustack", "a.o"]));
    assert!(!nognustack("ld.bfd", &["-z", "nognustack", "a.o"]));
}
