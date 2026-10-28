use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parse(program: &str, argv: &[&'static str]) -> Args<'static> {
    match parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        argv.iter().copied(),
        Some(OsStr::new(program)),
    )
    .unwrap()
    {
        ControlFlow::Continue(args) => args,
        ControlFlow::Break(text) => panic!("unexpected information: {text}"),
    }
}

#[test]
fn versioned_link_aliases_use_coff_grammar_and_defaults() {
    for program in [
        "lld-link-23",
        "lld-link-18.exe",
        "LiNk.EXE",
        "prefix-link-23",
    ] {
        let args = parse(
            program,
            &[
                "-out:x.exe",
                "-entry:main",
                "-subsystem:console",
                "-force:unresolved",
                "m.obj",
            ],
        );
        assert!(args.pe.lld_link && args.pe.force_unresolved, "{program}");
        assert_eq!(args.pe.stack_reserve, 0x100000);
        assert!(
            parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                ["--gc-sections", "m.obj"].into_iter(),
                Some(OsStr::new(program))
            )
            .is_ok()
        );
    }
    let args = parse("link", &["/out:q.exe", "m.obj", "-o", "x.exe"]);
    assert_eq!(args.common.output, std::path::Path::new("q.exe"));
}

#[test]
fn versioned_darwin_and_gnu_ld_darwin_lines_select_macho() {
    for program in ["ld64.lld-23", "ld64-18", "ld", "x86_64-apple-darwin20.4-ld"] {
        let args = parse(
            program,
            &[
                "-dynamic",
                "-arch",
                "x86_64",
                "-platform_version",
                "macos",
                "11",
                "12",
                "m.o",
            ],
        );
        assert!(
            args.macho.ld64_syntax && args.macho.explicit_platform_version,
            "{program}"
        );
    }
    assert!(
        parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["--gc-sections", "m.o"].into_iter(),
            Some(OsStr::new("ld64.lld-23"))
        )
        .is_err()
    );
    let args = parse("ld", &["--gc-sections", "m.o"]);
    assert!(!args.macho.ld64_syntax);
}

#[test]
fn old_deployment_targets_are_explicit_and_keep_legacy_sdk_ordering() {
    for argv in [
        vec![
            "-arch",
            "x86_64",
            "-macosx_version_min",
            "11",
            "-sdk_version",
            "12",
            "m.o",
        ],
        vec![
            "-arch",
            "x86_64",
            "-sdk_version",
            "12",
            "-macosx_version_min",
            "11",
            "m.o",
        ],
    ] {
        let args = parse("ld", &argv);
        assert!(args.macho.explicit_platform_version);
        assert_eq!(args.macho.platform_version, (1, 11 << 16, 12 << 16));
    }
    let args = parse(
        "ld64.lld",
        &[
            "-arch",
            "x86_64",
            "-platform_version",
            "macos",
            "11",
            "12",
            "-sdk_version",
            "13",
            "m.o",
        ],
    );
    assert_eq!(args.macho.platform_version, (1, 11 << 16, 12 << 16));
}

#[test]
fn last_gnu_emulation_clears_previous_pe_machine_and_llvm_keeps_first_driver() {
    let args = parse("ld", &["-m", "i386pep", "-m", "elf_x86_64", "m.o"]);
    assert!(args.pe.machine.is_none());
    assert_eq!(
        args.elf.optimization.emulation,
        Some(bald_elf_types::Arch::X86_64)
    );
    let args = parse("ld", &["-melf_x86_64", "-mi386pep", "m.obj"]);
    assert_eq!(args.pe.machine, Some(0x8664));
    for argv in [
        ["-m", "elf_x86_64", "-m", "i386pep", "m.o"],
        ["-m", "i386pep", "-m", "elf_x86_64", "m.obj"],
    ] {
        assert!(
            parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                argv.into_iter(),
                Some(OsStr::new("ld.lld"))
            )
            .is_err()
        );
    }
}

#[test]
fn mingw_and_cygwin_tooldir_names_supply_pe_machine_without_m() {
    for program in [
        "/tc/x86_64-w64-mingw32/bin/ld",
        "/tc/x86_64-w64-mingw32/bin/ld.bfd",
        "x86_64-pc-cygwin-ld",
    ] {
        let args = parse(
            program,
            &["--subsystem", "windows", "-e", "mainCRTStartup", "m.obj"],
        );
        assert_eq!(args.pe.machine, Some(0x8664), "{program}");
    }
}
