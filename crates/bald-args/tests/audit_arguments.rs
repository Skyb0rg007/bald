use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use bald_elf_types::Arch;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

fn parsed<'a>(program: &str, argv: impl Iterator<Item = &'a str>) -> ControlFlow<String, Args<'a>> {
    parse_with_diagnostics_and_program(&Diagnostics::default(), argv, Some(OsStr::new(program))).unwrap()
}
fn args<'a>(program: &str, argv: &'a [&'a str]) -> Args<'a> {
    let ControlFlow::Continue(args) = parsed(program, argv.iter().copied()) else { panic!("unexpected print") };
    args
}
fn printed(program: &str, argv: &[&str]) -> String {
    let ControlFlow::Break(text) = parsed(program, argv.iter().copied()) else { panic!("expected print") };
    text
}
#[test]
fn gnu_defaults_follow_user_dirs_and_sysroot_and_can_be_disabled() {
    let a = args("ld", &["-L/user", "--sysroot=/sdk", "a.o"]);
    assert_eq!(a.common.lib_dirs[0], Path::new("/user"));
    assert!(a.elf.linking.standard_library_dirs);
    assert_eq!(args("ld", &["-L/user", "-nostdlib", "a.o"]).common.lib_dirs, [PathBuf::from("/user")]);
    assert!(args("ld.lld", &["-L/user", "a.o"]).common.lib_dirs.iter().all(|p| p == Path::new("/user")));
    assert_eq!(
        args("ld", &["-L/user", "-Y", "P,/custom", "a.o"]).common.lib_dirs,
        [PathBuf::from("/user"), PathBuf::from("/custom")]
    );
}
#[test]
fn cross_programs_and_freebsd_emulations_select_complete_target_identity() {
    for (program, arch) in [("aarch64-linux-gnu-ld", Arch::Aarch64), ("riscv64-linux-gnu-ld.lld", Arch::Riscv64)] {
        assert_eq!(args(program, &["a.o"]).elf.optimization.emulation, Some(arch));
    }
    for (name, arch) in [
        ("elf_i386_fbsd", Arch::X86),
        ("elf_x86_64_fbsd", Arch::X86_64),
        ("elf32ppc_fbsd", Arch::Ppc32),
        ("elf64ppc_fbsd", Arch::Ppc64V1),
        ("elf64lppc_fbsd", Arch::Ppc64),
        ("elf_amd64", Arch::X86_64),
    ] {
        let options = ["-m", name, "a.o"];
        let a = args("ld.lld", &options);
        assert_eq!(a.elf.optimization.emulation, Some(arch));
        assert_eq!(a.elf.optimization.osabi, name.ends_with("_fbsd").then_some(9));
    }
    assert!(bald_args_spelling::names_ld_lld(OsStr::new("aarch64-linux-gnu-ld.lld")));
}
#[test]
fn prefixed_mingw_defaults_keep_pe_machine_and_information() {
    for (program, machine, format) in [
        ("i686-w64-mingw32-ld", 0x14c, "pei-i386"),
        ("x86_64-w64-mingw32-ld", 0x8664, "pei-x86-64"),
        ("aarch64-w64-mingw32-ld", 0xaa64, "pei-aarch64-little"),
    ] {
        assert_eq!(args(program, &["a.o"]).pe.machine, Some(machine));
        assert_eq!(printed(program, &["--print-output-format"]), format!("{format}\n"));
    }
    assert_eq!(printed("i686-w64-mingw32-ld", &["-r", "--print-output-format"]), "pe-i386\n");
    assert_eq!(args("i686-w64-mingw32-ld", &["-m", "i386pep", "a.o"]).pe.machine, Some(0x8664));
    let bare = args("arm-none-eabi-ld", &["a.o"]);
    assert!(bare.elf.optimization.arm.bare_metal);
    let bsd = args("x86_64-unknown-freebsd-ld.lld", &["a.o"]);
    assert_eq!(bsd.elf.optimization.emulation, Some(Arch::X86_64));
    assert_eq!(bsd.elf.optimization.osabi, Some(9));
}

#[test]
fn info_waits_for_the_selected_emulation_and_uses_recognisable_versions() {
    for options in [["--print-output-format", "-m", "elf_i386"], ["-m", "elf_i386", "--print-output-format"]] {
        assert_eq!(printed("ld", &options), "elf32-i386\n");
    }
    assert_eq!(printed("ld", &["--print-output-format", "--oformat=elf32-i386"]), "elf32-i386\n");
    assert!(printed("ld", &["--version"]).starts_with("GNU ld "));
    assert!(printed("ld.lld", &["--version"]).contains(" LLD 23.1.1 "));
    let verbose = printed("ld", &["-m", "elf_i386", "--verbose"]);
    assert!(verbose.contains("OUTPUT_FORMAT(\"elf32-i386\")"));
    assert!(verbose.contains("SEARCH_DIR(\"=/usr/lib\")"));
    let script = verbose.split("==================================================\n").nth(1).unwrap();
    bald_script::parse(script).unwrap();
}
#[test]
fn help_documents_options_and_preserves_gnu_abbreviations() {
    let help = printed("ld", &["--help"]);
    let detailed_help = printed("bald", &["--help-all"]);
    // libtool looks for an ELF target in the supported-targets line of ld --help.
    assert!(help.contains(": supported targets: elf64-x86-64"), "{help}");
    let summary = printed("bald", &["--help"]);
    assert!(summary.contains("--help-all"));
    assert!(summary.lines().count() < 40, "{summary}");
    assert_eq!(help, detailed_help);
    for option in [
        "--build-id",
        "--sysroot",
        "--as-needed",
        "--eh-frame-hdr",
        "--no-whole-archive",
        "--plugin",
        "--compress-debug-sections",
        "--push-state",
        "--enable-new-dtags",
        "--dependency-file",
    ] {
        assert!(help.lines().any(|line| line.trim_start().starts_with(option)), "{option}");
    }
    assert!(!help.contains("\n  --lto-\n"));
    assert!(!help.contains("--incremental-record"));
    let a = args(
        "ld",
        &[
            "--whole-arch",
            "--export-dyn",
            "--gc-sec",
            "--as-need",
            "--no-as-need",
            "--hash-st=gnu",
            "--build=sha1",
            "--allow-shlib",
            "--start-gr",
            "a.o",
            "--end-gr",
            "--outp=chosen",
        ],
    );
    assert!(a.common.inputs[0].whole_archive);
    assert!(a.elf.layout.gc_sections);
    assert!(a.elf.linking.export_dynamic);
    assert_eq!(a.common.output, Path::new("chosen"));
    assert!(bald_args_spelling::gnu_abbreviation("--dyn").is_err());
    assert!(
        parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["--gc-sec", "a.o"].into_iter(),
            Some(OsStr::new("ld.lld"))
        )
        .is_err()
    );
}
#[test]
fn map_substitutes_only_first_percent_and_empty_sysroot_preserves_absolute_paths() {
    assert_eq!(
        args("ld", &["-o", "chosen", "-Map=prefix-%.%.map", "a.o"]).common.map_file,
        Some(PathBuf::from("prefix-chosen.%.map"))
    );
    assert_eq!(args("ld.lld", &["-o", "chosen", "-Map=%.map", "a.o"]).common.map_file, Some(PathBuf::from("%.map")));
    for mode in ["ld", "ld.lld"] {
        assert!(
            args(mode, &["-nostdlib", "--sysroot=", "-L=/absolute", "a.o"])
                .common
                .lib_dirs
                .iter()
                .all(|p| p == Path::new("/absolute"))
        );
    }
}
