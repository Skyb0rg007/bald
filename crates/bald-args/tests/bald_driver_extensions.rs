use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::Path;

fn parse<'a>(program: &str, flags: &[&'a str]) -> Args<'a> {
    let target = if program == "ld64.lld" { &["-arch", "x86_64"][..] } else { &[] };
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        flags.iter().copied().chain(target.iter().copied()).chain(["input.o"]),
        Some(OsStr::new(program)),
    )
    .unwrap() else {
        panic!("unexpected print request")
    };
    args
}

#[test]
fn documented_process_and_lto_controls_keep_the_selected_driver() {
    for program in ["ld.lld", "ld64.lld", "lld-link"] {
        let args = parse(
            program,
            &[
                "--no-fork",
                "--threads=1",
                "--stats",
                "--quick-exit",
                "--no-quick-exit",
                "--detach",
                "--no-detach",
                "--repro",
                "--lto-adapter=worker",
                "--lto-O2",
                "--reproduce=link.tar",
            ],
        );
        assert!(args.common.stats);
        assert!(!args.common.quick_exit);
        assert_eq!(args.common.reproduce.as_deref(), Some(Path::new("link.tar")));
        assert!(args.common.llvm_options.iter().any(|option| option == "-O2"));
        assert_eq!(args.macho.lto_adapter.as_deref(), Some(Path::new("worker")));
        assert_eq!(args.pe.lto_adapter.as_deref(), Some(Path::new("worker")));
        assert_eq!(args.pe.lld_link, program == "lld-link");
    }
}

#[test]
fn bald_controls_preserve_inferred_windows_defaults() {
    let windows = ["/entry:entry", "/subsystem:console", "/out:out.exe"];
    for flags in [
        vec!["--incremental"],
        vec!["--no-incremental"],
        vec!["--stats"],
        vec!["--cache=0"],
        vec!["--threads=1"],
        vec!["--no-threads"],
        vec!["--quick-exit"],
        vec!["--no-quick-exit"],
        vec!["--detach"],
        vec!["--no-detach"],
        vec!["--repro"],
        vec!["--reproduce=report.tar"],
        vec!["--dependency-file=out.d"],
        vec!["--time-trace=trace.json"],
        vec!["--time-trace-granularity=1"],
        vec!["--mmap-output-file"],
        vec!["--no-mmap-output-file"],
    ] {
        for program in ["bald", "bald-pe"] {
            for arguments in [[windows.as_slice(), &flags].concat(), [&flags, windows.as_slice()].concat()] {
                assert!(parse(program, &arguments).pe.lld_link, "{program} {arguments:?} changed Windows defaults");
            }
        }
    }
}

#[test]
fn thread_operands_work_with_each_native_driver() {
    for program in ["bald", "ld.bfd", "ld.lld", "ld64.lld", "lld-link", "x86_64-w64-mingw32-ld"] {
        for flags in [vec!["--threads", "2"], vec!["--threads=2"]] {
            assert_eq!(parse(program, &flags).common.threads, Some(2), "{program} {flags:?}");
        }
    }
}

#[test]
fn gold_full_incremental_mode_is_rejected_instead_of_disabling_incremental_linking() {
    for program in ["bald", "ld.gold", "ld.lld", "lld-link", "ld64.lld"] {
        let error = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["--incremental-full", "input.o"].into_iter(),
            Some(OsStr::new(program)),
        )
        .err()
        .expect("unsupported gold mode was accepted");
        assert!(error.to_string().contains("not supported"), "{program}: {error}");
        assert!(error.to_string().contains("use --incremental"), "{program}: {error}");
    }
}

#[test]
fn lto_runtime_override_does_not_depend_on_driver_or_argument_order() {
    for program in ["bald", "bald-macho", "bald-pe", "ld.lld", "ld64.lld", "lld-link"] {
        for flag in [vec!["--lto-library=runtime"], vec!["--lto-library", "runtime"]] {
            let args = parse(program, &flag);
            assert_eq!(args.macho.lto_library.as_deref(), Some(Path::new("runtime")), "{program}");
            assert_eq!(args.pe.lto_library.as_deref(), Some(Path::new("runtime")), "{program}");
        }
        for flag in ["--lto-library=", "--lto-adapter="] {
            assert!(
                parse_with_diagnostics_and_program(
                    &Diagnostics::default(),
                    [flag, "input.o"].into_iter(),
                    Some(OsStr::new(program)),
                )
                .is_err(),
                "{program} {flag}"
            );
        }
    }
    for flags in [["--lto-library=runtime", "-arch", "arm64"], ["-arch", "arm64", "--lto-library=runtime"]] {
        let args = parse("bald", &flags);
        assert_eq!(args.macho.lto_library.as_deref(), Some(Path::new("runtime")));
    }
}

#[test]
fn lld_native_layout_controls_preserve_their_effects() {
    let args = parse(
        "ld.lld",
        &[
            "--spare-program-headers=4",
            "--section-align=.text=0x1000",
            "--physical-image-base=0x200000",
            "--filler=90",
            "--reverse-sections",
            "--zero-to-bss",
            "--discard-section=.gone",
            "--no-discard-section=.gone",
            "--relocatable-merge-sections",
            "--separate-debug-file=out.debug",
            "--print-dependencies",
            "--print-symbol-counts=counts",
        ],
    );
    assert_eq!(args.elf.layout.spare_program_headers, Some(4));
    assert_eq!(args.elf.layout.control.physical_image_base, Some(0x200000));
    assert_eq!(args.elf.layout.control.section_align.len(), 1);
    assert_eq!(args.elf.diagnostics.separate_debug_file.as_deref(), Some(Path::new("out.debug")));
}

#[test]
fn elf_native_layout_controls_do_not_become_macho_options() {
    assert!(
        parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["-arch", "x86_64", "--spare-program-headers=4", "input.o"].into_iter(),
            Some(OsStr::new("ld64.lld")),
        )
        .is_err()
    );
    assert!(
        parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["-dylib", "input.o"].into_iter(),
            Some(OsStr::new("ld.lld")),
        )
        .is_err()
    );
}
