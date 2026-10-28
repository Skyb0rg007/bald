use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::Path;

fn parse<'a>(program: &str, flags: &[&'a str]) -> Args<'a> {
    let target = if program == "ld64.lld" {
        &["-arch", "x86_64"][..]
    } else {
        &[]
    };
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        flags
            .iter()
            .copied()
            .chain(target.iter().copied())
            .chain(["input.o"]),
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
        assert_eq!(
            args.common.reproduce.as_deref(),
            Some(Path::new("link.tar"))
        );
        assert!(
            args.common
                .llvm_options
                .iter()
                .any(|option| option == "-O2")
        );
        assert_eq!(args.macho.lto_adapter.as_deref(), Some(Path::new("worker")));
        assert_eq!(args.pe.lto_adapter.as_deref(), Some(Path::new("worker")));
        assert_eq!(args.pe.lld_link, program == "lld-link");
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
    assert_eq!(
        args.elf.diagnostics.separate_debug_file.as_deref(),
        Some(Path::new("out.debug"))
    );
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
