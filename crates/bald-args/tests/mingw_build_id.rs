//! MinGW's build-ID policy is separate from ELF and GNU PE styles.
use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use std::{ffi::OsStr, ops::ControlFlow};

fn parse_as<'a>(program: &str, options: &'a [&'a str]) -> (Args<'a>, u64) {
    let diagnostics = Diagnostics::default();
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &diagnostics,
        options.iter().copied().chain(["a.o"]),
        Some(OsStr::new(program)),
    )
    .unwrap() else {
        panic!("unexpected informational option");
    };
    (args, diagnostics.warnings())
}

#[test]
fn mingw_default_explicit_and_stripped_build_ids() {
    for (flags, expected) in [
        (vec![], true),
        (vec!["-s"], false),
        (vec!["-S"], false),
        (vec!["--pdb=a.pdb", "-s"], true),
        (vec!["--pdb=a.pdb", "-S"], true),
        (vec!["--build-id=none"], false),
        (vec!["--build-id"], true),
        (vec!["--build-id", "-s"], true),
        (vec!["-S", "--build-id"], true),
        (vec!["--build-id", "--build-id=none"], false),
        (vec!["--build-id=none", "--build-id"], true),
        (vec!["--build-id=bad", "--build-id"], true),
        (vec!["--build-id=bad", "--build-id=none"], false),
    ] {
        let mut options = vec!["-m", "i386pep"];
        options.extend(flags);
        let (args, warnings) = parse_as("ld.lld", &options);
        assert_eq!(args.pe.build_id, expected, "{options:?}");
        assert_eq!(args.elf.layout.build_id, None, "{options:?}");
        assert_eq!(warnings, 0, "{options:?}");
    }
}

#[test]
fn mingw_styles_warn_and_use_default_hashing_like_lld() {
    for style in ["sha1", "md5", "uuid", "0x1234", "bad", ""] {
        let flag = format!("--build-id={style}");
        let options = ["-m", "i386pep", &flag];
        let (args, warnings) = parse_as("ld.lld", &options);
        assert!(args.pe.build_id);
        assert_eq!(args.elf.layout.build_id, None);
        assert_eq!(warnings, 1, "{style}");
    }
    for (program, emulation) in [("ld.lld", "elf_x86_64"), ("ld", "i386pep")] {
        let options = ["-m", emulation, "--build-id=0x1234"];
        let (args, warnings) = parse_as(program, &options);
        assert!(args.elf.layout.build_id.is_some());
        assert!(!args.pe.build_id);
        assert_eq!(warnings, 0);
    }
}
