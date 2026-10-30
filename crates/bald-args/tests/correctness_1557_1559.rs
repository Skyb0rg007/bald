use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::Magic;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn magic_flags_are_independent_only_in_lld() {
    for (flags, gnu, lld) in [
        (vec!["-N", "-n"], Magic::NMagic, Magic::OMagic),
        (
            vec!["-n", "-N", "--no-omagic"],
            Magic::Normal,
            Magic::NMagic,
        ),
        (
            vec!["-N", "-n", "--no-nmagic"],
            Magic::Normal,
            Magic::OMagic,
        ),
        (vec!["-N", "--no-omagic"], Magic::Normal, Magic::Normal),
    ] {
        for (program, expected) in [("ld", gnu), ("ld.lld", lld)] {
            let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                flags.iter().copied().chain(["a.o"]),
                Some(OsStr::new(program)),
            )
            .unwrap() else {
                panic!()
            };
            assert_eq!(args.elf.layout.magic, expected, "{program} {flags:?}");
        }
    }
}

#[test]
fn gnu_retain_file_replaces_strip_mode() {
    let path = std::env::temp_dir().join(format!("bald-retain-1559-{}", std::process::id()));
    std::fs::write(&path, "keep\n").unwrap();
    let retain = format!("--retain-symbols-file={}", path.display());
    for program in ["ld", "ld.lld"] {
        for strip in ["-s", "-S"] {
            for last in [true, false] {
                let flags = if last {
                    vec![strip, &retain, "a.o"]
                } else {
                    vec![&retain, strip, "a.o"]
                };
                let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                    &Diagnostics::default(),
                    flags.into_iter(),
                    Some(OsStr::new(program)),
                )
                .unwrap() else {
                    panic!()
                };
                assert_eq!(
                    args.elf.linking.retain_symbols.is_some(),
                    last || program == "ld.lld"
                );
                if program == "ld" && last {
                    assert!(!args.common.strip_all && !args.common.strip_debug);
                }
            }
        }
    }
    std::fs::remove_file(path).unwrap();
}
