use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::DebugCompress;
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parsed<'a>(program: &str, argv: &[&'a str]) -> Result<Args<'a>, String> {
    match parse_with_diagnostics_and_program(
        &Diagnostics::default(),
        argv.iter().copied(),
        Some(OsStr::new(program)),
    ) {
        Ok(ControlFlow::Continue(args)) => Ok(args),
        Ok(ControlFlow::Break(_)) => panic!("unexpected print request"),
        Err(error) => Err(error.to_string()),
    }
}

#[test]
fn lld_ignores_d_and_rejects_gnu_define_common_spellings() {
    assert!(
        !parsed("ld.lld", &["-r", "-d", "a.o"])
            .unwrap()
            .elf
            .linking
            .force_common
    );
    assert!(
        parsed("ld", &["-r", "-d", "a.o"])
            .unwrap()
            .elf
            .linking
            .force_common
    );
    for option in [
        "-dc",
        "-dp",
        "--dc",
        "--dp",
        "--define-common",
        "--no-define-common",
    ] {
        assert!(
            parsed("ld.lld", &[option, "a.o"])
                .err()
                .unwrap()
                .contains("unknown argument"),
            "{option}"
        );
    }
}

#[test]
fn symbol_donor_is_an_input_even_without_regular_objects() {
    for program in ["ld", "ld.lld"] {
        let args = parsed(program, &["--just-symbols", "rom.o"]).unwrap();
        assert_eq!(args.elf.linking.just_symbols, ["rom.o"]);
    }
}

#[test]
fn debug_compression_consumes_separate_values() {
    for program in ["ld", "ld.lld"] {
        for (value, expected) in [
            ("zlib", DebugCompress::Zlib),
            ("zstd", DebugCompress::Zstd),
            ("none", DebugCompress::None),
        ] {
            let args = parsed(program, &["a.o", "--compress-debug-sections", value]).unwrap();
            assert_eq!(args.elf.layout.compress_debug, expected);
            assert_eq!(args.common.inputs.len(), 1);
        }
        assert!(parsed(program, &["a.o", "--compress-debug-sections"]).is_err());
    }
}

#[test]
fn lld_dynamic_lists_do_not_search_library_directories() {
    let temporary = tempfile::tempdir().unwrap();
    let list = temporary.path().join("backlog-401-symbols.list");
    std::fs::write(&list, b"{ visible_name; };").unwrap();
    let directory = temporary.path().to_str().unwrap();
    for option in ["--dynamic-list", "--export-dynamic-symbol-list"] {
        assert!(
            parsed(
                "ld",
                &["-L", directory, option, "backlog-401-symbols.list", "a.o"]
            )
            .is_ok()
        );
        assert!(
            parsed(
                "ld.lld",
                &["-L", directory, option, "backlog-401-symbols.list", "a.o"]
            )
            .is_err()
        );
        assert!(parsed("ld.lld", &[option, list.to_str().unwrap(), "a.o"]).is_ok());
    }
}
