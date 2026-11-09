use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::DebugCompress;
use bald_args_types::Args;
use std::ffi::OsStr;
use std::ops::ControlFlow;

fn parsed<'a>(program: &str, argv: &[&'a str]) -> Result<Args<'a>, String> {
    match parse_with_diagnostics_and_program(&Diagnostics::default(), argv.iter().copied(), Some(OsStr::new(program))) {
        Ok(ControlFlow::Continue(args)) => Ok(args),
        Ok(ControlFlow::Break(_)) => panic!("unexpected print request"),
        Err(error) => Err(error.to_string()),
    }
}

#[test]
fn lld_ignores_d_and_rejects_gnu_define_common_spellings() {
    assert!(!parsed("ld.lld", &["-r", "-d", "a.o"]).unwrap().elf.linking.force_common);
    assert!(parsed("ld", &["-r", "-d", "a.o"]).unwrap().elf.linking.force_common);
    for option in ["-dc", "-dp", "--dc", "--dp", "--define-common", "--no-define-common"] {
        assert!(parsed("ld.lld", &[option, "a.o"]).err().unwrap().contains("unknown argument"), "{option}");
    }
}

#[test]
fn symbol_donor_is_an_input_even_without_regular_objects() {
    // GNU ld reads a missing file named by `--just-symbols` as an rpath (the
    // `-R` stat rule), so the GNU personality needs a file that exists.
    let exe = std::env::current_exe().unwrap();
    let exe = exe.to_str().unwrap();
    for (program, donor) in [("ld", exe), ("ld.lld", "rom.o")] {
        let args = parsed(program, &["--just-symbols", donor]).unwrap();
        assert_eq!(args.elf.linking.just_symbols, [donor]);
    }
}

#[test]
fn debug_compression_consumes_separate_values() {
    for program in ["ld", "ld.lld"] {
        for (value, expected) in
            [("zlib", DebugCompress::Zlib), ("zstd", DebugCompress::Zstd), ("none", DebugCompress::None)]
        {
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
        assert!(parsed("ld", &["-L", directory, option, "backlog-401-symbols.list", "a.o"]).is_ok());
        assert!(parsed("ld.lld", &["-L", directory, option, "backlog-401-symbols.list", "a.o"]).is_err());
        assert!(parsed("ld.lld", &[option, list.to_str().unwrap(), "a.o"]).is_ok());
    }
}

#[test]
fn partial_links_search_static_libraries_even_after_bdynamic() {
    for program in ["ld", "ld.lld"] {
        let args = parsed(program, &["-r", "-Bdynamic", "-lx"]).unwrap();
        assert!(args.common.inputs[0].link_static);
    }
}

#[test]
fn lld_refuses_gnu_only_switches() {
    for option in [
        "--dynamic-list-data",
        "--dynamic-list-cpp-new",
        "--copy-dt-needed-entries",
        "--add-needed",
        "--enable-linker-version",
        "--ld-generated-unwind-info",
        "--no-ld-generated-unwind-info",
        "--reduce-memory-overheads",
        "--no-warn-rwx-segments",
        "--warn-rwx-segments",
        "--no-error-rwx-segments",
        "--error-execstack",
        "--no-warn-execstack",
        "--no-print-map-discarded",
        "-Bgroup",
        "--accept-unknown-input-arch",
        "--warn-constructors",
        "--require-defined=foo",
        "--fix-cortex-a53-835769",
        "-Ur",
    ] {
        let error = parsed("ld.lld", &[option, "a.o"]).err().unwrap();
        assert!(error.contains("unknown argument"), "{option}: {error}");
    }
}

#[test]
fn gnu_pe_option_prefixes_use_the_emulation_union() {
    for (short, full, value) in [
        ("--file-align", "--file-alignment", "512"),
        ("--section-align", "--section-alignment", "8192"),
        ("--image-b", "--image-base", "0x10000000"),
        ("--major-os", "--major-os-version", "6"),
        ("--subsys", "--subsystem", "console"),
    ] {
        let a = parsed("ld", &["-m", "i386pep", short, value, "a.o"]).unwrap();
        let b = parsed("ld", &["-m", "i386pep", full, value, "a.o"]).unwrap();
        assert_eq!(a.common.image_base, b.common.image_base);
        assert_eq!(a.pe.file_alignment, b.pe.file_alignment);
        assert_eq!(a.pe.section_alignment, b.pe.section_alignment);
        assert_eq!(a.pe.subsystem, b.pe.subsystem);
    }
    for flag in ["--export-all", "--enable-auto-imp", "--disable-auto-imp", "--high-entropy", "--dynamicb"] {
        assert!(parsed("ld", &["-m", "i386pep", flag, "a.o"]).is_ok(), "{flag}");
    }
    let error = parsed("ld", &["-m", "i386pep", "--disable-auto", "a.o"]).err().unwrap();
    assert!(error.contains("ambiguous"), "{error}");
}

#[test]
fn gnu_stripped_outputs_can_keep_relocations() {
    assert!(parsed("ld", &["-s", "--emit-relocs", "a.o"]).is_ok());
    assert!(parsed("ld.lld", &["-s", "--emit-relocs", "a.o"]).is_err());
}

#[test]
fn gnu_pe_exact_and_abbreviated_long_options_keep_their_values() {
    // An exact `--output` is not an abbreviation of PE's `--output-def`.
    for argv in [&["-m", "i386pep", "--output", "x.exe", "a.o"][..], &["-m", "i386pep", "--output=x.exe", "a.o"]] {
        let args = parsed("ld", argv).unwrap();
        assert_eq!(args.common.output, std::path::Path::new("x.exe"), "{argv:?}");
        assert_eq!(args.pe.output_def, None, "{argv:?}");
    }
    let args = parsed("ld", &["-m", "i386pep", "--output-def=exports.def", "--output=chosen.exe", "a.o"]).unwrap();
    assert_eq!(args.common.output, std::path::Path::new("chosen.exe"));
    assert_eq!(args.pe.output_def.as_deref(), Some(std::path::Path::new("exports.def")));
    // `--section-align=SIZE` abbreviates `--section-alignment`, keeping SIZE.
    for argv in [
        &["-m", "i386pep", "--section-align=0x2000", "a.o"][..],
        &["-m", "i386pep", "--section-align", "0x2000", "a.o"],
    ] {
        let args = parsed("ld", argv).unwrap();
        assert_eq!(args.pe.section_alignment, 0x2000, "{argv:?}");
        assert_eq!(args.common.inputs.len(), 1, "{argv:?}");
    }
}

#[test]
fn gnu_joined_short_operands_are_not_long_option_abbreviations() {
    let args = parsed("ld", &["-L/custom", "-lplugin-opt=literal", "-output=chosen", "tail.o"]).unwrap();
    assert_eq!(args.common.output, std::path::Path::new("utput=chosen"));
    assert_eq!(args.common.lib_dirs[0], std::path::Path::new("/custom"));
    assert_eq!(args.common.inputs.len(), 2);
    assert!(
        matches!(&args.common.inputs[0].kind, bald_args_common::InputKind::Lib(name) if name == "plugin-opt=literal")
    );
    assert!(matches!(&args.common.inputs[1].kind, bald_args_common::InputKind::File(name) if name == "tail.o"));
}
