use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;

#[test]
fn mingw_lld_rejects_gnu_options_and_ignores_group_brackets() {
    for flag in [
        "--defsym=x=0",
        "--disable-large-address-aware",
        "-M",
        "--print-map",
        "--allow-shlib-undefined",
        "--no-isolation",
        "--no-bind",
        "--forceinteg",
        "--wdmdriver",
        "--exclude-libs=ALL",
        "--trace",
        "--trace-symbol=x",
        "--Bshareable",
        "--color-diagnostics=never",
        "--no-color-diagnostics",
        "--add-stdcall-alias",
        "--plugin-opt=foo",
    ] {
        let result = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["-m", "i386pep", flag, "input.o"].into_iter(),
            Some(OsStr::new("ld.lld")),
        );
        assert!(result.is_err(), "{flag}");
    }
    for flag in ["--end-group", "--start-group", "--full-shutdown", "--no-dynamicbase"] {
        let result = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["-m", "i386pep", flag, "input.o"].into_iter(),
            Some(OsStr::new("ld.lld")),
        );
        assert!(result.is_ok(), "{flag}");
    }
}

#[test]
fn xlink_accepts_input_files_and_llvm_options() {
    let diagnostics = Diagnostics::default();
    let std::ops::ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &diagnostics,
        ["-m", "i386pep", "main.o", "--Xlink=extra.o", "--Xlink=/build/extra.o", "--Xlink=-mllvm:-time-passes"]
            .into_iter(),
        Some(OsStr::new("ld.lld")),
    )
    .unwrap() else {
        panic!("unexpected informational option")
    };
    assert_eq!(args.common.inputs.len(), 3);
    assert!(matches!(&args.common.inputs[1].kind, bald_args_common::InputKind::File(path) if path == "extra.o"));
    assert_eq!(args.common.llvm_options, ["-time-passes"]);
    assert_eq!(diagnostics.warnings(), 0);
}

#[test]
fn pe_lto_optimization_uses_the_last_spelling() {
    for (program, flags, expected) in [
        ("lld-link", ["--lto-O3", "/mllvm:-O0", "/opt:ref"], "-O0"),
        ("lld-link", ["/mllvm:-O0", "/opt:lldlto=3", "/opt:ref"], "-O3"),
        ("ld.lld", ["--lto-O3", "-mllvm", "-O0"], "-O0"),
        ("ld.lld", ["-mllvm", "-O0", "--lto-O3"], "-O3"),
    ] {
        let args = ["input.o"].into_iter();
        let args = ["-m", "i386pep"].into_iter().take(if program == "ld.lld" { 2 } else { 0 }).chain(flags).chain(args);
        let std::ops::ControlFlow::Continue(args) =
            parse_with_diagnostics_and_program(&Diagnostics::default(), args, Some(OsStr::new(program))).unwrap()
        else {
            panic!("unexpected informational option")
        };
        assert_eq!(args.pe.lto_tuning.backend.last().map(String::as_str), Some(expected), "{program} {flags:?}");
    }
}
