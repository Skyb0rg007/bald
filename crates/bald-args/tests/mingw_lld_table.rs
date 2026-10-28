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
        "--time-trace",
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
    for flag in [
        "--end-group",
        "--start-group",
        "--full-shutdown",
        "--no-dynamicbase",
    ] {
        let result = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["-m", "i386pep", flag, "input.o"].into_iter(),
            Some(OsStr::new("ld.lld")),
        );
        assert!(result.is_ok(), "{flag}");
    }
}
