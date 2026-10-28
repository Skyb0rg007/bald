use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn lld_accepts_named_lto_save_stages_and_rejects_unknown_stages() {
    for stage in [
        "prelink",
        "resolution",
        "preopt",
        "promote",
        "internalize",
        "import",
        "opt",
        "precodegen",
        "combinedindex",
        "",
        "all",
        "preopt,opt",
        "unknown",
    ] {
        let option = format!("--save-temps={stage}");
        let result = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            [option.as_str(), "a.o"].into_iter(),
            Some(OsStr::new("ld.lld")),
        );
        if matches!(stage, "" | "all" | "preopt,opt" | "unknown") {
            assert!(result.is_err(), "{stage}");
        } else {
            let ControlFlow::Continue(args) = result.unwrap() else {
                panic!("unexpected print request")
            };
            assert!(args.elf.diagnostics.save_temps, "{stage}");
        }
    }
}
