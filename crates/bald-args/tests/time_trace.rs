use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::Path;

#[test]
fn trace_options_use_one_default_and_the_last_destination() {
    for (program, target) in [
        ("bald", vec![]),
        ("ld", vec![]),
        ("ld.lld", vec![]),
        ("lld-link", vec![]),
        ("ld64.lld", vec!["-arch", "x86_64"]),
        ("ld.lld", vec!["-m", "i386pep"]),
        ("x86_64-w64-mingw32-ld", vec![]),
    ] {
        for (flags, expected) in [
            (vec!["--time-trace"], "image.out.time-trace.json"),
            (vec!["--time-trace="], "image.out.time-trace.json"),
            (vec!["--time-trace=first.json", "--time-trace"], "image.out.time-trace.json"),
            (vec!["--time-trace=first.json", "--time-trace="], "image.out.time-trace.json"),
            (vec!["--time-trace", "--time-trace=chosen.json"], "chosen.json"),
            (vec!["--time-trace=first.json", "--time-trace=chosen.json"], "chosen.json"),
        ] {
            let output: &[&str] = if program == "lld-link" { &["/out:image.out"] } else { &["-o", "image.out"] };
            let parsed = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                target.iter().copied().chain(flags.iter().copied()).chain(output.iter().copied()).chain(["input.o"]),
                Some(OsStr::new(program)),
            )
            .unwrap_or_else(|error| panic!("{program} {target:?} {flags:?}: {error}"));
            let ControlFlow::Continue(args) = parsed else { panic!("unexpected print request") };
            assert_eq!(args.common.time_trace.as_deref(), Some(Path::new(expected)), "{program} {flags:?}");
        }
    }
}

#[test]
fn llvm_plugin_trace_aliases_share_the_destination_order() {
    for flags in [
        vec!["--plugin-opt=time-trace="],
        vec!["--time-trace=first.json", "--plugin-opt=time-trace="],
        vec!["--plugin-opt=time-trace=first.json", "--time-trace"],
        vec!["-plugin-opt", "time-trace="],
    ] {
        let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            flags.iter().copied().chain(["-o", "image.out", "input.o"]),
            Some(OsStr::new("ld.lld")),
        )
        .unwrap() else {
            panic!("unexpected print request")
        };
        assert_eq!(args.common.time_trace.as_deref(), Some(Path::new("image.out.time-trace.json")), "{flags:?}");
    }
}
