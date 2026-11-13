use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::{ffi::OsStr, ops::ControlFlow};

#[test]
fn ignored_z_options_follow_final_fatal_warning_policy() {
    for program in ["ld", "ld.lld"] {
        for (options, fatal, warnings) in [
            (vec!["-z", "unknown"], false, 1),
            (vec!["--fatal-warnings", "-z", "unknown"], true, 1),
            (vec!["-z", "unknown", "--fatal-warnings"], true, 1),
            (vec!["-zunknown", "--fatal-warnings"], true, 1),
            (vec!["--fatal-warnings", "-z", "unknown", "--no-fatal-warnings"], false, 1),
            (vec!["--no-fatal-warnings", "-z", "unknown", "--fatal-warnings"], true, 1),
            (vec!["-w", "-z", "unknown", "--fatal-warnings"], false, 0),
        ] {
            let diagnostics = Diagnostics::default();
            let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                &diagnostics,
                options.iter().copied().chain(["a.o"]),
                Some(OsStr::new(program)),
            )
            .unwrap() else {
                panic!("unexpected print request")
            };
            assert_eq!(diagnostics.warnings(), warnings, "{program} {options:?}");
            assert_eq!(args.common.fatal_warnings && diagnostics.fatal_warnings() != 0, fatal, "{program} {options:?}");
        }
    }
}
