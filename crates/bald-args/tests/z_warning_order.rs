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
            let result = parse_with_diagnostics_and_program(
                &diagnostics,
                options.iter().copied().chain(["a.o"]),
                Some(OsStr::new(program)),
            );
            if program == "ld" && fatal {
                assert!(
                    result
                        .err()
                        .expect("unsupported -z was accepted")
                        .to_string()
                        .contains("unsupported option: -z unknown")
                );
                continue;
            }
            let ControlFlow::Continue(args) = result.unwrap() else { panic!("unexpected print request") };
            assert_eq!(diagnostics.warnings(), warnings, "{program} {options:?}");
            assert_eq!(args.common.fatal_warnings && diagnostics.fatal_warnings() != 0, fatal, "{program} {options:?}");
        }
    }
}

#[test]
fn late_quiet_switches_suppress_early_llvm_parser_warnings() {
    for (program, flags, expected) in [
        ("bald", vec!["--personality=lld", "--warn-section-align", "--no-warnings"], 0),
        ("bald", vec!["--personality=gnu", "--warn-section-align", "--no-warnings"], 1),
        ("bald", vec!["--personality=lld", "--warn-section-align", "-o", "--no-warnings"], 1),
        ("ld64.lld", vec!["-arch", "x86_64", "-i", "-w"], 0),
    ] {
        let diagnostics = Diagnostics::default();
        parse_with_diagnostics_and_program(&diagnostics, flags.into_iter().chain(["a.o"]), Some(OsStr::new(program)))
            .unwrap();
        assert_eq!(diagnostics.warnings(), expected, "{program}");
    }
}
