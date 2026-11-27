use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::CetReport;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn pauth_report_has_strict_lld_values_last_wins_and_target_policy() {
    for (value, expected) in [("none", CetReport::None), ("warning", CetReport::Warning), ("error", CetReport::Error)] {
        let spelling = format!("pauth-report={value}");
        let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["-z", "pauth-report=error", "-z", &spelling, "input.o"].into_iter(),
            Some(OsStr::new("ld.lld")),
        )
        .unwrap() else {
            panic!("expected link arguments")
        };
        assert_eq!(args.elf.linking.z_flags.cet.pauth_report, expected);
        assert_eq!(
            args.elf.linking.target_options.contains(&bald_args_spelling::targets::TargetOption::PauthReport),
            expected != CetReport::None
        );
    }
    for value in ["pauth-report", "pauth-report=", "pauth-report=yes", "pauth-report=ERROR"] {
        let error = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["-z", value, "input.o"].into_iter(),
            Some(OsStr::new("ld.lld")),
        )
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains("unknown -z pauth-report= value:"), "{error}");
    }
}

#[test]
fn gnu_driver_ignores_pauth_report_once_without_enabling_target_policy() {
    let diagnostics = Diagnostics::default();
    let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
        &diagnostics,
        ["-z", "pauth-report=error", "input.o"].into_iter(),
        Some(OsStr::new("ld")),
    )
    .unwrap() else {
        panic!("expected link arguments")
    };
    assert_eq!(args.elf.linking.z_flags.cet.pauth_report, CetReport::None);
    assert!(!args.elf.linking.target_options.contains(&bald_args_spelling::targets::TargetOption::PauthReport));
    assert_eq!(diagnostics.warnings(), 1);
}
