use bald_args_diagnostics::Diagnostics;
use bald_elf_error_policy::report;

#[test]
fn recovered_gnu_errors_are_retained_replayable_and_suppressible() {
    let diagnostics = Diagnostics::default();
    diagnostics.retain_warnings();
    report(
        Some(&diagnostics),
        false,
        anyhow::anyhow!("duplicate symbol: value"),
    )
    .unwrap();
    assert_eq!(diagnostics.warnings(), 0);
    let retained = diagnostics.take_retained_warnings();
    assert_eq!(retained.len(), 1);
    assert!(retained[0].contains("duplicate symbol: value"));

    let replay = Diagnostics::default();
    replay.retain_warnings();
    replay.replay_warning(&retained[0]);
    assert_eq!(replay.warnings(), 0);
    assert_eq!(replay.take_retained_warnings(), retained);

    diagnostics.silence();
    diagnostics.retain_warnings();
    report(
        Some(&diagnostics),
        false,
        anyhow::anyhow!("suppressed duplicate"),
    )
    .unwrap();
    assert_eq!(diagnostics.warnings(), 0);
    assert!(diagnostics.take_retained_warnings().is_empty());
}

#[test]
fn lld_recovery_remains_a_warning_and_unrequested_recovery_remains_fatal() {
    let diagnostics = Diagnostics::default();
    report(
        Some(&diagnostics),
        true,
        anyhow::anyhow!("duplicate symbol: value"),
    )
    .unwrap();
    assert_eq!(diagnostics.warnings(), 1);
    let error = report(None, false, anyhow::anyhow!("fatal duplicate")).unwrap_err();
    assert_eq!(error.downcast_ref::<&str>(), Some(&"fatal duplicate"));
}
