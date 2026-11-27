use bald_args_diagnostics::{Diagnostics, ResolveError, ResolveErrorKind, report_duplicate};

#[test]
fn retained_gnu_errors_keep_their_severity_after_cache_replay() {
    let diagnostics = Diagnostics::default();
    diagnostics.retain_warnings();
    let mut errors = Vec::new();
    report_duplicate(None, &mut errors, "strict duplicate".to_owned(), true);
    assert_eq!(errors, [ResolveError::new(ResolveErrorKind::Duplicate, "strict duplicate".to_owned())]);
    report_duplicate(Some(&diagnostics), &mut errors, "GNU duplicate".to_owned(), false);
    report_duplicate(Some(&diagnostics), &mut errors, "LLD duplicate".to_owned(), true);
    assert_eq!(diagnostics.warnings(), 1);
    let cached = diagnostics.take_retained_warnings();
    assert_eq!(cached.len(), 2);
    let replay = Diagnostics::default();
    replay.retain_warnings();
    for text in &cached {
        replay.replay_warning(text);
    }
    assert_eq!(replay.warnings(), 1);
    assert_eq!(replay.take_retained_warnings(), cached);
    let silent = Diagnostics::default();
    silent.retain_warnings();
    silent.silence();
    for text in &cached {
        silent.replay_warning(text);
    }
    assert_eq!(silent.warnings(), 0);
    assert!(silent.take_retained_warnings().is_empty());
}
