use bald_resolve_extract_worklist::initial_choice;

#[test]
fn ordered_common_contests_do_not_cancel_as_needed_activation() {
    let ordered = initial_choice(true, true);
    ordered.contest();
    assert!(ordered.lld_order());
    assert!(!ordered.needs_restart());
    let speculative = initial_choice(false, true);
    speculative.contest();
    assert!(speculative.needs_restart());
    let wide = initial_choice(true, false);
    assert!(wide.lld_watch());
    assert!(!wide.lld_order());
    assert!(!wide.restart_on_conflict);
}
