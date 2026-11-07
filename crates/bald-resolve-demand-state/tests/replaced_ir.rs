use bald_resolve_demand_state::FirstSeen;

#[test]
fn native_weak_replacement_respects_the_original_library_read() {
    let mut seen = FirstSeen::new(2);
    seen.plugin_reference = vec![1, 5];
    seen.weak_reference = vec![(0, 3), (1, 6)];
    seen.order_weak_references();
    assert!(seen.replaced_ir(0, 4, 8));
    // A weak referrer after the initial library read cannot undo that read,
    // even when the library and weak input share a later group boundary.
    assert!(!seen.replaced_ir(0, 2, 8));
    // IR first arriving inside the group observes its remaining inputs.
    assert!(seen.replaced_ir(1, 4, 8));
    assert!(!seen.replaced_ir(1, 4, 6));
    // A native strong referrer is not replaced by a later IR reference.
    seen.reference[1] = 2;
    assert!(!seen.replaced_ir(1, 4, 8));
    // An already weak name upgraded by the IR keeps its new nonweak flag.
    seen.weak_reference = vec![(0, 0)];
    assert!(!seen.replaced_ir(0, 4, 8));
    assert!(!FirstSeen::new(1).replaced_ir(0, 4, 8));
}
