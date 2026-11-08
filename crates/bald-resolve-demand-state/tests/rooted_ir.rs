use bald_resolve_demand_state::FirstSeen;

#[test]
fn only_a_live_strong_ir_demand_supplies_the_rooted_regular_flag() {
    for (name, ir, definition, weak, expected) in [
        ("strong prior IR", 0, usize::MAX, None, 0),
        ("no strong IR / weak declaration", usize::MAX, usize::MAX, None, usize::MAX),
        ("definition before library", 0, 1, None, usize::MAX),
        ("native weak replaces IR", 0, usize::MAX, Some(1), usize::MAX),
        ("IR read after library", 3, usize::MAX, None, usize::MAX),
    ] {
        let mut seen = FirstSeen::new(1);
        seen.plugin_reference = vec![ir];
        seen.definition[0] = definition;
        if let Some(position) = weak {
            seen.weak_reference.push((0, position));
        }
        seen.root_ir_reference(0, 2);
        assert_eq!(seen.reference[0], expected, "{name}");
        assert_eq!(seen.plugin_reference, [ir], "original IR chronology is retained");
    }
}
