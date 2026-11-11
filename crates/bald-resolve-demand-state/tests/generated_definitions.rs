use bald_resolve_demand_state::{FirstSeen, PluginRescan};

#[test]
fn generated_weak_definitions_do_not_settle_other_generated_objects_regular_uses() {
    let policy = PluginRescan { inputs: 1..3, boundary: 7, names: Vec::new(), original: Default::default() };
    for (label, definition, strong, reference, expected) in [
        ("generated weak and generated strong reference", 2, usize::MAX, 1, usize::MAX),
        ("no surviving generated reference", 2, usize::MAX, usize::MAX, 2),
        ("native reference", 2, usize::MAX, 4, 2),
        ("earlier native weak definition", 0, usize::MAX, 1, 0),
        ("generated strong definition", 2, 2, 1, 2),
        ("native strong definition", 2, 4, 1, 4),
    ] {
        let mut seen = FirstSeen::new(1);
        seen.definition[0] = definition;
        seen.strong_definition[0] = strong;
        seen.reference[0] = reference;
        assert_eq!(seen.definition_at(0, Some(&policy)), expected, "{label}");
        assert_eq!(seen.definition_at(0, None), definition, "ordinary read: {label}");
    }
}
