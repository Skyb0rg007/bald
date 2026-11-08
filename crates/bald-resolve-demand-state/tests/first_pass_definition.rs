use bald_resolve_demand_state::{FirstSeen, PluginRescan};

#[test]
fn only_pre_codegen_queries_can_use_arrivals_as_first_pass_settlement() {
    let mut seen = FirstSeen::new(1);
    let mut policy = PluginRescan { inputs: 0..0, boundary: 4, names: Vec::new(), original: Default::default() };
    assert!(!seen.settled_before_plugin(Some(0), Some(&policy)));
    seen.definition[0] = 3;
    assert!(seen.settled_before_plugin(Some(0), Some(&policy)));
    assert!(!seen.settled_before_plugin(None, Some(&policy)));
    assert!(!seen.settled_before_plugin(Some(0), None));
    policy.inputs = 1..2;
    assert!(!seen.settled_before_plugin(Some(0), Some(&policy)), "early arrival may be a new generated/archive load");
    policy.inputs = 0..0;
    policy.boundary = 3;
    assert!(!seen.settled_before_plugin(Some(0), Some(&policy)));
}
