use bald_performance_policy::{estimate, input};

#[test]
fn only_completely_priced_cache_resident_inputs_skip_parse_hints() {
    let policy = input::PRODUCTION;
    let budget = estimate::PRODUCTION.max_stats();
    assert!(!policy.parse_section_hints(2, Some(2 << 10)));
    assert!(!policy.parse_section_hints(budget, Some((64 << 10) - 1)));
    // Unknown and extrapolated totals cannot establish cache residency.
    assert!(policy.parse_section_hints(2, None));
    assert!(policy.parse_section_hints(budget + 1, Some(2 << 10)));
    assert!(policy.parse_section_hints(2, Some(64 << 10)));
    assert!(policy.parse_section_hints(2, Some(4 << 30)));
}
