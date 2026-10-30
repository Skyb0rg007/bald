use bald_relink_cost::{Cost, History, work};
const WORK: u64 = 1 << 20;
fn cost(ns: u64) -> Cost {
    Cost { wall: ns, cpu: ns }
}
fn full_heavy() -> History {
    let mut history = History {
        executable: 7,
        arguments: 9,
        ..History::default()
    };
    for _ in 0..32 {
        history.observe(WORK, cost(10_000_000), cost(4_000_000), false, false);
    }
    history
}
#[test]
fn requires_observed_payback_in_both_resources() {
    let mut h = full_heavy();
    assert!(h.skip_pays(WORK, cost(100_000), 0));
    assert!(!h.skip_pays(WORK, cost(4_000_000), 0));
    assert!(!h.skip_pays(WORK, cost(0), WORK));
    h.refresh.cpu = 1;
    assert!(!h.skip_pays(WORK, cost(0), 0));
    h = full_heavy();
    h.refresh.wall = 1;
    assert!(!h.skip_pays(WORK, cost(0), 0));
}
#[test]
fn unknown_cheap_refresh_and_fast_heavy_workloads_prepare() {
    assert!(!History::default().skip_pays(WORK, cost(0), 0));
    let mut h = full_heavy();
    h.refresh = cost(100_000);
    assert!(!h.skip_pays(WORK, cost(0), 0));
    h = full_heavy();
    for _ in 0..16 {
        h.observe(WORK, cost(100_000), cost(0), true, false);
    }
    assert!(!h.skip_pays(WORK, cost(0), 0));
}

#[test]
fn expensive_successful_patches_can_outweigh_a_measured_full_execution() {
    let mut h = History::default();
    h.observe(WORK, cost(10_000_000), cost(2_000_000), false, false);
    for _ in 0..7 {
        h.observe(WORK, cost(20_000_000), cost(0), true, false);
        assert!(!h.skip_pays(WORK, cost(100_000), 0));
    }
    h.observe(WORK, cost(20_000_000), cost(0), true, false);
    assert!(h.skip_pays(WORK, cost(100_000), 0));
    let mut cheap_cpu = h.clone();
    cheap_cpu.fast.cpu = 1_000_000;
    assert!(!cheap_cpu.skip_pays(WORK, cost(100_000), 0));
    h.observe(WORK, cost(30_000_000), cost(0), false, true);
    assert!(!h.skip_pays(WORK, cost(100_000), 0));
}

#[test]
fn patches_never_supply_their_own_cold_baseline() {
    let mut h = History::default();
    for _ in 0..16 {
        h.observe(WORK, cost(20_000_000), cost(0), true, false);
    }
    assert!(!h.skip_pays(WORK, cost(0), 0));
    let mut h = History::default();
    h.observe(WORK, cost(10_000_000), cost(2_000_000), false, false);
    for _ in 0..16 {
        h.observe(WORK, cost(1_000_000), cost(0), true, false);
    }
    assert!(!h.skip_pays(WORK, cost(0), 0));
}
#[test]
fn a_slow_cold_sample_is_respected_before_and_after_preparation() {
    let mut h = full_heavy();
    h.observe(WORK, cost(20_000_000), cost(0), false, true);
    assert!(h.skipped);
    assert!(!h.skip_pays(WORK, cost(0), 0));
    h.observe(WORK, cost(10_000_000), cost(4_000_000), false, false);
    assert!(!h.skipped);
    assert!(!h.skip_pays(WORK, cost(0), 0));
}
#[test]
fn scopes_corruption_truncation_and_unbounded_records_are_rejected() {
    let h = full_heavy();
    let bytes = h.encode();
    assert_eq!(History::decode(&bytes, 7, 9).unwrap().encode(), bytes);
    assert!(History::decode(&bytes, 8, 9).is_none());
    assert!(History::decode(&bytes, 7, 8).is_none());
    for i in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[i] ^= 1;
        assert!(History::decode(&bad, 7, 9).is_none(), "{i}");
        assert!(History::decode(&bytes[..i], 7, 9).is_none());
    }
    let mut extra = bytes;
    extra.push(0);
    assert!(History::decode(&extra, 7, 9).is_none());
}
#[test]
fn bounds_and_scaling_are_saturating() {
    let h = full_heavy();
    assert!(h.skip_pays(16 * WORK, cost(100_000), 0));
    assert_eq!(work(u64::MAX, usize::MAX), u64::MAX);
    assert_eq!(cost(u64::MAX).scale(u64::MAX, 1), cost(u64::MAX));
    assert_eq!(cost(u64::MAX).plus(cost(1)), cost(u64::MAX));
    let mut h = h;
    for _ in 0..128 {
        h.observe(WORK, cost(1), cost(0), true, false);
    }
    assert_eq!(h.samples, 64);
    assert_eq!(h.outcomes.count_ones(), 64);
    assert!(!h.skip_pays(u64::MAX, cost(0), 0));
}

#[test]
fn failed_probe_cost_and_cooldown_prevent_repeated_speculation() {
    let mut h = full_heavy();
    h.record_probe(WORK, cost(5_000_000));
    assert!(!h.skip_pays(WORK, h.probe_cost(WORK), 0));
    h.cooldown = 8;
    for _ in 0..8 {
        assert!(!h.skip_pays(WORK, cost(0), 0));
        h.observe(WORK, cost(10_000_000), cost(4_000_000), false, false);
    }
    assert!(h.skip_pays(WORK, cost(0), 0));
    assert!(!h.skip_pays(WORK, h.probe_cost(WORK), 0));
    assert_eq!(
        History::decode(&h.encode(), 7, 9).unwrap().probe_cost(WORK),
        cost(5_000_000)
    );
}

#[test]
fn profitable_consecutive_cold_execution_can_remain_profitable() {
    let mut h = full_heavy();
    h.observe(WORK, cost(9_000_000), cost(0), false, true);
    assert!(h.skipped);
    assert!(h.skip_pays(WORK, cost(100_000), 0));
}

#[test]
fn recovery_is_a_potential_fast_phase_shift_not_another_cold_full_sample() {
    let mut h = full_heavy();
    h.observe(WORK, cost(10_000_000), cost(4_000_000), false, false);
    let full = h.full;
    h.record_recovery();
    assert_eq!((h.samples, h.full_samples, h.outcomes), (1, 0, 1));
    assert_eq!(h.full, full);
    assert_eq!(h.fast, Cost::default());
    assert!(!h.skip_pays(WORK, cost(0), 0));
}
