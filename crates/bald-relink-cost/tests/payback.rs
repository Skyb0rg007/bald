use bald_relink_cost::{Cost, History, work};
const WORK: u64 = 1 << 20;
fn cost(ns: u64) -> Cost {
    Cost { wall: ns, cpu: ns }
}
fn seal(bytes: &mut [u8]) {
    let at = bytes.len() - 8;
    let check = bytes[..at].iter().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    });
    bytes[at..].copy_from_slice(&check.to_le_bytes());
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
    for _ in 0..2 {
        h.observe(WORK, cost(20_000_000), cost(0), true, false);
        assert!(!h.skip_pays(WORK, cost(100_000), 0));
    }
    // Three expensive patches may establish a loss before eight samples.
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
fn early_patch_advice_requires_three_real_consistent_samples_in_both_resources() {
    let mut h = History::default();
    h.observe(WORK, cost(10_000_000), cost(2_000_000), false, false);
    for _ in 0..2 {
        h.observe(WORK, cost(30_000_000), cost(0), true, false);
        assert!(!h.skip_pays(WORK, cost(100_000), 0));
    }
    h.observe(
        WORK,
        Cost {
            wall: 30_000_000,
            cpu: 1_000_000,
        },
        cost(0),
        true,
        false,
    );
    assert!(!h.skip_pays(WORK, cost(100_000), 0));
    for _ in 0..2 {
        h.observe(WORK, cost(30_000_000), cost(0), true, false);
        assert!(!h.skip_pays(WORK, cost(100_000), 0));
    }
    h.observe(WORK, cost(30_000_000), cost(0), true, false);
    assert!(h.skip_pays(WORK, cost(100_000), 0));
    assert!(!h.skip_pays(WORK, cost(25_000_000), 0));
    assert!(!h.skip_pays(WORK, cost(100_000), 3 * WORK));
}

#[test]
fn newly_cheap_patches_override_old_expensive_full_preparations() {
    let mut h = History::default();
    for _ in 0..32 {
        h.observe(WORK, cost(10_000_000), cost(50_000_000), false, false);
    }
    assert!(h.skip_pays(WORK, cost(100_000), 0));
    for _ in 0..3 {
        h.observe(WORK, cost(1_000_000), cost(0), true, false);
        assert!(!h.skip_pays(WORK, cost(100_000), 0));
    }
}

#[test]
fn early_cold_execution_preserves_its_cost_evidence_until_recovery() {
    let mut full = History::default();
    for _ in 0..3 {
        full.observe(WORK, cost(10_000_000), cost(50_000_000), false, false);
    }
    assert!(full.skip_pays(WORK, cost(100_000), 0));
    let mut patches = History::default();
    patches.observe(WORK, cost(10_000_000), cost(2_000_000), false, false);
    for _ in 0..3 {
        patches.observe(WORK, cost(30_000_000), cost(0), true, false);
    }
    assert!(patches.skip_pays(WORK, cost(100_000), 0));
    let mut aged = patches.clone();
    for _ in 0..62 {
        aged.observe(WORK, cost(10_000_000), cost(0), false, true);
    }
    assert!(!aged.skip_pays(WORK, cost(100_000), 0));
    for mut h in [full, patches] {
        for _ in 0..8 {
            h.observe(WORK, cost(10_000_000), cost(0), false, true);
            assert!(h.skip_pays(WORK, cost(100_000), 0));
            h = History::decode(&h.encode(), h.executable, h.arguments).unwrap();
        }
        h.record_recovery();
        assert!(!h.skip_pays(WORK, cost(100_000), 0));
        assert!(!h.patch_episode);
    }
}

#[test]
fn early_patch_episodes_roundtrip_and_reset_on_full_cold_and_recovery() {
    let mut h = History {
        executable: 7,
        arguments: 9,
        ..History::default()
    };
    h.observe(WORK, cost(10_000_000), cost(2_000_000), false, false);
    for _ in 0..3 {
        h.observe(WORK, cost(30_000_000), cost(0), true, false);
    }
    assert!(
        History::decode(&h.encode(), 7, 9)
            .unwrap()
            .skip_pays(WORK, cost(100_000), 0)
    );
    let mut legacy = h.encode();
    legacy[..8].copy_from_slice(&0x324c4f50444c4142u64.to_le_bytes());
    seal(&mut legacy);
    assert!(History::decode(&legacy, 7, 9).is_none());
    let mut invalid_flags = h.encode();
    invalid_flags[7 * 8..8 * 8].copy_from_slice(&4u64.to_le_bytes());
    seal(&mut invalid_flags);
    assert!(History::decode(&invalid_flags, 7, 9).is_none());
    let mut missing = h.clone();
    missing.evidence = Default::default();
    assert!(!missing.skip_pays(WORK, cost(100_000), 0));
    for (fast, cold) in [(false, false), (false, true)] {
        let mut next = h.clone();
        next.observe(WORK, cost(10_000_000), cost(2_000_000), fast, cold);
        for _ in 0..2 {
            next.observe(WORK, cost(30_000_000), cost(0), true, false);
            assert!(!next.skip_pays(WORK, cost(100_000), 0));
        }
        next.observe(WORK, cost(30_000_000), cost(0), true, false);
        assert!(next.skip_pays(WORK, cost(100_000), 0));
    }
    h.record_recovery();
    for _ in 0..2 {
        h.observe(WORK, cost(30_000_000), cost(0), true, false);
        assert!(!h.skip_pays(WORK, cost(100_000), 0));
    }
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

#[test]
fn early_learning_adapts_to_the_observed_margin() {
    for (refresh, expected_samples) in [(50_000_000, 3), (6_000_000, 5), (4_000_000, 8)] {
        let mut h = History::default();
        h.record_probe(WORK, cost(100_000));
        let first = (1..=8).find(|_| {
            h.observe(WORK, cost(10_000_000), cost(refresh), false, false);
            h.skip_pays(WORK, cost(100_000), 0)
        });
        assert_eq!(first, Some(expected_samples));
    }
}

#[test]
fn early_learning_charges_variation_cpu_probes_and_recovery() {
    let mut h = History::default();
    for _ in 0..3 {
        h.observe(WORK, cost(10_000_000), cost(50_000_000), false, false);
    }
    assert!(h.skip_pays(WORK, cost(100_000), 0));
    assert!(!h.skip_pays(WORK, cost(20_000_000), 0));
    let mut reusable = History::default();
    reusable.record_probe(WORK, cost(100_000));
    for _ in 0..3 {
        reusable.observe(WORK, cost(10_000_000), cost(15_000_000), false, false);
    }
    assert!(reusable.skip_pays(WORK, cost(100_000), 0));
    assert!(!reusable.skip_pays(WORK, cost(100_000), WORK));
    let mut cpu_cheap = History::default();
    for _ in 0..3 {
        cpu_cheap.observe(
            WORK,
            cost(10_000_000),
            Cost {
                wall: 50_000_000,
                cpu: 1,
            },
            false,
            false,
        );
    }
    assert!(!cpu_cheap.skip_pays(WORK, cost(0), 0));
    // A slow execution or cheap refresh outlier widens the cost envelope.
    for (execution, refresh) in [(40_000_000, 50_000_000), (10_000_000, 1)] {
        let mut noisy = h.clone();
        noisy.observe(WORK, cost(execution), cost(refresh), false, false);
        assert!(!noisy.skip_pays(WORK, cost(0), 0));
    }
    let mut recovered = h.clone();
    recovered.record_recovery();
    for _ in 0..3 {
        recovered.observe(WORK, cost(10_000_000), cost(50_000_000), false, false);
    }
    assert!(!recovered.skip_pays(WORK, cost(0), 0));
    h.observe(WORK, cost(1), cost(0), true, false);
    assert!(!h.skip_pays(WORK, cost(0), 0));
}

#[test]
fn early_evidence_roundtrips_and_old_or_empty_evidence_cannot_route_early() {
    let mut h = History {
        executable: 7,
        arguments: 9,
        ..History::default()
    };
    for _ in 0..3 {
        h.observe(WORK, cost(10_000_000), cost(50_000_000), false, false);
    }
    let bytes = h.encode();
    let decoded = History::decode(&bytes, 7, 9).unwrap();
    assert!(decoded.skip_pays(WORK, cost(100_000), 0));
    assert!(History::decode(&bytes[..160], 7, 9).is_none());
    let mut bad = bytes;
    // Even with a matching checksum, an empty sample window cannot justify
    // early cold execution. Advice remains scoped and safely defaults to full.
    bad[19 * 8..31 * 8].fill(0);
    seal(&mut bad);
    assert!(
        !History::decode(&bad, 7, 9)
            .unwrap()
            .skip_pays(WORK, cost(0), 0)
    );
}

#[test]
fn evidence_follows_recent_preparations_and_recovery_discards_old_samples() {
    let mut h = History::default();
    h.observe(WORK, cost(40_000_000), cost(1), false, false);
    for _ in 0..2 {
        h.observe(WORK, cost(10_000_000), cost(50_000_000), false, false);
    }
    assert!(!h.skip_pays(WORK, cost(0), 0));
    h.observe(WORK, cost(10_000_000), cost(50_000_000), false, false);
    assert!(h.skip_pays(WORK, cost(0), 0));
    h.record_recovery();
    // Old cheap execution / expensive refresh samples cannot survive reset.
    for _ in 0..3 {
        h.observe(WORK, cost(10_000_000), cost(1), false, false);
    }
    assert!(!h.skip_pays(WORK, cost(0), 0));
}

#[test]
fn unknown_probe_cost_is_reserved_and_early_failure_cannot_delay_mature_learning() {
    let mut h = History::default();
    for _ in 0..3 {
        h.observe(WORK, cost(10_000_000), cost(10_000_000), false, false);
    }
    assert!(!h.skip_pays(WORK, cost(0), 0));
    h.record_probe(WORK, cost(100_000));
    assert!(h.skip_pays(WORK, cost(100_000), 0));
    for samples in 3..8 {
        let mut delayed = h.clone();
        delayed.full_samples = samples;
        delayed.samples = samples;
        delayed.defer_probe();
        assert!(delayed.cooldown <= 2);
        for _ in samples..8 {
            delayed.observe(WORK, cost(10_000_000), cost(10_000_000), false, false);
        }
        assert_eq!(delayed.cooldown, 0);
        assert!(delayed.skip_pays(WORK, cost(100_000), 0));
    }
    h.full_samples = 8;
    h.samples = 8;
    h.defer_probe();
    assert_eq!(h.cooldown, 8);
}
