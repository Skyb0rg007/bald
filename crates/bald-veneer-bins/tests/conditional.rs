use bald_layout_merge_types::OutputSectionId;
use bald_veneer_bins::{Call, FileWalk, Origin};

#[test]
fn ppc64_conditional_reach_does_not_shorten_ordinary_branches() {
    let call = |distance: i64, origin| Call {
        out_sec: OutputSectionId::from_u32(0),
        index: 0,
        site: 0x100000,
        target: 0x100000u64.wrapping_add_signed(distance),
        origin,
    };
    for (distance, reachable) in [(32764, true), (32768, false), (-32768, true), (-32772, false)] {
        assert_eq!(call(distance, Origin::UNKNOWN_PPC64_SHORT).in_reach(1 << 25), reachable);
        assert!(call(distance, Origin::UNKNOWN).in_reach(1 << 25));
    }
    assert!(!call(4096, Origin::UNKNOWN_PPC64_SHORT).short_at_risk(false));
    assert!(call(30000, Origin::UNKNOWN_PPC64_SHORT).short_at_risk(false));
    assert_eq!(std::mem::size_of::<Origin>(), 16);
    assert_eq!(std::mem::size_of::<Call>(), 40);
}

#[test]
fn near_filter_keeps_indices_and_retains_calls_at_risk() {
    let mut walk =
        FileWalk { count: 0, far: Vec::new(), out_of_range: false, short: false, exact: true, outputs: Vec::new() };
    let call = |distance: u64, origin| Call {
        out_sec: OutputSectionId::from_u32(0),
        index: 0,
        site: 0x100000,
        target: 0x100000 + distance,
        origin,
    };
    walk.observe(call(4096, Origin::UNKNOWN_PPC64_SHORT), 1 << 25, 1 << 24, true);
    assert_eq!(walk.count, 1);
    assert!(walk.far.is_empty());
    walk.observe(call(32764, Origin::UNKNOWN_PPC64_SHORT), 1 << 25, 1 << 24, true);
    assert_eq!(walk.far[0].index, 1);
    assert!(walk.short);
    assert!(!walk.out_of_range);
    walk.observe(call(65536, Origin::UNKNOWN_PPC64_SHORT), 1 << 25, 1 << 24, true);
    assert_eq!(walk.far[1].index, 2);
    assert!(walk.out_of_range);
    walk.observe(call(100000, Origin::UNKNOWN), 1 << 25, 1 << 24, true);
    assert_eq!(walk.count, 4);
    assert_eq!(walk.far.len(), 2);
    // Retry must retain even a near conditional call, including Thumb's
    // two-byte alignment and synthetic ranges used by shared-planner tests.
    walk.observe(call(2, Origin::UNKNOWN_SHORT), 416, 0, false);
    assert_eq!(walk.far[2].index, 4);
    walk.observe(call(500, Origin::UNKNOWN_SHORT), 416, 0, true);
    assert_eq!(walk.far[3].index, 5);
}

#[test]
fn aarch64_plt32_reach_uses_signed_bytes_without_shortening_branches() {
    for (distance, reachable) in [
        (1i64 << 28, true),
        (i32::MAX as i64, true),
        (i32::MIN as i64, true),
        (i32::MAX as i64 + 1, false),
        (i32::MIN as i64 - 1, false),
    ] {
        let call = Call {
            out_sec: OutputSectionId::from_u32(0),
            index: 0,
            site: 1 << 33,
            target: (1u64 << 33).wrapping_add_signed(distance),
            origin: Origin::UNKNOWN_AARCH64_PLT32,
        };
        assert_eq!(call.in_reach(1 << 27), reachable, "distance {distance}");
        assert!(!Call { origin: Origin::UNKNOWN, ..call }.in_reach(1 << 27));
    }
}
