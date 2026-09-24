use super::*;
use std::cell::Cell;

#[test]
fn small_dynamic_links_require_a_complete_tiny_object_set() {
    assert!(is_small_dynamic_link(23, 14, 9, 565_312));
    assert!(!is_small_dynamic_link(97, 14, 9, 565_312));
    // Start/end files plus one object is enough; fewer is not a driver link.
    assert!(is_small_dynamic_link(17, 7, 10, 775_024));
    assert!(is_small_dynamic_link(11, 6, 5, 565_312));
    assert!(!is_small_dynamic_link(23, 5, 9, 565_312));
    assert!(!is_small_dynamic_link(23, 14, 3, 565_312));
    assert!(!is_small_dynamic_link(
        23,
        14,
        9,
        ESTIMATE_POLICY.small_dynamic_max_direct_bytes()
    ));
}

#[test]
fn archive_rescue_requires_both_head_density_and_endpoint_bytes() {
    let head = 32 * (36 << 10);
    assert_eq!(
        archive_rescue_estimate(143, 14 << 20, 6 << 20, head, 32, |_| 400 << 10),
        None
    );
    assert_eq!(
        archive_rescue_estimate(143, 14 << 20, 6 << 20, head, 32, |_| 800 << 10),
        Some(head + 32 * (800 << 10))
    );
    assert_eq!(
        archive_rescue_estimate(143, 14 << 20, 2 << 20, 32 * (31 << 10), 32, |_| 1 << 20,),
        None
    );
}

#[test]
fn archive_rescue_stays_behind_the_existing_policy() {
    let probes = Cell::new(0);
    let result = archive_rescue_estimate(300, 12 << 20, 3 << 20, 32 * (64 << 10), 32, |_| {
        probes.set(probes.get() + 1);
        1 << 20
    });
    assert_eq!(result, None);
    assert_eq!(probes.get(), 0);
}

#[test]
fn giant_output_reservation_tracks_total_input_volume() {
    assert_eq!(MEMORY_POLICY.layout_prepopulate_mib(1 << 30), 448);
    assert_eq!(MEMORY_POLICY.layout_prepopulate_mib(2300 << 20), 1024);
    assert_eq!(MEMORY_POLICY.layout_prepopulate_mib(3 << 30), 1024);
    assert_eq!(MEMORY_POLICY.layout_prepopulate_mib(4600 << 20), 1792);
    assert_eq!(MEMORY_POLICY.layout_prepopulate_mib(23 << 30), 2048);
}

#[test]
fn front_sparse_moderate_links_use_a_bounded_reservation() {
    assert_eq!(
        MEMORY_POLICY.layout_prepopulate_mib_for_shape(395, 652_960_098, 973_568),
        80
    );
    assert_eq!(
        MEMORY_POLICY.layout_prepopulate_mib_for_shape(395, 652_960_098, 2 << 20),
        320
    );
    assert_eq!(
        MEMORY_POLICY.layout_prepopulate_mib_for_shape(500, 652_960_098, 973_568),
        320
    );
    assert_eq!(
        MEMORY_POLICY.layout_prepopulate_mib_for_shape(395, 800 << 20, 973_568),
        102
    );
    assert_eq!(
        MEMORY_POLICY.layout_prepopulate_mib_for_shape(395, 2 << 30, 973_568),
        128
    );
}

#[test]
fn output_prepopulation_requires_a_substantial_runtime_tail() {
    let probes = Cell::new(0);
    assert_eq!(
        MEMORY_POLICY.layout_prepopulate_input_bytes(199, |_| {
            probes.set(probes.get() + 1);
            1 << 20
        }),
        None
    );
    assert_eq!(probes.get(), 0);

    probes.set(0);
    assert_eq!(
        MEMORY_POLICY.layout_prepopulate_input_bytes(300, |index| {
            probes.set(probes.get() + 1);
            if index == 299 { (96 << 20) - 1 } else { 0 }
        }),
        None
    );
    assert_eq!(probes.get(), 96);

    probes.set(0);
    assert_eq!(
        MEMORY_POLICY.layout_prepopulate_input_bytes(300, |index| {
            probes.set(probes.get() + 1);
            match index {
                0 => (64 << 20) - 1,
                299 => 128 << 20,
                _ => 0,
            }
        }),
        None
    );
    assert_eq!(probes.get(), 300);

    probes.set(0);
    assert_eq!(
        MEMORY_POLICY.layout_prepopulate_input_bytes(300, |index| {
            probes.set(probes.get() + 1);
            match index {
                0 => 64 << 20,
                299 => 128 << 20,
                _ => 0,
            }
        }),
        Some(192 << 20)
    );
    assert_eq!(probes.get(), 300);

    probes.set(0);
    assert_eq!(
        MEMORY_POLICY.layout_prepopulate_input_bytes(300, |index| {
            probes.set(probes.get() + 1);
            if index == 299 { 128 << 20 } else { 1 << 20 }
        }),
        Some(427 << 20)
    );
    assert_eq!(probes.get(), 300);
}

#[test]
fn compact_gc_links_use_a_tight_reservation() {
    assert_eq!(
        MEMORY_POLICY.compact_gc_prepopulate_mib(177, 340 << 20),
        None
    );
    assert_eq!(
        MEMORY_POLICY.compact_gc_prepopulate_mib(176, 340 << 20),
        Some(112)
    );
    assert_eq!(
        MEMORY_POLICY.compact_gc_prepopulate_mib(130, 63 << 20),
        None
    );
    assert_eq!(
        MEMORY_POLICY.compact_gc_prepopulate_mib(109, 77 << 20),
        Some(32)
    );
    assert_eq!(
        MEMORY_POLICY.compact_gc_prepopulate_mib(148, 120 << 20),
        Some(48)
    );
    assert_eq!(
        MEMORY_POLICY.compact_gc_prepopulate_mib(122, 340 << 20),
        Some(112)
    );
}

#[test]
fn moderate_gc_fallback_covers_the_restored_corpus_gap() {
    assert_eq!(
        MEMORY_POLICY.moderate_gc_prepopulate_mib(184, 461_455_822, 224_143_250),
        Some(144)
    );
    assert_eq!(
        MEMORY_POLICY.moderate_gc_prepopulate_mib(198, 467_520_102, 180_560_622),
        Some(144)
    );
    assert_eq!(
        MEMORY_POLICY.moderate_gc_prepopulate_mib(482, 487_135_910, 4_783_208),
        Some(128)
    );
    assert_eq!(
        MEMORY_POLICY.moderate_gc_prepopulate_mib(198, 460_863_182, 170_503_774),
        Some(144)
    );
    assert_eq!(
        MEMORY_POLICY.moderate_gc_prepopulate_mib(197, 382_808_574, 121_243_032),
        Some(128)
    );
    assert_eq!(
        MEMORY_POLICY.moderate_gc_prepopulate_mib(176, 460 << 20, 160 << 20),
        None
    );
    assert_eq!(
        MEMORY_POLICY.moderate_gc_prepopulate_mib(513, 460 << 20, 160 << 20),
        None
    );
    assert_eq!(
        MEMORY_POLICY.moderate_gc_prepopulate_mib(198, (320 << 20) - 1, 160 << 20),
        None
    );
}

#[test]
fn compact_archive_links_use_a_bounded_reservation() {
    assert_eq!(
        MEMORY_POLICY.compact_archive_prepopulate_mib((192 << 20) - 1),
        None
    );
    assert_eq!(
        MEMORY_POLICY.compact_archive_prepopulate_mib(268 << 20),
        Some(128)
    );
    assert_eq!(
        MEMORY_POLICY.compact_archive_prepopulate_mib(558 << 20),
        Some(192)
    );
    assert_eq!(
        MEMORY_POLICY.compact_archive_prepopulate_mib(1060 << 20),
        Some(192)
    );
}

#[test]
fn late_sparse_prepopulation_selects_moderate_live_outputs() {
    assert_eq!(
        MEMORY_POLICY.late_sparse_prepopulate_mib(255, 160 << 20, 32 << 20),
        None
    );
    assert_eq!(
        MEMORY_POLICY.late_sparse_prepopulate_mib(761, (96 << 20) - 1, 32 << 20),
        None
    );
    assert_eq!(
        MEMORY_POLICY.late_sparse_prepopulate_mib(761, 160 << 20, (24 << 20) - 1),
        None
    );
    assert_eq!(
        MEMORY_POLICY.late_sparse_prepopulate_mib(761, 160 << 20, 30 << 20),
        Some(64)
    );
    assert_eq!(
        MEMORY_POLICY.late_sparse_prepopulate_mib(1002, 160 << 20, 64 << 20),
        Some(64)
    );
    assert_eq!(
        MEMORY_POLICY.late_sparse_prepopulate_mib(1002, 160 << 20, (64 << 20) + 1),
        None
    );
}

#[test]
fn early_sparse_prepopulation_requires_exact_compact_liveness() {
    assert_eq!(
        MEMORY_POLICY.early_sparse_prepopulate_mib(false, 761, 118 << 20, 30 << 20),
        None
    );
    assert_eq!(
        MEMORY_POLICY.early_sparse_prepopulate_mib(true, 761, 118 << 20, 30 << 20),
        Some(50)
    );
    assert_eq!(
        MEMORY_POLICY.early_sparse_prepopulate_mib(true, 761, 118 << 20, (32 << 20) + 1),
        None
    );
}
