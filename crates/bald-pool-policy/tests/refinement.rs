use bald_pool_policy::{ExpandedWorkload, PRODUCTION, SinglePoolWorkload, Workload};

#[test]
fn late_and_archive_refinements_are_stable() {
    let late = PRODUCTION
        .automatic_route(
            Workload {
                command_inputs: 300,
                estimated_bytes: Some(12 << 20),
            },
            48,
        )
        .unwrap()
        .late_post
        .unwrap();
    assert!(!late.applies(335, 1_024, 64 << 20));
    assert!(!late.applies(336, 1_023, 64 << 20));
    assert!(!late.applies(336, 1_024, (64 << 20) - 1));
    assert!(late.applies(336, 1_024, 64 << 20));
    assert!(!late.applies(300, 1_023, 256 << 20));
    assert!(late.applies(300, 1_024, 256 << 20));

    assert_eq!(
        PRODUCTION.expanded_refinement(
            4,
            ExpandedWorkload {
                command_inputs: 161,
                units: 1_235,
                bytes: 149 << 20,
            },
            48,
        ),
        Some(16)
    );
    for shape in [
        ExpandedWorkload {
            command_inputs: 161,
            units: 511,
            bytes: 149 << 20,
        },
        ExpandedWorkload {
            command_inputs: 161,
            units: 1_235,
            bytes: 63 << 20,
        },
    ] {
        assert_eq!(PRODUCTION.expanded_refinement(4, shape, 48), None);
    }
    assert_eq!(
        PRODUCTION.expanded_refinement(
            8,
            ExpandedWorkload {
                command_inputs: 161,
                units: 1_235,
                bytes: 149 << 20,
            },
            48,
        ),
        None
    );
}

#[test]
fn hidden_archives_refine_from_materialized_work() {
    for inputs in [3, 84, 95] {
        let shape = ExpandedWorkload {
            command_inputs: inputs,
            units: 1024,
            bytes: 64 << 20,
        };
        assert_eq!(PRODUCTION.expanded_refinement(4, shape, 32), Some(12));
        assert_eq!(PRODUCTION.expanded_refinement(4, shape, 8), Some(8));
        assert_eq!(PRODUCTION.expanded_refinement(4, shape, 4), None);
        assert_eq!(PRODUCTION.expanded_refinement(8, shape, 32), None);
        assert_eq!(
            PRODUCTION.expanded_refinement(
                4,
                ExpandedWorkload {
                    units: 1023,
                    ..shape
                },
                32
            ),
            None
        );
        assert_eq!(
            PRODUCTION.expanded_refinement(
                4,
                ExpandedWorkload {
                    bytes: (64 << 20) - 1,
                    ..shape
                },
                32
            ),
            None
        );
    }
}

#[test]
fn library_heavy_small_main_respects_work_and_capacity() {
    for (bytes, expected) in [(None, 4), (Some((24 << 20) - 1), 4), (Some(24 << 20), 12)] {
        for capacity in [2, 4, 8, 16, 32] {
            let shape = SinglePoolWorkload {
                workload: Workload {
                    command_inputs: 84,
                    estimated_bytes: bytes,
                },
                two_direct_files: false,
                small_dynamic_link: true,
            };
            assert_eq!(
                PRODUCTION.single_workers(shape, capacity),
                expected.min(capacity)
            );
        }
    }
}
