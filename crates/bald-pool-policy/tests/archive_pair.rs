use bald_pool_policy::{PRODUCTION, SinglePoolWorkload, Workload};

#[test]
fn archive_pairs_refine_only_the_narrow_priced_band() {
    for bytes in [None, Some(1 << 20), Some(4 << 20), Some(8 << 20)] {
        assert_eq!(PRODUCTION.archive_pair_workers(2, bytes, 8), None);
    }
    for bytes in [Some((1 << 20) + 1), Some((4 << 20) - 1)] {
        assert_eq!(PRODUCTION.archive_pair_workers(2, bytes, 1), None);
        assert_eq!(PRODUCTION.archive_pair_workers(2, bytes, 2), None);
        assert_eq!(PRODUCTION.archive_pair_workers(2, bytes, 3), Some(3));
        assert_eq!(PRODUCTION.archive_pair_workers(2, bytes, 8), Some(4));
        for current in [1, 3, 4, 8] {
            assert_eq!(PRODUCTION.archive_pair_workers(current, bytes, 8), None);
        }
    }
}

#[test]
fn ordinary_two_file_routes_keep_their_existing_width() {
    assert_eq!(
        PRODUCTION.single_workers(
            SinglePoolWorkload {
                workload: Workload {
                    command_inputs: 2,
                    estimated_bytes: Some(2 << 20)
                },
                two_direct_files: true,
                small_dynamic_link: false,
            },
            8
        ),
        2
    );
}
