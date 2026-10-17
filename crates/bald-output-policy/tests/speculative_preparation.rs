use bald_output_policy::memory::PRODUCTION;

#[test]
fn unpriced_budget_scales_with_available_physical_cores() {
    for (cpus, budget) in [
        (1, 32 << 20),
        (2, 64 << 20),
        (4, 128 << 20),
        (8, 256 << 20),
        (12, 384 << 20),
        (16, 512 << 20),
    ] {
        for early in [false, true] {
            for len in [1 << 30, 1536 << 20] {
                assert_eq!(
                    PRODUCTION.speculative_output_hold(len, cpus, 1, None, early),
                    Some(budget)
                );
            }
            for len in [1 << 30, 1536 << 20, 2 << 30] {
                assert_eq!(
                    PRODUCTION.speculative_output_hold(len, cpus, 2, None, early),
                    None
                );
                assert_eq!(
                    PRODUCTION.speculative_output_hold(len, cpus, 1, Some(cpus), early),
                    None
                );
            }
            for len in [0, 256 << 20, 512 << 20, (1 << 30) - 1] {
                assert_eq!(
                    PRODUCTION.speculative_output_hold(len, cpus, 1, None, early),
                    None
                );
            }
        }
        assert_eq!(
            PRODUCTION.speculative_output_hold(2 << 30, cpus, 1, None, false),
            None,
            "late-priced growing reservations must keep preparing"
        );
        assert_eq!(
            PRODUCTION.speculative_output_hold(2 << 30, cpus, 1, None, true),
            Some(budget),
            "an early exact COMDAT price can release a growing reservation"
        );
    }
    for cpus in [0, 17, 24, 32, 64, 96] {
        for early in [false, true] {
            assert_eq!(
                PRODUCTION.speculative_output_hold(1536 << 20, cpus, 1, None, early),
                None
            );
        }
    }
}
