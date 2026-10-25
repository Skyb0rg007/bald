//! Conservative Linux ARM routing for a fully priced, moderate large link.

/// Avoid the measured 32-worker fault/scheduling cliff for 1–2 GiB links.
/// The caller has already preserved explicit thread choices and proved the
/// complete input census. Many-object and multi-GiB links retain their route.
/// Existing outputs and explicit choices are excluded by the caller.
pub fn arm_fresh_single_workers(
    bytes: u64,
    inputs: usize,
    current_workers: usize,
) -> Option<usize> {
    (current_workers == 32
        && (512..16_384).contains(&inputs)
        && ((1 << 30)..(2 << 30)).contains(&bytes))
    .then_some(16)
}

/// Compact homogeneous SMT hosts keep the fresh byte-large route narrow.
/// Wider and hybrid hosts retain the existing link width.
pub fn fresh_route_link_workers(
    widest: usize,
    post: usize,
    cores: usize,
    siblings: usize,
    hybrid: bool,
) -> usize {
    if !hybrid && siblings > 1 && (1..=16).contains(&cores) {
        post
    } else {
        widest
    }
}

#[cfg(test)]
mod tests {
    use super::arm_fresh_single_workers;

    #[test]
    fn fresh_route_keeps_wide_and_hybrid_hosts() {
        for (cores, siblings, hybrid, expected) in [
            (16, 2, false, 12),
            (8, 2, false, 12),
            (24, 2, false, 24),
            (16, 1, false, 24),
            (16, 2, true, 24),
            (0, 2, false, 24),
        ] {
            assert_eq!(
                super::fresh_route_link_workers(24, 12, cores, siblings, hybrid),
                expected
            );
        }
    }

    #[test]
    fn only_the_measured_census_band_narrows() {
        for bytes in [1 << 30, (2 << 30) - 1] {
            for inputs in [512, 16_383] {
                assert_eq!(arm_fresh_single_workers(bytes, inputs, 32), Some(16));
            }
        }
        for bytes in [0, (1 << 30) - 1, 2 << 30, u64::MAX] {
            assert_eq!(arm_fresh_single_workers(bytes, 6_000, 32), None);
        }
        for inputs in [0, 511, 16_384, usize::MAX] {
            assert_eq!(arm_fresh_single_workers(1 << 30, inputs, 32), None);
        }
        for capacity in [0, 8, 16, 24, 31, 33, 48, 96] {
            assert_eq!(arm_fresh_single_workers(1 << 30, 6_000, capacity), None);
        }
    }
}
