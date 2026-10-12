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

#[cfg(test)]
mod tests {
    use super::arm_fresh_single_workers;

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
