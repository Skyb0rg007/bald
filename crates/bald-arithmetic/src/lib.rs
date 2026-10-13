use std::ops::Range;

/// Align `value` to a nonzero power of two.
///
/// A malformed input's addresses or alignments can push this past
/// `u64::MAX`; it wraps in every build, as release builds always did, rather
/// than panicking in debug ones. Callers that must not wrap check sizes first.
#[inline(always)]
pub const fn align_up_pow2(value: u64, alignment: u64) -> u64 {
    debug_assert!(alignment.is_power_of_two());
    value.wrapping_add(alignment - 1) & !(alignment - 1)
}

/// Align with the wrapping arithmetic required by linker-script expressions.
#[inline(always)]
pub const fn wrapping_align_up_pow2(value: u64, alignment: u64) -> u64 {
    debug_assert!(alignment.is_power_of_two());
    value.wrapping_add(alignment - 1) & !(alignment - 1)
}

/// Checked power-of-two alignment for values originating at input boundaries.
#[inline(always)]
pub const fn checked_align_up_pow2(value: u64, alignment: u64) -> Option<u64> {
    if !alignment.is_power_of_two() {
        return None;
    }
    match value.checked_add(alignment - 1) {
        Some(aligned) => Some(aligned & !(alignment - 1)),
        None => None,
    }
}

/// Checked alignment for formats whose alignment is not necessarily a power
/// of two (notably PE file and section layout).
#[inline(always)]
pub const fn checked_align_up(value: u64, alignment: u64) -> Option<u64> {
    if alignment == 0 {
        return None;
    }
    // Add only the missing remainder: adding `alignment - 1` first would
    // overflow for an already-aligned value near u64::MAX.
    match value % alignment {
        0 => Some(value),
        remainder => value.checked_add(alignment - remainder),
    }
}

#[inline(always)]
pub const fn checked_range(start: usize, width: usize) -> Option<Range<usize>> {
    match start.checked_add(width) {
        Some(end) => Some(start..end),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_of_two_alignment() {
        assert_eq!(align_up_pow2(17, 16), 32);
        assert_eq!(checked_align_up_pow2(16, 16), Some(16));
        assert_eq!(checked_align_up_pow2(17, 3), None);
        assert_eq!(checked_align_up_pow2(u64::MAX, 2), None);
    }

    #[test]
    fn general_alignment() {
        assert_eq!(checked_align_up(17, 10), Some(20));
        assert_eq!(checked_align_up(17, 0), None);
        assert_eq!(checked_align_up(u64::MAX, 2), None);
        // The largest multiple of a non-power-of-two alignment is in range.
        let top = u64::MAX / 10 * 10;
        assert_eq!(checked_align_up(top, 10), Some(top));
        assert_eq!(checked_align_up(top - 9, 10), Some(top));
        assert_eq!(checked_align_up(top + 1, 10), None);
        assert_eq!(checked_align_up(u64::MAX, u64::MAX), Some(u64::MAX));
        for value in 0..200 {
            for alignment in 1..40 {
                assert_eq!(
                    checked_align_up(value, alignment),
                    Some(value.div_ceil(alignment) * alignment)
                );
            }
        }
    }

    #[test]
    fn range_overflow() {
        assert_eq!(checked_range(4, 3), Some(4..7));
        assert_eq!(checked_range(usize::MAX, 1), None);
    }
}
