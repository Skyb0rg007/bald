//! Exact index-name validation without searching a native name for NUL twice.
#[inline(always)]
pub(super) fn checked_name<'a>(strings: &'a [u8], offset: u32, expected: &[u8]) -> Option<&'a [u8]> {
    let bytes = strings.get(offset as usize..)?;
    let length = expected.len();
    if bytes.get(length) != Some(&0) {
        return None;
    }
    let actual = &bytes[..length];
    // Small exact comparisons stay inline: calling memcmp for each C name
    // would cost more than the NUL search this fused check replaces.
    let equal = if length > 16 {
        actual == expected
    } else if length >= 8 {
        // SAFETY: the first and last eight-byte loads are bounded by length.
        unsafe {
            actual.as_ptr().cast::<u64>().read_unaligned() == expected.as_ptr().cast::<u64>().read_unaligned()
                && actual.as_ptr().add(length - 8).cast::<u64>().read_unaligned()
                    == expected.as_ptr().add(length - 8).cast::<u64>().read_unaligned()
        }
    } else if length >= 4 {
        // SAFETY: both four-byte loads lie inside their respective names.
        unsafe {
            actual.as_ptr().cast::<u32>().read_unaligned() == expected.as_ptr().cast::<u32>().read_unaligned()
                && actual.as_ptr().add(length - 4).cast::<u32>().read_unaligned()
                    == expected.as_ptr().add(length - 4).cast::<u32>().read_unaligned()
        }
    } else if length >= 2 {
        // SAFETY: both two-byte loads lie inside their respective names.
        unsafe {
            actual.as_ptr().cast::<u16>().read_unaligned() == expected.as_ptr().cast::<u16>().read_unaligned()
                && actual[length - 1] == expected[length - 1]
        }
    } else {
        actual == expected
    };
    equal.then_some(actual)
}

#[inline(always)]
pub(super) fn next(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    #[cfg(target_arch = "x86_64")]
    if bytes.len() >= 16 {
        use core::arch::x86_64::{_mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_setzero_si128};
        // SAFETY: SSE2 is baseline and the branch bounds the complete load.
        let zeros =
            unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_loadu_si128(bytes.as_ptr().cast()), _mm_setzero_si128())) }
                as u32;
        if zeros != 0 {
            let length = zeros.trailing_zeros() as usize;
            return Some((&bytes[..length], &bytes[length + 1..]));
        }
    }
    let length = bald_input_name::find_nul(bytes)?;
    Some((&bytes[..length], &bytes[length + 1..]))
}
