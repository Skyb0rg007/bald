//! Skip identical GNU member offsets; equality does not depend on byte order.
pub(super) fn end<const WIDTH: usize>(bytes: &[u8], first: usize) -> usize {
    let pattern = &bytes[first * WIDTH..(first + 1) * WIDTH];
    let mut at = (first + 1) * WIDTH;
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::x86_64::{_mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi32, _mm_set1_epi64x};
        // SAFETY: SSE2 is mandatory on x86-64. The only callers use four-
        // and eight-byte words, proven readable by the checked offset table.
        let wanted = unsafe {
            if WIDTH == 4 {
                _mm_set1_epi32(i32::from_ne_bytes(pattern.try_into().expect("GNU offset width")))
            } else {
                _mm_set1_epi64x(i64::from_ne_bytes(pattern.try_into().expect("GNU offset width")))
            }
        };
        while bytes.len() - at >= 16 {
            // SAFETY: the loop bounds the complete unaligned16-byte load.
            let equal =
                unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_loadu_si128(bytes.as_ptr().add(at).cast()), wanted)) };
            if equal != 0xffff {
                break;
            }
            at += 16;
        }
    }
    // This also handles the at most three matching words before a SIMD
    // mismatch, and is the complete implementation on other host targets.
    while bytes.len() - at >= WIDTH && &bytes[at..at + WIDTH] == pattern {
        at += WIDTH;
    }
    at / WIDTH
}
