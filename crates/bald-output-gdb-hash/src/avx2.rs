const POWERS: [u32; 17] = {
    let mut a = [1u32; 17];
    let mut i = 1;
    while i < 17 {
        a[i] = a[i - 1].wrapping_mul(67);
        i += 1;
    }
    a
};
const BIAS: u32 = {
    let mut s = 0u32;
    let mut i = 0;
    while i < 16 {
        s = s.wrapping_add(POWERS[i]);
        i += 1;
    }
    s.wrapping_mul(113)
};
#[target_feature(enable = "avx2")]
pub(super) unsafe fn hash(name: &[u8]) -> u32 {
    use std::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_and_si128, _mm_cmpgt_epi8, _mm_cvtsi128_si32, _mm_loadu_si128,
        _mm_or_si128, _mm_set1_epi8, _mm_srli_si128, _mm256_add_epi32, _mm256_castsi256_si128,
        _mm256_cvtepu8_epi32, _mm256_extracti128_si256, _mm256_mullo_epi32, _mm256_setr_epi32,
    };
    // SAFETY: AVX2 is enabled by the caller; each load is within a full 16-byte chunk.
    unsafe {
        let p0 = _mm256_setr_epi32(
            POWERS[15] as i32,
            POWERS[14] as i32,
            POWERS[13] as i32,
            POWERS[12] as i32,
            POWERS[11] as i32,
            POWERS[10] as i32,
            POWERS[9] as i32,
            POWERS[8] as i32,
        );
        let p1 = _mm256_setr_epi32(
            POWERS[7] as i32,
            POWERS[6] as i32,
            POWERS[5] as i32,
            POWERS[4] as i32,
            POWERS[3] as i32,
            POWERS[2] as i32,
            POWERS[1] as i32,
            POWERS[0] as i32,
        );
        let (chunks, tail) = name.as_chunks::<16>();
        let mut r = 0u32;
        for block in chunks {
            let b = _mm_loadu_si128(block.as_ptr().cast::<__m128i>());
            let uppercase = _mm_and_si128(
                _mm_cmpgt_epi8(b, _mm_set1_epi8(64)),
                _mm_cmpgt_epi8(_mm_set1_epi8(91), b),
            );
            let b = _mm_or_si128(b, _mm_and_si128(uppercase, _mm_set1_epi8(32)));
            let a = _mm256_mullo_epi32(_mm256_cvtepu8_epi32(b), p0);
            let b = _mm256_mullo_epi32(_mm256_cvtepu8_epi32(_mm_srli_si128::<8>(b)), p1);
            let sum = _mm256_add_epi32(a, b);
            let sum = _mm_add_epi32(
                _mm256_castsi256_si128(sum),
                _mm256_extracti128_si256::<1>(sum),
            );
            let sum = _mm_add_epi32(sum, _mm_srli_si128::<8>(sum));
            let sum = _mm_add_epi32(sum, _mm_srli_si128::<4>(sum));
            r = r
                .wrapping_mul(POWERS[16])
                .wrapping_add((_mm_cvtsi128_si32(sum) as u32).wrapping_sub(BIAS));
        }
        for &c in tail {
            r = r
                .wrapping_mul(67)
                .wrapping_add(u32::from(c.to_ascii_lowercase()).wrapping_sub(113));
        }
        r
    }
}
