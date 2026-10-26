use std::arch::x86_64::{_mm_sfence, _mm512_loadu_si512, _mm512_stream_si512};

/// Caller proves AVX512F support and equally sized, disjoint byte slices.
#[target_feature(enable = "avx512f")]
pub(super) unsafe fn copy(dst: &mut [u8], src: &[u8]) {
    let len = src.len();
    let leading = ((64 - (dst.as_ptr() as usize & 63)) & 63).min(len);
    dst[..leading].copy_from_slice(&src[..leading]);
    let mut at = leading;
    // SAFETY: the prefix aligns dst+at to 64 bytes. Both loops require a
    // complete stripe in both equal-length slices. Full cache-line writes
    // are disjoint from the ordinary prefix and tail copies.
    unsafe {
        while len - at >= 256 {
            for lane in 0..4 {
                let offset = at + lane * 64;
                let value = _mm512_loadu_si512(src.as_ptr().add(offset).cast());
                _mm512_stream_si512(dst.as_mut_ptr().add(offset).cast(), value);
            }
            at += 256;
        }
        while len - at >= 64 {
            let value = _mm512_loadu_si512(src.as_ptr().add(at).cast());
            _mm512_stream_si512(dst.as_mut_ptr().add(at).cast(), value);
            at += 64;
        }
    }
    // Complete the weakly ordered streaming stores before subsequent output
    // repairs, checksums, or publication observe this copy.
    _mm_sfence();
    dst[at..].copy_from_slice(&src[at..]);
}
