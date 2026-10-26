//! XXH3 stripe accumulation, block scrambling and default-secret finalization.
use crate::secret::SECRET;
use std::arch::x86_64::{
    __m512i, _mm_sfence, _mm512_add_epi64, _mm512_loadu_si512, _mm512_mul_epu32, _mm512_set1_epi64,
    _mm512_shuffle_epi32, _mm512_slli_epi64, _mm512_srli_epi64, _mm512_storeu_si512,
    _mm512_stream_si512, _mm512_xor_si512,
};

#[derive(Clone, Copy)]
struct Copy {
    source: *const u8,
    dest: *mut u8,
    len: usize,
}

const P1: u64 = 0x9e3779b185ebca87;
const P2: u64 = 0xc2b2ae3d27d4eb4f;

#[inline]
#[target_feature(enable = "avx512f")]
unsafe fn stripe(
    acc: __m512i,
    data: *const u8,
    secret: *const u8,
    copy: Copy,
    nt: bool,
) -> __m512i {
    // SAFETY: the caller provides two readable 64-byte stripes.
    let data_pointer = data;
    let (data, secret) = unsafe {
        (
            _mm512_loadu_si512(data.cast()),
            _mm512_loadu_si512(secret.cast()),
        )
    };
    // SAFETY: the subtraction rejects stripes before the source. Every
    // accepted 64-byte read/write is bounded; destination+at is 64-aligned.
    unsafe {
        let at = (data_pointer as usize).wrapping_sub(copy.source as usize) & !63;
        if nt && at <= copy.len.saturating_sub(64) && copy.len >= 64 {
            let bytes = _mm512_loadu_si512(copy.source.add(at).cast());
            _mm512_stream_si512(copy.dest.add(at).cast(), bytes);
        }
    }
    let keyed = _mm512_xor_si512(data, secret);
    let product = _mm512_mul_epu32(keyed, _mm512_srli_epi64::<32>(keyed));
    let swapped = _mm512_shuffle_epi32::<0x4e>(data);
    _mm512_add_epi64(_mm512_add_epi64(acc, swapped), product)
}

#[target_feature(enable = "avx512f")]
pub(super) unsafe fn copy_hash(data: &[u8], body: usize, output: &mut [u8]) -> u128 {
    assert!(data.len() > 240 && body + output.len() + 64 <= data.len());
    let leading = ((64 - (output.as_ptr() as usize & 63)) & 63).min(output.len());
    let copy = Copy {
        source: unsafe { data.as_ptr().add(body + leading) },
        dest: unsafe { output.as_mut_ptr().add(leading) },
        len: output.len() - leading,
    };
    let mut lanes: [u64; 8] = [
        0xc2b2ae3d,
        P1,
        P2,
        0x165667b19e3779f9,
        0x85ebca77c2b2ae63,
        0x85ebca77,
        0x27d4eb2f165667c5,
        0x9e3779b1,
    ];
    // SAFETY: lanes and the scramble secret both contain exactly 64 bytes.
    let mut acc = unsafe { _mm512_loadu_si512(lanes.as_ptr().cast()) };
    let scramble = unsafe { _mm512_loadu_si512(SECRET.as_ptr().add(128).cast()) };
    let prime = _mm512_set1_epi64(0x9e3779b1);
    let blocks = (data.len() - 1) / 1024;
    for block in 0..blocks {
        for i in 0..16 {
            // SAFETY: a complete block supplies 16 stripes; secret offsets
            // 0..=120 each leave at least 64 readable bytes.
            acc = unsafe {
                stripe(
                    acc,
                    data.as_ptr().add(block * 1024 + i * 64),
                    SECRET.as_ptr().add(i * 8),
                    copy,
                    true,
                )
            };
        }
        acc = _mm512_xor_si512(acc, _mm512_srli_epi64::<47>(acc));
        acc = _mm512_xor_si512(acc, scramble);
        let low = _mm512_mul_epu32(acc, prime);
        let high = _mm512_mul_epu32(_mm512_srli_epi64::<32>(acc), prime);
        acc = _mm512_add_epi64(low, _mm512_slli_epi64::<32>(high));
    }
    let at = blocks * 1024;
    for i in 0..(data.len() - 1 - at) / 64 {
        // SAFETY: these are the complete remaining stripes, bounded above
        // by 15; each secret offset leaves a complete 64-byte stripe.
        acc = unsafe {
            stripe(
                acc,
                data.as_ptr().add(at + i * 64),
                SECRET.as_ptr().add(i * 8),
                copy,
                true,
            )
        };
    }
    // SAFETY: the input exceeds 240 bytes, and secret[121..185] is in bounds.
    acc = unsafe {
        stripe(
            acc,
            data.as_ptr().add(data.len() - 64),
            SECRET.as_ptr().add(121),
            copy,
            false,
        )
    };
    // SAFETY: the eight lanes supply 64 writable bytes.
    unsafe { _mm512_storeu_si512(lanes.as_mut_ptr().cast(), acc) };
    _mm_sfence();
    output[..leading].copy_from_slice(&data[body..body + leading]);
    let tail = leading + (copy.len & !63);
    let end = body + output.len();
    output[tail..].copy_from_slice(&data[body + tail..end]);
    let low = merge(&lanes, 11, (data.len() as u64).wrapping_mul(P1));
    let high = merge(&lanes, 117, !(data.len() as u64).wrapping_mul(P2));
    u128::from(low) | (u128::from(high) << 64)
}

fn merge(lanes: &[u64; 8], start: usize, mut sum: u64) -> u64 {
    for i in 0..4 {
        let word = |offset| u64::from_le_bytes(SECRET[offset..offset + 8].try_into().unwrap());
        let a = lanes[2 * i] ^ word(start + 16 * i);
        let b = lanes[2 * i + 1] ^ word(start + 16 * i + 8);
        let product = u128::from(a) * u128::from(b);
        sum = sum.wrapping_add(product as u64 ^ (product >> 64) as u64);
    }
    sum ^= sum >> 37;
    sum = sum.wrapping_mul(0x165667919e3779f9);
    sum ^ (sum >> 32)
}
