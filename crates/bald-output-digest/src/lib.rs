//! Bald's output digest: the content-hash build ID, and what a relink
//! cache records of an output whose timestamps cannot prove it unchanged.

use rayon::prelude::*;

/// A build-id needs stable, well-distributed change detection, not password
/// hashing. Eight independent 128-bit streams fold 128 bytes per iteration;
/// AES-NI supplies the nonlinear byte diffusion in eight instructions and the
/// independent accumulators hide its latency. Chunks remain independently
/// hashable and can therefore overlap writing the output's metadata tail. The portable
/// AES-round fallback produces exactly the same bytes on other targets.
pub const DIGEST_CHUNK: usize = 1 << 20;
const DIGEST_LANES: usize = 8;
const DIGEST_PRIME64: u64 = 0x0000_0100_0000_01b3;
/// The digest's length: a content-hash build ID's (`bald_layout_types::BUILD_ID_LEN`).
pub const DIGEST_LEN: usize = 20;
pub type DigestPartial = [[u8; 16]; DIGEST_LANES];

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9,
    0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f,
    0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07,
    0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3,
    0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58,
    0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3,
    0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f,
    0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac,
    0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a,
    0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
    0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
    0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[inline]
fn digest_seeds(ci: usize) -> DigestPartial {
    let x = (ci as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    std::array::from_fn(|lane| {
        let a = 0x243f_6a88_85a3_08d3u64
            ^ x.rotate_left((lane * 7) as u32)
            ^ (lane as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let b = 0x1319_8a2e_0370_7344u64
            ^ x.rotate_right((lane * 9) as u32)
            ^ (lane as u64).wrapping_mul(0x94d0_49bb_1331_11eb);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&a.to_le_bytes());
        out[8..].copy_from_slice(&b.to_le_bytes());
        out
    })
}

#[inline]
fn aes_xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1b & (0u8.wrapping_sub(x >> 7)))
}

fn digest_aes_round(state: [u8; 16], key: &[u8; 16]) -> [u8; 16] {
    let mut shifted = [0u8; 16];
    for c in 0..4 {
        for r in 0..4 {
            shifted[4 * c + r] = AES_SBOX[state[4 * ((c + r) & 3) + r] as usize];
        }
    }
    let mut out = [0u8; 16];
    for c in 0..4 {
        let i = 4 * c;
        let [a, b, c_, d] = shifted[i..i + 4].try_into().unwrap();
        let all = a ^ b ^ c_ ^ d;
        out[i] = a ^ all ^ aes_xtime(a ^ b) ^ key[i];
        out[i + 1] = b ^ all ^ aes_xtime(b ^ c_) ^ key[i + 1];
        out[i + 2] = c_ ^ all ^ aes_xtime(c_ ^ d) ^ key[i + 2];
        out[i + 3] = d ^ all ^ aes_xtime(d ^ a) ^ key[i + 3];
    }
    out
}

fn digest_tail(mut h: DigestPartial, chunk: &[u8], mut off: usize) -> DigestPartial {
    let mut lane = (off / 16) & (DIGEST_LANES - 1);
    while off + 16 <= chunk.len() {
        let key: &[u8; 16] = chunk[off..off + 16].try_into().unwrap();
        h[lane] = digest_aes_round(h[lane], key);
        off += 16;
        lane = (lane + 1) & (DIGEST_LANES - 1);
    }
    if off < chunk.len() {
        let mut key = [0u8; 16];
        key[..chunk.len() - off].copy_from_slice(&chunk[off..]);
        h[lane] = digest_aes_round(h[lane], &key);
    }
    h
}

pub fn digest_chunk_scalar(ci: usize, chunk: &[u8]) -> DigestPartial {
    digest_tail(digest_seeds(ci), chunk, 0)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
/// # Safety
///
/// The caller must ensure that the current CPU supports AES-NI.
pub unsafe fn digest_chunk_aes(ci: usize, chunk: &[u8]) -> DigestPartial {
    use std::arch::x86_64::{__m128i, _mm_aesenc_si128, _mm_loadu_si128, _mm_storeu_si128};

    let mut h = digest_seeds(ci);
    let mut off = 0usize;
    // SAFETY: all vector accesses are unaligned; the loop bound proves each
    // 16-byte input load in range and `h` is exactly 128 writable bytes.
    unsafe {
        let mut s0 = _mm_loadu_si128(h[0].as_ptr().cast::<__m128i>());
        let mut s1 = _mm_loadu_si128(h[1].as_ptr().cast::<__m128i>());
        let mut s2 = _mm_loadu_si128(h[2].as_ptr().cast::<__m128i>());
        let mut s3 = _mm_loadu_si128(h[3].as_ptr().cast::<__m128i>());
        let mut s4 = _mm_loadu_si128(h[4].as_ptr().cast::<__m128i>());
        let mut s5 = _mm_loadu_si128(h[5].as_ptr().cast::<__m128i>());
        let mut s6 = _mm_loadu_si128(h[6].as_ptr().cast::<__m128i>());
        let mut s7 = _mm_loadu_si128(h[7].as_ptr().cast::<__m128i>());
        while off + 128 <= chunk.len() {
            let p = chunk.as_ptr().add(off);
            s0 = _mm_aesenc_si128(s0, _mm_loadu_si128(p.cast::<__m128i>()));
            s1 = _mm_aesenc_si128(s1, _mm_loadu_si128(p.add(16).cast::<__m128i>()));
            s2 = _mm_aesenc_si128(s2, _mm_loadu_si128(p.add(32).cast::<__m128i>()));
            s3 = _mm_aesenc_si128(s3, _mm_loadu_si128(p.add(48).cast::<__m128i>()));
            s4 = _mm_aesenc_si128(s4, _mm_loadu_si128(p.add(64).cast::<__m128i>()));
            s5 = _mm_aesenc_si128(s5, _mm_loadu_si128(p.add(80).cast::<__m128i>()));
            s6 = _mm_aesenc_si128(s6, _mm_loadu_si128(p.add(96).cast::<__m128i>()));
            s7 = _mm_aesenc_si128(s7, _mm_loadu_si128(p.add(112).cast::<__m128i>()));
            off += 128;
        }
        _mm_storeu_si128(h[0].as_mut_ptr().cast::<__m128i>(), s0);
        _mm_storeu_si128(h[1].as_mut_ptr().cast::<__m128i>(), s1);
        _mm_storeu_si128(h[2].as_mut_ptr().cast::<__m128i>(), s2);
        _mm_storeu_si128(h[3].as_mut_ptr().cast::<__m128i>(), s3);
        _mm_storeu_si128(h[4].as_mut_ptr().cast::<__m128i>(), s4);
        _mm_storeu_si128(h[5].as_mut_ptr().cast::<__m128i>(), s5);
        _mm_storeu_si128(h[6].as_mut_ptr().cast::<__m128i>(), s6);
        _mm_storeu_si128(h[7].as_mut_ptr().cast::<__m128i>(), s7);
    }
    digest_tail(h, chunk, off)
}

pub fn digest_chunk_partial(ci: usize, chunk: &[u8]) -> DigestPartial {
    #[cfg(target_arch = "x86_64")]
    // Short buffers do not amortize the wider loop's feature checks and setup.
    if chunk.len() >= 1024 && bald_x86_features::has_avx2() && std::arch::is_x86_feature_detected!("vaes") {
        // SAFETY: runtime detection proves VAES and OS-enabled YMM state.
        return unsafe { digest_x86::digest_chunk_vaes(ci, chunk) };
    }
    #[cfg(target_arch = "x86_64")]
    if bald_x86_features::has_aes() {
        // SAFETY: guarded by the runtime AES-NI test.
        return unsafe { digest_chunk_aes(ci, chunk) };
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if chunk.len() >= 128 && std::arch::is_aarch64_feature_detected!("aes") {
        // SAFETY: guarded by the runtime AES feature test.
        return unsafe { digest_arm::digest_chunk_aes(ci, chunk) };
    }
    digest_chunk_scalar(ci, chunk)
}

#[cfg(target_arch = "x86_64")]
mod digest_x86;

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod digest_arm;

/// Chunk `ci`'s partial where the file is known to hold zeros there (a hole
/// no writer fills): faulting a hole in through a mapping costs far more
/// than hashing this many zeros.
pub fn digest_zero_chunk(ci: usize) -> DigestPartial {
    static ZERO: [u8; DIGEST_CHUNK] = [0; DIGEST_CHUNK];
    digest_chunk_partial(ci, &ZERO)
}

/// The chunks below `limit` that lie wholly inside one of `ranges`, ascending
/// when the ranges are.
pub fn whole_chunks(ranges: &[(u64, u64)], limit: usize) -> Vec<usize> {
    let chunk = DIGEST_CHUNK as u64;
    ranges
        .iter()
        .flat_map(|&(start, end)| start.div_ceil(chunk)..(end / chunk).min(limit as u64))
        .map(|ci| ci as usize)
        .collect()
}

pub fn digest_partials(data: &[u8], from: usize, to: usize) -> Vec<DigestPartial> {
    let lo = (from * DIGEST_CHUNK).min(data.len());
    let hi = (to * DIGEST_CHUNK).min(data.len());
    digest_partials_from(&data[lo..hi], from)
}

/// Every chunk's partial, those of `zeros` (ascending; the file holds zeros
/// there) without reading them: the 200 MiB of room in a 700 MiB image are
/// holes, and hashing them through the mapping faulted each page in.
pub fn digest_partials_but(data: &[u8], zeros: &[usize]) -> Vec<DigestPartial> {
    let partial = |(k, chunk): (usize, &[u8])| {
        if chunk.len() == DIGEST_CHUNK && zeros.binary_search(&k).is_ok() {
            digest_zero_chunk(k)
        } else {
            digest_chunk_partial(k, chunk)
        }
    };
    data.par_chunks(DIGEST_CHUNK).enumerate().map(partial).collect()
}

pub(crate) fn digest_partials_from(data: &[u8], first_chunk: usize) -> Vec<DigestPartial> {
    data.par_chunks(DIGEST_CHUNK).enumerate().map(|(k, chunk)| digest_chunk_partial(first_chunk + k, chunk)).collect()
}

#[inline]
fn digest_avalanche(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

pub fn digest_finish(partials: &[DigestPartial], len: usize) -> [u8; DIGEST_LEN] {
    let mut h = [0x243f_6a88_85a3_08d3u64, 0x1319_8a2e_0370_7344, 0xa409_3822_299f_31d0];
    for (ci, p) in partials.iter().enumerate() {
        for (lane, lane_hash) in p.iter().enumerate() {
            let tag = ((ci as u64) << 32) ^ (lane as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let lo = u64::from_le_bytes(lane_hash[..8].try_into().unwrap()) ^ tag;
            let hi = u64::from_le_bytes(lane_hash[8..].try_into().unwrap()) ^ tag.rotate_left(29);
            let d = lane % 3;
            h[d] = (h[d] ^ digest_avalanche(lo)).wrapping_mul(DIGEST_PRIME64).rotate_left(17);
            let e = (d + 1) % 3;
            h[e] = (h[e] ^ digest_avalanche(hi)).wrapping_mul(DIGEST_PRIME64).rotate_left(23);
        }
    }
    let all = h[0] ^ h[1].rotate_left(21) ^ h[2].rotate_left(43) ^ len as u64;
    for (lane, v) in h.iter_mut().enumerate() {
        *v = digest_avalanche(*v ^ all.rotate_left((lane * 19) as u32));
    }
    let mut bytes = [0u8; 24];
    for (lane, v) in h.iter().enumerate() {
        bytes[lane * 8..lane * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(&bytes[..DIGEST_LEN]);
    out
}

pub fn build_id_digest(data: &[u8]) -> [u8; DIGEST_LEN] {
    let partials = digest_partials(data, 0, data.len().div_ceil(DIGEST_CHUNK));
    digest_finish(&partials, data.len())
}

/// [`build_id_digest`] of `data` with the bytes in `zeroed` read as zero:
/// what a content-hash build ID stored there was computed as.
pub fn digest_zeroing(data: &[u8], zeroed: std::ops::Range<usize>) -> [u8; DIGEST_LEN] {
    digest_finish(&partials_zeroing(data, zeroed), data.len())
}

/// The chunk partials behind [`digest_zeroing`].
pub fn partials_zeroing(data: &[u8], zeroed: std::ops::Range<usize>) -> Vec<DigestPartial> {
    (data.par_chunks(DIGEST_CHUNK).enumerate())
        .map(|(k, chunk)| {
            let start = k * DIGEST_CHUNK;
            let end = start + chunk.len();
            if zeroed.start >= end || start >= zeroed.end {
                return digest_chunk_partial(k, chunk);
            }
            let mut owned = chunk.to_vec();
            owned[zeroed.start.max(start) - start..zeroed.end.min(end) - start].fill(0);
            digest_chunk_partial(k, &owned)
        })
        .collect()
}

/// [`digest_zeroing`] of `len` bytes that `read_at` reads chunk by chunk
/// (filling the buffer from the offset; false on failure), in parallel.
/// For a file a mapping would fault in page by page from a user-space or
/// network server, as a FUSE mount refetches a file at every open.
pub fn digest_reading(
    len: usize,
    zeroed: std::ops::Range<usize>,
    read_at: impl Fn(&mut [u8], u64) -> bool + Sync,
) -> Option<[u8; DIGEST_LEN]> {
    let partials = partials_reading(len, zeroed, read_at)?;
    Some(digest_finish(&partials, len))
}

/// The chunk partials behind [`digest_reading`].
pub fn partials_reading(
    len: usize,
    zeroed: std::ops::Range<usize>,
    read_at: impl Fn(&mut [u8], u64) -> bool + Sync,
) -> Option<Vec<DigestPartial>> {
    let chunks: Vec<usize> = (0..len.div_ceil(DIGEST_CHUNK)).collect();
    read_partials(len, &zeroed, &chunks, &read_at)
}

/// The partials of `chunks` of `len` bytes that `read_at` reads.
fn read_partials(
    len: usize,
    zeroed: &std::ops::Range<usize>,
    chunks: &[usize],
    read_at: &(impl Fn(&mut [u8], u64) -> bool + Sync),
) -> Option<Vec<DigestPartial>> {
    chunks
        .par_iter()
        .map_init(Vec::new, |buffer, &k| {
            let start = k * DIGEST_CHUNK;
            let end = len.min(start + DIGEST_CHUNK);
            buffer.resize(end - start, 0);
            read_at(buffer, start as u64).then_some(())?;
            if zeroed.start < end && start < zeroed.end {
                buffer[zeroed.start.max(start) - start..zeroed.end.min(end) - start].fill(0);
            }
            Some(digest_chunk_partial(k, buffer))
        })
        .collect()
}

/// [`build_id_digest`] of the concatenation of `parts`, an output held in
/// pieces, without assembling it: only a chunk that straddles two parts is
/// copied.
pub fn digest_parts(parts: &[&[u8]]) -> [u8; DIGEST_LEN] {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    let partials: Vec<DigestPartial> = (0..len.div_ceil(DIGEST_CHUNK))
        .into_par_iter()
        .map(|k| {
            let (start, end) = (k * DIGEST_CHUNK, len.min((k + 1) * DIGEST_CHUNK));
            let mut owned = Vec::new();
            let mut at = 0;
            for part in parts {
                let (from, to) = (start.max(at), end.min(at + part.len()));
                if from < to {
                    if to - from == end - start {
                        return digest_chunk_partial(k, &part[from - at..to - at]);
                    }
                    owned.extend_from_slice(&part[from - at..to - at]);
                }
                at += part.len();
            }
            digest_chunk_partial(k, &owned)
        })
        .collect();
    digest_finish(&partials, len)
}

/// The digest of `data`, whose chunk `partials` were taken before the bytes
/// in `rewritten` changed: those chunks are hashed again.
pub fn digest_rewritten(
    partials: &mut [DigestPartial],
    data: &[u8],
    rewritten: std::ops::Range<usize>,
) -> [u8; DIGEST_LEN] {
    if rewritten.start < rewritten.end {
        for k in rewritten.start / DIGEST_CHUNK..rewritten.end.div_ceil(DIGEST_CHUNK) {
            let chunk = &data[k * DIGEST_CHUNK..data.len().min((k + 1) * DIGEST_CHUNK)];
            partials[k] = digest_chunk_partial(k, chunk);
        }
    }
    digest_finish(partials, data.len())
}

/// The digest of a file once `old_len` bytes whose chunk `partials` these
/// are, now `len` bytes with the bytes in `dirty` rewritten: only the chunks
/// they touch, and those from where the lengths part, are read again (see
/// [`digest_reading`]). `partials` becomes the new file's.
pub fn digest_updating(
    partials: &mut Vec<DigestPartial>,
    old_len: usize,
    len: usize,
    dirty: &[std::ops::Range<usize>],
    read_at: impl Fn(&mut [u8], u64) -> bool + Sync,
) -> Option<[u8; DIGEST_LEN]> {
    (partials.len() == old_len.div_ceil(DIGEST_CHUNK)).then_some(())?;
    let count = len.div_ceil(DIGEST_CHUNK);
    let resized = if old_len == len { count } else { old_len.min(len) / DIGEST_CHUNK };
    let mut chunks: Vec<usize> = (dirty.iter())
        .filter(|range| range.start < range.end)
        .flat_map(|range| range.start / DIGEST_CHUNK..range.end.div_ceil(DIGEST_CHUNK))
        .filter(|&k| k < resized)
        .chain(resized..count)
        .collect();
    chunks.sort_unstable();
    chunks.dedup();
    let fresh = read_partials(len, &(0..0), &chunks, &read_at)?;
    partials.resize(count, [[0; 16]; DIGEST_LANES]);
    for (k, partial) in chunks.into_iter().zip(fresh) {
        partials[k] = partial;
    }
    Some(digest_finish(partials, len))
}

#[cfg(test)]
mod digest_tests {
    use super::*;

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn digest_chunk_aes_matches_scalar() {
        if bald_x86_features::has_aes() {
            for &len in &[0, 1, 3, 4, 7, 31, 32, 33, 127, 1024, 1 << 20] {
                let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect();
                for &ci in &[0, 1, 47, usize::MAX >> 4] {
                    // SAFETY: guarded by the runtime AES-NI test.
                    let vector = unsafe { digest_chunk_aes(ci, &data) };
                    assert_eq!(vector, digest_chunk_scalar(ci, &data));
                }
            }
        }
    }

    #[test]
    fn digest_partial_splice_matches_whole_file() {
        let len = DIGEST_CHUNK * 3 + 117;
        let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(53).wrapping_add((i >> 9) as u8)).collect();
        let all = digest_partials(&data, 0, data.len().div_ceil(DIGEST_CHUNK));
        let mut spliced = digest_partials(&data, 0, 1);
        spliced.extend(digest_partials(&data, 1, 3));
        spliced.extend(digest_partials(&data, 3, 4));
        assert_eq!(spliced, all);
        assert_eq!(digest_finish(&spliced, data.len()), build_id_digest(&data));
    }

    #[test]
    fn digest_unaligned_tail_splice_matches_whole_file() {
        let len = DIGEST_CHUNK * 4 + 117;
        let split = DIGEST_CHUNK * 2 + 193;
        let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(71).wrapping_add((i >> 7) as u8)).collect();
        let boundary = split / DIGEST_CHUNK;
        let tail_chunk = split.div_ceil(DIGEST_CHUNK);
        let mut spliced = digest_partials(&data, 0, 1);
        spliced.extend(digest_partials(&data[..split], 1, boundary));
        spliced.extend(digest_partials(&data, boundary, tail_chunk));
        spliced.extend(digest_partials_from(&data[tail_chunk * DIGEST_CHUNK..], tail_chunk));
        let all = digest_partials(&data, 0, data.len().div_ceil(DIGEST_CHUNK));
        assert_eq!(spliced, all);
        assert_eq!(digest_finish(&spliced, data.len()), build_id_digest(&data));
    }

    #[test]
    fn digest_zeroing_hashes_the_range_as_zeros() {
        let len = DIGEST_CHUNK * 2 + 77;
        let mut data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(29)).collect();
        assert_eq!(digest_zeroing(&data, 0..0), build_id_digest(&data));
        // A range straddling a chunk boundary.
        let at = DIGEST_CHUNK - 7..DIGEST_CHUNK + 13;
        let seen = digest_zeroing(&data, at.clone());
        data[at].fill(0);
        assert_eq!(seen, build_id_digest(&data));
    }

    #[test]
    fn digest_reading_matches_the_mapped_digest() {
        let len = DIGEST_CHUNK * 2 + 77;
        let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31)).collect();
        let read_at = |buffer: &mut [u8], at: u64| {
            let at = at as usize;
            buffer.copy_from_slice(&data[at..at + buffer.len()]);
            true
        };
        let at = DIGEST_CHUNK - 7..DIGEST_CHUNK + 13;
        for zeroed in [0..0, at] {
            let read = digest_reading(len, zeroed.clone(), read_at);
            assert_eq!(read, Some(digest_zeroing(&data, zeroed)));
        }
        assert_eq!(digest_reading(0, 0..0, read_at), Some(build_id_digest(&[])));
        // A failed read is no digest.
        assert_eq!(digest_reading(len, 0..0, |_, at| at == 0), None);
    }

    fn sample(len: usize, salt: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(31) ^ salt).collect()
    }

    #[test]
    fn digest_parts_is_the_digest_of_their_concatenation() {
        let data = sample(DIGEST_CHUNK * 3 + 77, 5);
        for cuts in [vec![], vec![0], vec![10, DIGEST_CHUNK], vec![DIGEST_CHUNK * 2, DIGEST_CHUNK * 3 + 77]] {
            let mut parts = Vec::new();
            let mut at = 0;
            for cut in cuts {
                parts.push(&data[at..cut]);
                at = cut;
            }
            parts.push(&data[at..]);
            assert_eq!(digest_parts(&parts), build_id_digest(&data));
        }
        assert_eq!(digest_parts(&[]), build_id_digest(&[]));
    }

    #[test]
    fn a_rewritten_range_is_rehashed_in_place() {
        let mut data = sample(DIGEST_CHUNK * 2 + 9, 1);
        let at = DIGEST_CHUNK - 4..DIGEST_CHUNK + 12;
        data[at.clone()].fill(0);
        let mut partials = partials_zeroing(&data, 0..0);
        data[at.clone()].fill(0xa5);
        assert_eq!(digest_rewritten(&mut partials, &data, at), build_id_digest(&data));
    }

    #[test]
    fn digest_updating_rereads_only_what_changed() {
        let old = sample(DIGEST_CHUNK * 4 + 100, 2);
        for (len, dirty) in [
            (old.len(), vec![5..9, DIGEST_CHUNK * 3..DIGEST_CHUNK * 3 + 1]),
            (old.len() + DIGEST_CHUNK + 3, vec![3..4, DIGEST_CHUNK + 1..DIGEST_CHUNK + 2]),
            (DIGEST_CHUNK * 2 + 5, vec![]),
            (old.len(), vec![]),
        ] {
            let mut new = old.clone();
            new.resize(len, 7);
            for range in &dirty {
                new[range.clone()].iter_mut().for_each(|b| *b ^= 0xff);
            }
            let reads = std::sync::atomic::AtomicUsize::new(0);
            let read_at = |buffer: &mut [u8], at: u64| {
                reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let at = at as usize;
                buffer.copy_from_slice(&new[at..at + buffer.len()]);
                true
            };
            let mut partials = partials_zeroing(&old, 0..0);
            let digest = digest_updating(&mut partials, old.len(), len, &dirty, read_at);
            assert_eq!(digest, Some(build_id_digest(&new)));
            assert_eq!(partials, partials_zeroing(&new, 0..0));
            let unchanged = old.len().min(len) / DIGEST_CHUNK;
            let at_most = dirty.len() * 2 + len.div_ceil(DIGEST_CHUNK) - unchanged.min(len.div_ceil(DIGEST_CHUNK));
            assert!(reads.into_inner() <= at_most.min(len.div_ceil(DIGEST_CHUNK)));
        }
        // Partials of some other length prove nothing.
        let mut partials = partials_zeroing(&old, 0..0);
        assert_eq!(digest_updating(&mut partials, old.len() + DIGEST_CHUNK, old.len(), &[], |_, _| true), None);
    }
}
