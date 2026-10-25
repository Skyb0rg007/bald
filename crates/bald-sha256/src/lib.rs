//! A small, dependency-free SHA-256 (FIPS 180-4). Used to hash code pages for
//! Mach-O ad-hoc code signatures — the dominant cost of a Mach-O link, so the
//! block compression works over fixed-size `[u8; 64]` blocks borrowed straight
//! from the input (no per-call copy, and the fixed sizes let the bounds checks
//! in the round loops fall away).

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// The SHA-256 block compression: fold a 64-byte `block` into state `h`,
/// reusing the caller's message-schedule scratch `w`. Fixed-size arrays keep
/// every index provably in range, so no bounds checks land in the round loops.
fn compress(h: &mut [u32; 8], w: &mut [u32; 64], block: &[u8; 64]) {
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    // Iterate the round constants and message schedule together: the zipped
    // iterators carry no bounds checks, unlike `K[i]` / `w[i]` indexing.
    for (&ki, &wi) in K.iter().zip(w.iter()) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(ki)
            .wrapping_add(wi);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

/// Portable scalar SHA-256 digest of `msg` (the fallback path).
fn sha256_scalar(msg: &[u8]) -> [u8; 32] {
    let mut h = H0;
    let mut w = [0u32; 64];

    for_each_block(msg, |block| compress(&mut h, &mut w, block));
    digest_bytes(&h)
}

/// Feed borrowed input blocks and the one or two padded final blocks to a
/// compressor. Inlining keeps each hardware implementation's state in registers.
#[inline(always)]
fn for_each_block(msg: &[u8], mut block: impl FnMut(&[u8; 64])) {
    for input in msg.as_chunks::<64>().0 {
        block(input);
    }
    let (tail, total) = padded_tail(msg);
    for input in tail[..total].as_chunks::<64>().0 {
        block(input);
    }
}

/// The tail (leftover bytes after the last full block) plus padding — 0x80,
/// zeros, then the 64-bit big-endian bit length — and its length: one block,
/// or two when the leftover leaves no room for the length.
#[inline]
fn padded_tail(msg: &[u8]) -> ([u8; 128], usize) {
    let rem = &msg[msg.len() & !63..];
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total = if rem.len() >= 56 { 128 } else { 64 };
    let bitlen = (msg.len() as u64).wrapping_mul(8);
    tail[total - 8..total].copy_from_slice(&bitlen.to_be_bytes());
    (tail, total)
}

#[inline]
fn digest_bytes(h: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// SHA-256 digest of `msg`. Uses hardware SHA instructions when the host CPU
/// has them — x86 SHA-NI or the ARMv8 crypto extensions — and falls back to the
/// portable scalar path everywhere else. Code signing hashes every page of a
/// Mach-O output, so this is the dominant cost of a Mach-O link.
pub fn sha256(msg: &[u8]) -> [u8; 32] {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        if bald_x86_features::has_sha256() {
            // SAFETY: the required features are all confirmed present above.
            return unsafe { sha256_shani(msg) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("sha2") {
            // SAFETY: the `sha2` feature is confirmed present above.
            return unsafe { sha256_arm(msg) };
        }
    }
    sha256_scalar(msg)
}

/// SHA-256 via the Intel SHA extensions. `sha256rnds2` performs two rounds,
/// `sha256msg1`/`sha256msg2` build the message schedule; state is held in the
/// {a,b,e,f} / {c,d,g,h} lane layout those instructions expect. The 16 round
/// groups follow the standard SHA-NI schedule (msg1 in groups 1..=12, msg2 in
/// groups 3..=14). Padding matches the scalar path.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
// The whole body is SHA/SSE intrinsics; the caller guarantees the features.
unsafe fn sha256_shani(msg: &[u8]) -> [u8; 32] {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::{
        __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_loadu_si128, _mm_set_epi64x,
        _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi8,
        _mm_shuffle_epi32, _mm_storeu_si128,
    };
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_loadu_si128, _mm_set_epi64x,
        _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi8,
        _mm_shuffle_epi32, _mm_storeu_si128,
    };

    // Byte-swap mask: each 4-byte big-endian word → little-endian for the ops.
    let mask = _mm_set_epi64x(
        0x0c0d_0e0f_0809_0a0bu64 as i64,
        0x0405_0607_0001_0203u64 as i64,
    );
    // Round constants, paired as the schedule consumes them (four per group).
    let k = [
        _mm_set_epi64x(0xE9B5DBA5B5C0FBCFu64 as i64, 0x71374491428A2F98u64 as i64),
        _mm_set_epi64x(0xAB1C5ED5923F82A4u64 as i64, 0x59F111F13956C25Bu64 as i64),
        _mm_set_epi64x(0x550C7DC3243185BEu64 as i64, 0x12835B01D807AA98u64 as i64),
        _mm_set_epi64x(0xC19BF1749BDC06A7u64 as i64, 0x80DEB1FE72BE5D74u64 as i64),
        _mm_set_epi64x(0x240CA1CC0FC19DC6u64 as i64, 0xEFBE4786E49B69C1u64 as i64),
        _mm_set_epi64x(0x76F988DA5CB0A9DCu64 as i64, 0x4A7484AA2DE92C6Fu64 as i64),
        _mm_set_epi64x(0xBF597FC7B00327C8u64 as i64, 0xA831C66D983E5152u64 as i64),
        _mm_set_epi64x(0x1429296706CA6351u64 as i64, 0xD5A79147C6E00BF3u64 as i64),
        _mm_set_epi64x(0x53380D134D2C6DFCu64 as i64, 0x2E1B213827B70A85u64 as i64),
        _mm_set_epi64x(0x92722C8581C2C92Eu64 as i64, 0x766A0ABB650A7354u64 as i64),
        _mm_set_epi64x(0xC76C51A3C24B8B70u64 as i64, 0xA81A664BA2BFE8A1u64 as i64),
        _mm_set_epi64x(0x106AA070F40E3585u64 as i64, 0xD6990624D192E819u64 as i64),
        _mm_set_epi64x(0x34B0BCB52748774Cu64 as i64, 0x1E376C0819A4C116u64 as i64),
        _mm_set_epi64x(0x682E6FF35B9CCA4Fu64 as i64, 0x4ED8AA4A391C0CB3u64 as i64),
        _mm_set_epi64x(0x8CC7020884C87814u64 as i64, 0x78A5636F748F82EEu64 as i64),
        _mm_set_epi64x(0xC67178F2BEF9A3F7u64 as i64, 0xA4506CEB90BEFFFAu64 as i64),
    ];

    // Load H0 and shuffle into the {a,b,e,f} / {c,d,g,h} layout.
    // SAFETY: H0 contains both complete 128-bit lanes.
    let (abcd, efgh) = unsafe {
        (
            _mm_loadu_si128(H0.as_ptr() as *const __m128i),
            _mm_loadu_si128(H0.as_ptr().add(4) as *const __m128i),
        )
    };
    let tmp = _mm_shuffle_epi32(abcd, 0xB1); // CDAB
    let shuf_efgh = _mm_shuffle_epi32(efgh, 0x1B); // HGFE
    let mut state0 = _mm_alignr_epi8(tmp, shuf_efgh, 8); // ABEF
    let mut state1 = _mm_blend_epi16(shuf_efgh, tmp, 0xF0); // CDGH

    let block = |state0: &mut __m128i, state1: &mut __m128i, p: *const u8| {
        let save0 = *state0;
        let save1 = *state1;
        // SAFETY: every invocation supplies a complete 64-byte block.
        let mut m = unsafe {
            [
                _mm_shuffle_epi8(_mm_loadu_si128(p as *const __m128i), mask),
                _mm_shuffle_epi8(_mm_loadu_si128(p.add(16) as *const __m128i), mask),
                _mm_shuffle_epi8(_mm_loadu_si128(p.add(32) as *const __m128i), mask),
                _mm_shuffle_epi8(_mm_loadu_si128(p.add(48) as *const __m128i), mask),
            ]
        };
        // Expand the fixed schedule so lane indices and scheduling guards are
        // constants. A runtime group loop spills the rolling message vectors
        // and tests the schedule ranges for every four rounds of every block.
        macro_rules! schedule {
            (msg1, $c:expr) => {{
                let prev = ($c + 3) & 3;
                m[prev] = _mm_sha256msg1_epu32(m[prev], m[$c]);
            }};
            (msg2, $c:expr) => {{
                let prev = ($c + 3) & 3;
                let nxt = ($c + 1) & 3;
                let t = _mm_alignr_epi8(m[$c], m[prev], 4);
                m[nxt] = _mm_add_epi32(m[nxt], t);
                m[nxt] = _mm_sha256msg2_epu32(m[nxt], m[$c]);
            }};
            (none, $c:expr) => {};
        }
        macro_rules! group {
            ($g:literal, $msg2:ident, $msg1:ident) => {{
                let c = $g & 3;
                let msg = _mm_add_epi32(m[c], k[$g]);
                *state1 = _mm_sha256rnds2_epu32(*state1, *state0, msg);
                schedule!($msg2, c);
                let msg = _mm_shuffle_epi32(msg, 0x0E);
                *state0 = _mm_sha256rnds2_epu32(*state0, *state1, msg);
                schedule!($msg1, c);
            }};
        }
        group!(0, none, none);
        group!(1, none, msg1);
        group!(2, none, msg1);
        group!(3, msg2, msg1);
        group!(4, msg2, msg1);
        group!(5, msg2, msg1);
        group!(6, msg2, msg1);
        group!(7, msg2, msg1);
        group!(8, msg2, msg1);
        group!(9, msg2, msg1);
        group!(10, msg2, msg1);
        group!(11, msg2, msg1);
        group!(12, msg2, msg1);
        group!(13, msg2, none);
        group!(14, msg2, none);
        group!(15, none, none);
        *state0 = _mm_add_epi32(*state0, save0);
        *state1 = _mm_add_epi32(*state1, save1);
    };

    for_each_block(msg, |data| block(&mut state0, &mut state1, data.as_ptr()));

    // Unshuffle back to {a,b,c,d,e,f,g,h} and emit big-endian.
    let tmp = _mm_shuffle_epi32(state0, 0x1B); // FEBA
    let s1 = _mm_shuffle_epi32(state1, 0xB1); // DCHG
    let abcd = _mm_blend_epi16(tmp, s1, 0xF0); // DCBA -> a b c d
    let efgh = _mm_alignr_epi8(s1, tmp, 8); // e f g h
    let mut h = [0u32; 8];
    // SAFETY: h contains both complete 128-bit lanes.
    unsafe {
        _mm_storeu_si128(h.as_mut_ptr() as *mut __m128i, abcd);
        _mm_storeu_si128(h.as_mut_ptr().add(4) as *mut __m128i, efgh);
    }
    digest_bytes(&h)
}

/// SHA-256 via the ARMv8 crypto extensions. `sha256h`/`sha256h2` advance the
/// state four rounds at a time; `sha256su0`/`sha256su1` build the message
/// schedule. State is `{a,b,c,d}` / `{e,f,g,h}` directly. Groups 0..12 schedule
/// the next words (su0/su1); the last four just run the rounds. Padding matches
/// the scalar path.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha2,neon")]
// The whole body is SHA/NEON intrinsics; the caller guarantees the features.
unsafe fn sha256_arm(msg: &[u8]) -> [u8; 32] {
    use std::arch::aarch64::{
        uint32x4_t, vaddq_u32, vld1q_u8, vld1q_u32, vreinterpretq_u32_u8, vrev32q_u8,
        vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
    };

    // SAFETY: H0 contains both complete 128-bit lanes.
    let (mut state0, mut state1) =
        unsafe { (vld1q_u32(H0.as_ptr()), vld1q_u32(H0.as_ptr().add(4))) }; // a b c d / e f g h

    let block = |state0: &mut uint32x4_t, state1: &mut uint32x4_t, p: *const u8| {
        let abcd = *state0;
        let efgh = *state1;
        // Load each 16-byte lane and byte-swap to big-endian words.
        // SAFETY: every invocation supplies a complete 64-byte block.
        let mut m = unsafe {
            [
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(16)))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(32)))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(48)))),
            ]
        };
        // Two round-constant buffers, consumed two groups after being produced.
        // SAFETY: K contains all 64 round constants.
        let mut tmp = unsafe {
            [
                vaddq_u32(m[0], vld1q_u32(K.as_ptr())),
                vaddq_u32(m[1], vld1q_u32(K.as_ptr().add(4))),
            ]
        };
        for g in 0..16usize {
            let t = tmp[g & 1];
            // Groups 0..12 schedule the words used four groups later.
            if g < 12 {
                let cur = g & 3;
                m[cur] = vsha256su0q_u32(m[cur], m[(cur + 1) & 3]);
                let save = *state0;
                *state0 = vsha256hq_u32(*state0, *state1, t);
                *state1 = vsha256h2q_u32(*state1, save, t);
                m[cur] = vsha256su1q_u32(m[cur], m[(cur + 2) & 3], m[(cur + 3) & 3]);
            } else {
                let save = *state0;
                *state0 = vsha256hq_u32(*state0, *state1, t);
                *state1 = vsha256h2q_u32(*state1, save, t);
            }
            // Prepare the constant buffer for the group two ahead (until then).
            if g < 14 {
                let cur = g & 3;
                // SAFETY: g < 14 keeps this four-word load within K.
                let constants = unsafe { vld1q_u32(K.as_ptr().add((g + 2) * 4)) };
                tmp[g & 1] = vaddq_u32(m[(cur + 2) & 3], constants);
            }
        }
        *state0 = vaddq_u32(*state0, abcd);
        *state1 = vaddq_u32(*state1, efgh);
    };

    for_each_block(msg, |data| block(&mut state0, &mut state1, data.as_ptr()));

    let mut h = [0u32; 8];
    // SAFETY: h contains both complete 128-bit lanes.
    unsafe {
        vst1q_u32(h.as_mut_ptr(), state0);
        vst1q_u32(h.as_mut_ptr().add(4), state1);
    }
    digest_bytes(&h)
}

#[cfg(test)]
mod tests {
    use super::{sha256, sha256_scalar};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn known_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn multi_block() {
        // 1,000,000 'a' → known digest, exercises many blocks.
        let a = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&sha256(&a)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    // The scalar fallback must match the known vectors independently of which
    // path `sha256` dispatches to on the test host.
    #[test]
    fn scalar_known_vectors() {
        assert_eq!(
            hex(&sha256_scalar(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256_scalar(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    // Whichever path `sha256` picks must agree with the scalar reference at
    // every length, exercising all one/two-block padding boundaries.
    #[test]
    fn dispatch_matches_scalar() {
        for n in 0..=200usize {
            let msg: Vec<u8> = (0..n)
                .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
                .collect();
            assert_eq!(sha256(&msg), sha256_scalar(&msg), "mismatch at len {n}");
        }
    }

    #[test]
    fn multi_block_dispatch_matches_scalar_for_unaligned_pages() {
        let lengths: Vec<_> = (0..=1024)
            .chain([4095, 4096, 4097, 8191, 8192, 8193, 16_384])
            .collect();
        let bytes: Vec<_> = (0..16_400).map(|i| (i * 73 + i / 64 + 19) as u8).collect();
        for length in lengths {
            for offset in 0..16 {
                let msg = &bytes[offset..offset + length];
                assert_eq!(
                    sha256(msg),
                    sha256_scalar(msg),
                    "len {length}, offset {offset}"
                );
            }
        }
    }

    // `cargo test -p bald-sha256 --release throughput -- --ignored --nocapture`
    #[test]
    #[ignore = "component performance measurement"]
    fn throughput() {
        use std::time::Instant;
        let buf = vec![0x61u8; 16 << 20];
        for _ in 0..2 {
            std::hint::black_box(sha256(&buf));
            std::hint::black_box(sha256_scalar(&buf));
        }
        let bench = |f: fn(&[u8]) -> [u8; 32]| {
            let t = Instant::now();
            let mut acc = 0u8;
            for _ in 0..20 {
                acc ^= f(&buf)[0];
            }
            std::hint::black_box(acc);
            (16.0 * 20.0) / t.elapsed().as_secs_f64()
        };
        println!("dispatch (SHA-NI): {:.0} MiB/s", bench(sha256));
        println!("scalar:            {:.0} MiB/s", bench(sha256_scalar));
    }
}
