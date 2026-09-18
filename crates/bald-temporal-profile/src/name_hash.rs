//! LLVM's on-disk NameRef is the low 64 bits of MD5, interpreted little-endian.
//! This is a format identifier, not a security or content-integrity hash.
const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

fn block(state: &mut [u32; 4], bytes: &[u8]) {
    let words: [u32; 16] =
        std::array::from_fn(|i| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap()));
    let [mut a, mut b, mut c, mut d] = *state;
    for (i, &constant) in K.iter().enumerate() {
        let (f, g, shifts) = match i / 16 {
            0 => ((b & c) | (!b & d), i, [7, 12, 17, 22]),
            1 => ((d & b) | (!d & c), (5 * i + 1) % 16, [5, 9, 14, 20]),
            2 => (b ^ c ^ d, (3 * i + 5) % 16, [4, 11, 16, 23]),
            _ => (c ^ (b | !d), (7 * i) % 16, [6, 10, 15, 21]),
        };
        let next = b.wrapping_add(
            a.wrapping_add(f)
                .wrapping_add(constant)
                .wrapping_add(words[g])
                .rotate_left(shifts[i % 4]),
        );
        (a, b, c, d) = (d, next, b, c);
    }
    for (out, value) in state.iter_mut().zip([a, b, c, d]) {
        *out = out.wrapping_add(value);
    }
}

pub fn hash(bytes: &[u8]) -> u64 {
    let mut state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut chunks = bytes.chunks_exact(64);
    for chunk in &mut chunks {
        block(&mut state, chunk);
    }
    let tail = chunks.remainder();
    let mut padding = [0u8; 128];
    padding[..tail.len()].copy_from_slice(tail);
    padding[tail.len()] = 0x80;
    let len = if tail.len() < 56 { 64 } else { 128 };
    padding[len - 8..len].copy_from_slice(&(bytes.len() as u64).wrapping_mul(8).to_le_bytes());
    for chunk in padding[..len].chunks_exact(64) {
        block(&mut state, chunk);
    }
    u64::from(state[0]) | u64::from(state[1]) << 32
}

#[cfg(test)]
mod tests {
    #[test]
    fn published_md5_vectors() {
        for (input, expected) in [
            ("", 0x04b2008fd98c1dd4),
            ("abc", 0xb04fd23c98500190),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                0xf5d977d298ab74d1,
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                0x55c9e32ba2f4ed57,
            ),
        ] {
            assert_eq!(super::hash(input.as_bytes()), expected);
        }
    }
}
