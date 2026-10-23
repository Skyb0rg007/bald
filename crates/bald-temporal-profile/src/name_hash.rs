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

fn block(state: &mut [u32; 4], bytes: &[u8; 64]) {
    let words: [u32; 16] =
        std::array::from_fn(|i| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap()));
    let [mut a, mut b, mut c, mut d] = *state;
    // A fixed MD5 schedule avoids selecting the Boolean function, message
    // word and variable rotate count in every round of every symbol name.
    macro_rules! mix {
        (f) => {
            d ^ (b & (c ^ d))
        };
        (g) => {
            c ^ (d & (b ^ c))
        };
        (h) => {
            b ^ c ^ d
        };
        (i) => {
            c ^ (b | !d)
        };
    }
    macro_rules! round {
        ($mix:ident, $k:literal, $word:literal, $shift:literal) => {{
            let next = b.wrapping_add(
                a.wrapping_add(mix!($mix))
                    .wrapping_add(K[$k])
                    .wrapping_add(words[$word])
                    .rotate_left($shift),
            );
            (a, b, c, d) = (d, next, b, c);
        }};
    }
    round!(f, 0, 0, 7);
    round!(f, 1, 1, 12);
    round!(f, 2, 2, 17);
    round!(f, 3, 3, 22);
    round!(f, 4, 4, 7);
    round!(f, 5, 5, 12);
    round!(f, 6, 6, 17);
    round!(f, 7, 7, 22);
    round!(f, 8, 8, 7);
    round!(f, 9, 9, 12);
    round!(f, 10, 10, 17);
    round!(f, 11, 11, 22);
    round!(f, 12, 12, 7);
    round!(f, 13, 13, 12);
    round!(f, 14, 14, 17);
    round!(f, 15, 15, 22);
    round!(g, 16, 1, 5);
    round!(g, 17, 6, 9);
    round!(g, 18, 11, 14);
    round!(g, 19, 0, 20);
    round!(g, 20, 5, 5);
    round!(g, 21, 10, 9);
    round!(g, 22, 15, 14);
    round!(g, 23, 4, 20);
    round!(g, 24, 9, 5);
    round!(g, 25, 14, 9);
    round!(g, 26, 3, 14);
    round!(g, 27, 8, 20);
    round!(g, 28, 13, 5);
    round!(g, 29, 2, 9);
    round!(g, 30, 7, 14);
    round!(g, 31, 12, 20);
    round!(h, 32, 5, 4);
    round!(h, 33, 8, 11);
    round!(h, 34, 11, 16);
    round!(h, 35, 14, 23);
    round!(h, 36, 1, 4);
    round!(h, 37, 4, 11);
    round!(h, 38, 7, 16);
    round!(h, 39, 10, 23);
    round!(h, 40, 13, 4);
    round!(h, 41, 0, 11);
    round!(h, 42, 3, 16);
    round!(h, 43, 6, 23);
    round!(h, 44, 9, 4);
    round!(h, 45, 12, 11);
    round!(h, 46, 15, 16);
    round!(h, 47, 2, 23);
    round!(i, 48, 0, 6);
    round!(i, 49, 7, 10);
    round!(i, 50, 14, 15);
    round!(i, 51, 5, 21);
    round!(i, 52, 12, 6);
    round!(i, 53, 3, 10);
    round!(i, 54, 10, 15);
    round!(i, 55, 1, 21);
    round!(i, 56, 8, 6);
    round!(i, 57, 15, 10);
    round!(i, 58, 6, 15);
    round!(i, 59, 13, 21);
    round!(i, 60, 4, 6);
    round!(i, 61, 11, 10);
    round!(i, 62, 2, 15);
    round!(i, 63, 9, 21);
    for (out, value) in state.iter_mut().zip([a, b, c, d]) {
        *out = out.wrapping_add(value);
    }
}

pub fn hash(bytes: &[u8]) -> u64 {
    let mut state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    let (chunks, tail) = bytes.as_chunks::<64>();
    for chunk in chunks {
        block(&mut state, chunk);
    }
    let mut padding = [0u8; 128];
    padding[..tail.len()].copy_from_slice(tail);
    padding[tail.len()] = 0x80;
    let len = if tail.len() < 56 { 64 } else { 128 };
    padding[len - 8..len].copy_from_slice(&(bytes.len() as u64).wrapping_mul(8).to_le_bytes());
    for chunk in padding[..len].as_chunks::<64>().0 {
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

#[cfg(test)]
mod vectors;
