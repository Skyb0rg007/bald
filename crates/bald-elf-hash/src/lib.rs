//! The two ELF symbol-name hashes: SysV `.hash` and GNU `.gnu.hash`.

/// Classic SysV ELF hash (used by .hash buckets and Vernaux version hashes).
pub fn elf_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &b in name {
        h = (h << 4).wrapping_add(b as u32);
        let g = h & 0xf000_0000;
        h ^= g >> 24;
        h &= !g;
    }
    h
}

/// GNU hash (djb2 variant), used by .gnu.hash buckets, bloom filter, chains.
pub fn gnu_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    let (groups, tail) = name.as_chunks::<4>();
    for &[a, b, c, d] in groups {
        // The same DJB polynomial, with four independent byte terms per
        // recurrence instead of four dependent updates to h. Arithmetic is
        // modulo 2^32, including for non-ASCII symbol names.
        let first = u32::from(a) * 33 + u32::from(b);
        let second = u32::from(c) * 33 + u32::from(d);
        h = h
            .wrapping_mul(1_185_921)
            .wrapping_add(first * 1_089 + second);
    }
    for &b in tail {
        h = h.wrapping_mul(33).wrapping_add(b as u32);
    }
    h
}

#[cfg(test)]
mod hash_tests {
    #[test]
    fn gnu_hash_matches_byte_recurrence() {
        let bytes: Vec<u8> = (0..4096).map(|i| (i * 113 + i / 256) as u8).collect();
        for start in 0..4 {
            let mut expected = 5381u32;
            assert_eq!(super::gnu_hash(&[]), expected);
            for end in start..bytes.len() {
                expected = expected
                    .wrapping_mul(33)
                    .wrapping_add(u32::from(bytes[end]));
                assert_eq!(super::gnu_hash(&bytes[start..=end]), expected);
            }
        }
        assert_eq!(super::gnu_hash(b"printf"), 0x156b_2bb8);
    }
}
