//! The ELF symbol-name hashes: SysV `.hash` and GNU `.gnu.hash`.

/// Classic SysV ELF hash (used by .hash buckets and Vernaux version hashes).
pub fn elf_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &b in name {
        h = (h << 4).wrapping_add(b as u32);
        // The high nibble is cleared after folding it into bits 4..7.
        // Clear it independently of that fold instead of masking by !g;
        // the two halves can execute in parallel on the recurrence's path.
        h = (h & 0x0fff_ffff) ^ ((h >> 24) & 0xf0);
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

/// [`elf_hash`] of the NUL-terminated name at the start of `bytes`.
pub fn elf_hash_cstr(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &b in bytes {
        if b == 0 {
            break;
        }
        h = (h << 4).wrapping_add(u32::from(b));
        h = (h & 0x0fff_ffff) ^ ((h >> 24) & 0xf0);
    }
    h
}

/// [`gnu_hash`] of the NUL-terminated name at the start of `bytes`, in the
/// one pass that also finds its end.
#[inline]
pub fn gnu_hash_cstr(bytes: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    if bytes.is_empty() {
        return h;
    }
    if bytes.len() < 16 {
        return gnu_hash_tail(h, bytes);
    }
    // Short names stay in the caller. Only a non-NUL prefix of sixteen
    // bytes pays for the outlined block loop.
    for &b in &bytes[..16] {
        if b == 0 {
            return h;
        }
        h = h.wrapping_mul(33).wrapping_add(u32::from(b));
    }
    gnu_hash_blocks(h, &bytes[16..])
}

// Keep the block loop out of the inline short-name path.
#[inline(never)]
fn gnu_hash_blocks(mut h: u32, bytes: &[u8]) -> u32 {
    let (groups, tail) = bytes.as_chunks::<4>();
    for block in groups {
        let word = u32::from_ne_bytes(*block);
        // A zero byte anywhere in the bounded block ends the string. This
        // test works in either byte order and with non-ASCII symbol bytes.
        if word.wrapping_sub(0x0101_0101) & !word & 0x8080_8080 != 0 {
            return gnu_hash_tail(h, block);
        }
        let [a, b, c, d] = *block;
        let first = u32::from(a) * 33 + u32::from(b);
        let second = u32::from(c) * 33 + u32::from(d);
        h = h
            .wrapping_mul(1_185_921)
            .wrapping_add(first * 1_089 + second);
    }
    gnu_hash_tail(h, tail)
}

#[inline]
fn gnu_hash_tail(mut h: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        if b == 0 {
            break;
        }
        h = h.wrapping_mul(33).wrapping_add(u32::from(b));
    }
    h
}

/// `.gnu.hash`'s second bloom-filter bit is the hash shifted right by this,
/// as lld writes it.
pub const GNU_HASH_SHIFT2: u32 = 26;

/// The bucket and bloom-filter sizes of a `.gnu.hash` over `symbols` names,
/// as lld's `GnuHashTableSection` chooses them: four symbols per bucket (at
/// least one bucket), and a power-of-two bloom filter of about twelve bits
/// per symbol in words of `word_bits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GnuHashShape {
    pub nbucket: u32,
    pub mask_words: u32,
}

impl GnuHashShape {
    pub fn new(symbols: u32, word_bits: u32) -> Self {
        let mask_words = if symbols == 0 {
            1
        } else {
            // LLVM's NextPowerOf2: the next power of two strictly above.
            let words = u64::from(symbols) * 12 / u64::from(word_bits);
            (words + 1).next_power_of_two().min(1 << 30) as u32
        };
        Self {
            nbucket: (symbols / 4).max(1),
            mask_words,
        }
    }

    /// The table's size in bytes, header to last chain word.
    pub fn table_size(self, symbols: u32, word_bytes: u64) -> u64 {
        16 + word_bytes * u64::from(self.mask_words)
            + 4 * u64::from(self.nbucket)
            + 4 * u64::from(symbols)
    }
}

#[cfg(test)]
mod hash_tests {
    #[test]
    fn sysv_hash_matches_the_original_fold_for_binary_names() {
        let data: Vec<u8> = (0..4096).map(|i| (i * 113 + i / 256) as u8).collect();
        for start in 0..16 {
            let mut expected = 0u32;
            assert_eq!(super::elf_hash(&[]), expected);
            for end in start..data.len() {
                expected = (expected << 4).wrapping_add(u32::from(data[end]));
                let high = expected & 0xf000_0000;
                expected ^= high >> 24;
                expected &= !high;
                assert_eq!(super::elf_hash(&data[start..=end]), expected);
            }
        }
        assert_eq!(super::elf_hash(b"printf"), 0x077905a6);
        assert_eq!(super::elf_hash_cstr(b"printf\0junk"), 0x077905a6);
    }

    #[test]
    fn gnu_hash_shape_follows_lld() {
        use super::GnuHashShape;
        assert_eq!(
            GnuHashShape::new(0, 64),
            GnuHashShape {
                nbucket: 1,
                mask_words: 1
            }
        );
        assert_eq!(
            GnuHashShape::new(3, 64),
            GnuHashShape {
                nbucket: 1,
                mask_words: 1
            }
        );
        assert_eq!(
            GnuHashShape::new(6, 64),
            GnuHashShape {
                nbucket: 1,
                mask_words: 2
            }
        );
        assert_eq!(
            GnuHashShape::new(20000, 64),
            GnuHashShape {
                nbucket: 5000,
                mask_words: 4096
            }
        );
        assert_eq!(
            GnuHashShape::new(20000, 32),
            GnuHashShape {
                nbucket: 5000,
                mask_words: 8192
            }
        );
    }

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
        assert_eq!(super::gnu_hash_cstr(b"printf\0junk"), 0x156b_2bb8);
    }
}
