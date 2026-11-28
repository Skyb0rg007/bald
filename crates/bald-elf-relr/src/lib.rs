//! Encode ELF RELR relative-relocation tables: each entry is an address, or
//! a bitmap of the words after the previous address that also need one.

#[cfg(test)]
fn encode_relr(addrs: &mut [u64]) -> Vec<u64> {
    encode(addrs, WordSize::Eight)
}

/// The size of a RELR entry, and of the words it relocates: four bytes in an
/// ELFCLASS32 image, eight in an ELFCLASS64 one.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum WordSize {
    /// Four-byte entries, for ELFCLASS32.
    Four,
    /// Eight-byte entries, for ELFCLASS64.
    Eight,
}

impl WordSize {
    /// The size in bytes: 4 or 8.
    #[inline]
    pub const fn bytes(self) -> u64 {
        match self {
            Self::Four => 4,
            Self::Eight => 8,
        }
    }
}

/// The RELR entries relocating every address in `addrs`, which is sorted in
/// place. With four-byte entries each bitmap covers 31 words rather than
/// 63, and every returned value fits in four bytes.
///
/// # Panics
///
/// If an address is odd: RELR entries tell addresses from bitmaps by their
/// low bit.
pub fn encode(addrs: &mut [u64], word: WordSize) -> Vec<u64> {
    // Specialized per size, so slot arithmetic is a shift, not a division.
    match word {
        WordSize::Four => encode_words(addrs, 4),
        WordSize::Eight => encode_words(addrs, 8),
    }
}

/// Encode AArch64 authenticated RELR sites, which need only be even-addressed.
/// Bitmap entries still advance in eight-byte units. Different alignment
/// residues therefore start separate runs instead of sharing a bitmap.
/// `addrs` is sorted in place.
///
/// # Panics
///
/// If an address is odd.
pub fn encode_auth(addrs: &mut [u64]) -> Vec<u64> {
    addrs.sort_unstable();
    let mut out = Vec::new();
    let mut index = 0;
    while let Some(&base) = addrs.get(index) {
        assert_eq!(base & 1, 0, "AUTH RELR requires an even address");
        out.push(base);
        index += 1;
        while addrs.get(index) == Some(&base) {
            index += 1;
        }
        let Some(mut cursor) = base.checked_add(8) else {
            continue;
        };
        loop {
            let mut bitmap = 0u64;
            while let Some(&address) = addrs.get(index) {
                let Some(distance) = address.checked_sub(cursor) else {
                    break;
                };
                if distance >= 63 * 8 || !distance.is_multiple_of(8) {
                    break;
                }
                bitmap |= 1 << (distance / 8);
                index += 1;
            }
            if bitmap == 0 {
                break;
            }
            out.push((bitmap << 1) | 1);
            let Some(next) = cursor.checked_add(63 * 8) else {
                break;
            };
            cursor = next;
        }
    }
    out
}

#[inline(always)]
fn encode_words(addrs: &mut [u64], word: u64) -> Vec<u64> {
    let bits = word * 8 - 1;
    addrs.sort_unstable();
    let mut out: Vec<u64> = Vec::new();
    let mut i = 0usize;
    while i < addrs.len() {
        let base = addrs[i];
        assert_eq!(base & 1, 0, "RELR address {base:#x} is odd");
        out.push(base);
        i += 1;
        // A repeated base would sit below the bitmap's first slot; every
        // later repeat lands on a bit already set.
        while addrs.get(i) == Some(&base) {
            i += 1;
        }
        let Some(mut cursor) = base.checked_add(word) else { continue };
        loop {
            let mut bitmap: u64 = 0;
            let window_end = cursor.saturating_add(bits * word);
            while i < addrs.len() && addrs[i] < window_end {
                let a = addrs[i];
                // A direct address may have a different word residue. It
                // starts the next run; bitmap slots retain the base residue.
                if !a.wrapping_sub(cursor).is_multiple_of(word) {
                    break;
                }
                let bit = (a - cursor) / word;
                bitmap |= 1u64 << bit;
                i += 1;
            }
            if bitmap != 0 {
                out.push((bitmap << 1) | 1);
                cursor = window_end;
            } else {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
fn decode_relr32(words: &[u64]) -> Vec<u64> {
    let mut out = Vec::new();
    let mut cursor = 0u64;
    for &w in words {
        assert!(w <= u64::from(u32::MAX));
        if w & 1 == 0 {
            out.push(w);
            cursor = w + 4;
        } else {
            for b in 0..31 {
                if (w >> (b + 1)) & 1 != 0 {
                    out.push(cursor + b * 4);
                }
            }
            cursor += 31 * 4;
        }
    }
    out
}

#[cfg(test)]
fn decode_relr(words: &[u64]) -> Vec<u64> {
    let mut out = Vec::new();
    let mut cursor = 0u64;
    for &w in words {
        if w & 1 == 0 {
            cursor = w;
            out.push(cursor);
            cursor += 8;
        } else {
            let mut bits = w >> 1;
            let mut b = 0u64;
            while bits != 0 {
                if bits & 1 != 0 {
                    out.push(cursor + b * 8);
                }
                bits >>= 1;
                b += 1;
            }
            cursor += 63 * 8;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size(word: u64) -> WordSize {
        if word == 4 { WordSize::Four } else { WordSize::Eight }
    }

    #[test]
    fn even_addresses_with_distinct_word_residues_roundtrip() {
        let mut addresses = [0x1000, 0x1002, 0x100a, 0x1012, 0x1014, 0x1100];
        for word in [4, 8] {
            let encoded = encode(&mut addresses, size(word));
            let mut decoded = if word == 4 { super::decode_relr32(&encoded) } else { decode_relr(&encoded) };
            decoded.sort_unstable();
            assert_eq!(decoded, addresses);
        }
    }

    fn roundtrip(mut addrs: Vec<u64>) {
        let mut sorted = addrs.clone();
        sorted.sort_unstable();
        sorted.dedup();
        let words = encode_relr(&mut addrs);
        let mut decoded = decode_relr(&words);
        decoded.sort_unstable();
        decoded.dedup();
        assert_eq!(decoded, sorted, "RELR roundtrip mismatch");
    }

    #[test]
    fn thirty_two_bit_words_cover_31_slots() {
        let mut v: Vec<u64> = (0..100).map(|i| 0x4000 + i * 4).collect();
        v.extend([0x9000, 0x9004, 0x20000]);
        let mut sorted = v.clone();
        sorted.sort_unstable();
        let words = encode(&mut v, size(4));
        assert_eq!(decode_relr32(&words), sorted);
        // 100 dense slots: a base plus four 31-slot bitmaps.
        assert_eq!(words.iter().filter(|w| **w & 1 == 1).count(), 4 + 1);
    }

    #[test]
    fn empty() {
        assert!(encode_relr(&mut []).is_empty());
    }

    #[test]
    fn single() {
        roundtrip(vec![0x4000]);
    }

    #[test]
    fn dense_run() {
        let v: Vec<u64> = (0..100).map(|i| 0x4000 + i * 8).collect();
        roundtrip(v.clone());
        let mut a = v;
        assert!(encode_relr(&mut a).len() < 10);
    }

    #[test]
    fn sparse() {
        roundtrip(vec![0x4000, 0x8000, 0x10000, 0x100000]);
    }

    #[test]
    fn gap_at_window_boundary() {
        let mut v = vec![0x4000];
        for k in 1..130u64 {
            v.push(0x4000 + k * 8);
        }
        v.push(0x4000 + 63 * 8);
        roundtrip(v);
    }

    #[test]
    fn shift_invariant_size() {
        let base = vec![0x4000, 0x4008, 0x4010, 0x9000, 0x9040, 0x20000];
        let mut a = base.clone();
        let n0 = encode_relr(&mut a).len();
        for shift in [0x1000u64, 0x100000, 0x8, 0x800000] {
            let mut b: Vec<u64> = base.iter().map(|x| x + shift).collect();
            assert_eq!(encode_relr(&mut b).len(), n0);
        }
    }

    #[test]
    fn duplicate_addresses_encode_once() {
        roundtrip(vec![0x4000, 0x4000, 0x4008, 0x4008, 0x9000, 0x9000, 0x9000]);
        let mut v = vec![0x4000, 0x4000, 0x4004, 0x9000, 0x9000];
        let words = encode(&mut v, size(4));
        assert_eq!(decode_relr32(&words), [0x4000, 0x4004, 0x9000]);
    }

    #[test]
    fn unsorted_input() {
        roundtrip(vec![0x20000, 0x4000, 0x4010, 0x8000, 0x4008]);
    }

    #[test]
    fn always_smaller_than_rela_for_runs() {
        let mut v = Vec::new();
        for cluster in 0..50u64 {
            for k in 0..40u64 {
                v.push(0x10000 + cluster * 0x1000 + k * 8);
            }
        }
        let n = v.len();
        assert!(encode_relr(&mut v).len() * 8 < n * 24 / 4);
    }
}
