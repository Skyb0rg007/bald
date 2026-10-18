//! The name hash `.gdb_index` symbol tables are keyed by.

#[cfg(target_arch = "x86_64")]
mod avx2;

/// GDB's case-insensitive polynomial hash, folded in 16-byte blocks on AVX2
/// hosts and 8-byte blocks otherwise. Both paths are bit-identical.
#[inline]
pub fn symbol_hash(name: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    if name.len() >= 32 && std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the feature check covers every vector instruction.
        return unsafe { avx2::hash(name) };
    }
    scalar_hash(name)
}

/// gdb's index hash: `r = r * 67 + tolower(c) - 113`, over the whole name.
///
/// The recurrence is linear, so eight bytes fold in at once as
/// `r * 67^8 + sum(d[j] * 67^(7 - j))`, exact modulo 2^32. One multiply per
/// byte in a dependent chain made hashing libmergedlo debug's 119 MB of
/// names latency-bound (7-9 ms on the critical path).
fn scalar_hash(name: &[u8]) -> u32 {
    const POWERS: [u32; 9] = {
        let mut powers = [1u32; 9];
        let mut i = 1;
        while i < 9 {
            powers[i] = powers[i - 1].wrapping_mul(67);
            i += 1;
        }
        powers
    };
    let term = |c: u8| u32::from(c.to_ascii_lowercase()).wrapping_sub(113);
    let (blocks, tail) = name.as_chunks::<8>();
    let mut r = 0u32;
    for block in blocks {
        let mut sum = 0u32;
        for (j, &c) in block.iter().enumerate() {
            sum = sum.wrapping_add(term(c).wrapping_mul(POWERS[7 - j]));
        }
        r = r.wrapping_mul(POWERS[8]).wrapping_add(sum);
    }
    for &c in tail {
        r = r.wrapping_mul(67).wrapping_add(term(c));
    }
    r
}

#[cfg(test)]
mod tests {
    use super::{scalar_hash, symbol_hash};

    fn serial(name: &[u8]) -> u32 {
        name.iter().fold(0u32, |r, &c| {
            r.wrapping_mul(67)
                .wrapping_add(u32::from(c.to_ascii_lowercase()))
                .wrapping_sub(113)
        })
    }

    #[test]
    fn folded_hash_matches_the_recurrence() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for len in 0..80 {
            let name: Vec<u8> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect();
            assert_eq!(symbol_hash(&name), serial(&name), "{name:?}");
        }
        for name in [
            &b"main"[..],
            b"std::vector<int>::push_back",
            b"ABCDEFGHijklmnop",
        ] {
            assert_eq!(symbol_hash(name), serial(name));
        }
    }
    #[test]
    fn every_byte_and_tail_alignment_matches_the_recurrence() {
        let data: Vec<u8> = (0..1024).map(|i| ((i * 73 + i / 11) % 256) as u8).collect();
        for start in 0..32 {
            for len in 0..513 {
                let name = &data[start..start + len];
                let expected = serial(name);
                assert_eq!(
                    scalar_hash(name),
                    expected,
                    "scalar start={start} len={len}"
                );
                assert_eq!(
                    symbol_hash(name),
                    expected,
                    "dispatched start={start} len={len}"
                );
            }
        }
    }
}
