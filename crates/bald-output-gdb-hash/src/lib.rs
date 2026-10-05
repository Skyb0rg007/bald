//! The name hash `.gdb_index` symbol tables are keyed by.

/// gdb's index hash: `r = r * 67 + tolower(c) - 113`, over the whole name.
///
/// The recurrence is linear, so eight bytes fold in at once as
/// `r * 67^8 + sum(d[j] * 67^(7 - j))`, exact modulo 2^32. One multiply per
/// byte in a dependent chain made hashing libmergedlo debug's 119 MB of
/// names latency-bound (7-9 ms on the critical path).
pub fn symbol_hash(name: &[u8]) -> u32 {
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
    use super::symbol_hash;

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
}
