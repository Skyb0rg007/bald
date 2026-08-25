//! RELR bitmap encoding.

pub fn encode_relr(addrs: &mut [u64]) -> Vec<u64> {
    addrs.sort_unstable();
    let mut out: Vec<u64> = Vec::new();
    let mut i = 0usize;
    while i < addrs.len() {
        let base = addrs[i];
        debug_assert!(
            base.is_multiple_of(8),
            "RELR address {base:#x} not 8-aligned"
        );
        out.push(base);
        i += 1;
        let mut cursor = base + 8;
        loop {
            let mut bitmap: u64 = 0;
            let window_end = cursor + 63 * 8;
            while i < addrs.len() && addrs[i] < window_end {
                let a = addrs[i];
                debug_assert!(a.is_multiple_of(8), "RELR address {a:#x} not 8-aligned");
                let bit = (a - cursor) / 8;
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
