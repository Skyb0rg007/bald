use bald_elf_relr::{encode_auth_relr, encode_relr_words};

fn decode(words: &[u64]) -> Vec<u64> {
    let mut result = Vec::new();
    let mut cursor = 0u64;
    for &word in words {
        if word & 1 == 0 {
            result.push(word);
            cursor = word.wrapping_add(8);
        } else {
            for bit in 0..63 {
                if word & (2 << bit) != 0 {
                    result.push(cursor.wrapping_add(bit * 8));
                }
            }
            cursor = cursor.wrapping_add(63 * 8);
        }
    }
    result
}

#[test]
fn authenticated_runs_round_trip_even_addresses_and_alignment_changes() {
    let cases = [
        vec![],
        vec![2],
        vec![2, 10, 18, 506, 514],
        vec![0, 2, 4, 6, 8, 10, 12, 14, 512, 514],
        vec![u64::MAX - 1, u64::MAX - 9, u64::MAX - 17],
        vec![100, 100, 108, 108, 112, 120, 0],
    ];
    for mut addresses in cases {
        let encoded = encode_auth_relr(&mut addresses);
        addresses.dedup();
        let mut actual = decode(&encoded);
        actual.sort_unstable();
        assert_eq!(actual, addresses);
    }
}

#[test]
fn aligned_authenticated_encoding_matches_existing_relr() {
    let mut state = 1u64;
    for _ in 0..100 {
        let mut addresses = Vec::new();
        for _ in 0..1000 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            addresses.push((state >> 40) * 8);
        }
        assert_eq!(
            encode_auth_relr(&mut addresses),
            encode_relr_words(&mut addresses, 8)
        );
    }
}

#[test]
fn mixed_residue_authenticated_encoding_preserves_every_site() {
    let mut state = 17u64;
    for _ in 0..100 {
        let mut addresses = Vec::new();
        for _ in 0..1000 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            addresses.push((state >> 48) * 2);
        }
        let encoded = encode_auth_relr(&mut addresses);
        addresses.dedup();
        let mut actual = decode(&encoded);
        actual.sort_unstable();
        assert_eq!(actual, addresses);
    }
}
