use bald_pdb_index::index::compare;
use std::cmp::Ordering;

fn reference(a: &[u8], b: &[u8], ascii: bool) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| {
        if ascii {
            a.iter()
                .map(u8::to_ascii_lowercase)
                .cmp(b.iter().map(u8::to_ascii_lowercase))
        } else {
            a.cmp(b)
        }
    })
}

#[test]
fn folded_words_match_scalar_order_for_all_byte_values_and_positions() {
    // Test the public flag both ways even for high bytes; folding must preserve
    // them, and lane arithmetic must never carry into a neighboring character.
    for x in 0..=255u8 {
        for y in 0..=255u8 {
            for at in 0..16 {
                let mut a = [x; 24];
                let mut b = [x; 24];
                a[at] = x;
                b[at] = y;
                for ascii in [false, true] {
                    assert_eq!(
                        compare(&a, &b, ascii),
                        reference(&a, &b, ascii),
                        "{x} {y} {at}"
                    );
                }
            }
        }
    }
}

#[test]
fn unequal_lengths_tails_and_unaligned_slices_preserve_order() {
    let mut seed = 1u64;
    for n in 0..300 {
        let a: Vec<u8> = (0..n + 16)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                (seed >> 32) as u8
            })
            .collect();
        for start in 0..16 {
            let a = &a[start..start + n];
            let mut b = a.to_ascii_lowercase();
            for len in 0..=n {
                for ascii in [false, true] {
                    assert_eq!(compare(a, &b[..len], ascii), reference(a, &b[..len], ascii));
                }
            }
            if n > 0 {
                b[n - 1] = b[n - 1].wrapping_add(1);
                assert_eq!(compare(a, &b, true), reference(a, &b, true));
            }
        }
    }
}
