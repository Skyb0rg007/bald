mod reference;

use bald_pe_incr_image::image::Image;
use std::borrow::Cow;

fn compare(actual: &Image<'_>, expected: &reference::Image<'_>, at: usize, len: usize) {
    let (actual, expected) = (actual.read(at, len), expected.read(at, len));
    assert_eq!(actual, expected, "at={at}, len={len}");
    if let (Some(actual), Some(expected)) = (actual, expected) {
        assert_eq!(
            matches!(actual, Cow::Borrowed(_)),
            matches!(expected, Cow::Borrowed(_)),
            "at={at}, len={len}"
        );
        if matches!(actual, Cow::Borrowed(_)) {
            assert_eq!(actual.as_ptr(), expected.as_ptr());
        }
    }
}
#[test]
fn boundaries_and_patch_positions_preserve_bytes_and_borrowing() {
    let base: Vec<_> = (0..131073usize).map(|i| i.wrapping_mul(71) as u8).collect();
    for patch in [
        None,
        Some(0),
        Some(4095),
        Some(4096),
        Some(8192),
        Some(65536),
        Some(131072),
    ] {
        let mut actual = Image::new(&base);
        let mut expected = reference::Image::new(&base);
        if let Some(at) = patch {
            actual.write(at, &[17]).unwrap();
            expected.write(at, &[17]).unwrap();
        }
        for at in [
            0,
            1,
            4095,
            4096,
            4097,
            8191,
            8192,
            65535,
            65536,
            131072,
            131073,
            131074,
            usize::MAX,
        ] {
            for len in [
                0,
                1,
                2,
                17,
                4095,
                4096,
                4097,
                8192,
                65536,
                131073,
                usize::MAX,
            ] {
                compare(&actual, &expected, at, len);
            }
        }
    }
}
#[test]
fn reads_after_edits_resizes_and_restoration_match_original() {
    let base: Vec<_> = (0..70001usize).map(|i| i.wrapping_mul(53) as u8).collect();
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    for round in 0..64 {
        let mut actual = Image::new(&base);
        let mut expected = reference::Image::new(&base);
        for step in 0..64 {
            match (step + round) % 5 {
                0 => {
                    let size = random() % 100_000;
                    actual.resize(size);
                    expected.resize(size);
                }
                1 => {
                    actual.discard_unchanged_pages();
                    expected.discard_unchanged_pages();
                }
                2 => {
                    let at = random() % (actual.len() + 1);
                    let len = (random() % 9000).min(actual.len() - at);
                    let byte = random() as u8;
                    assert_eq!(actual.fill(at, len, byte), expected.fill(at, len, byte));
                }
                _ => {
                    let at = random() % (actual.len() + 1);
                    let len = (random() % 9000).min(actual.len() - at);
                    let bytes = vec![random() as u8; len];
                    assert_eq!(actual.write(at, &bytes), expected.write(at, &bytes));
                }
            }
            for _ in 0..16 {
                let at = random() % (actual.len() + 2);
                let len = random() % 100_001;
                compare(&actual, &expected, at, len);
            }
            for at in [0, 1, 4095, 4096, 4097, actual.len()] {
                compare(&actual, &expected, at, 0);
            }
        }
    }
}

#[test]
fn empty_base_and_zero_length_reads_keep_the_original_ownership() {
    for size in [0, 1, 4096, 4097, 16384, 16385] {
        let mut actual = Image::new(&[]);
        let mut expected = reference::Image::new(&[]);
        actual.resize(size);
        expected.resize(size);
        for at in [0, 1, 4095, 4096, 4097, 16384, 16385] {
            for len in [0, 1, 4096, 16384, 16385] {
                compare(&actual, &expected, at, len);
            }
        }
    }
}
