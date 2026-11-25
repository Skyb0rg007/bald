use bald_pe_incr_image::image::Image;
use std::borrow::Cow;

/// Check a read against a plain byte vector: the same bytes, borrowed from
/// the base exactly when no patched page covers them.
fn compare(actual: &Image<'_>, model: &[u8], at: usize, len: usize) {
    let expected = at.checked_add(len).and_then(|end| model.get(at..end));
    let read = actual.read(at, len);
    assert_eq!(read.as_deref(), expected, "at={at}, len={len}");
    if let Some(Cow::Borrowed(bytes)) = read {
        assert!(at + len <= actual.base().len(), "at={at}, len={len}");
        assert_eq!(bytes.as_ptr(), actual.base()[at..].as_ptr(), "at={at}, len={len}");
    }
}

#[test]
fn untouched_reads_borrow_the_base_and_patched_pages_are_copied() {
    let base: Vec<_> = (0..131073usize).map(|i| i.wrapping_mul(71) as u8).collect();
    let image = Image::new(&base);
    for (at, len) in [(0, 0), (0, 131073), (4095, 2), (131073, 0)] {
        assert!(matches!(image.read(at, len), Some(Cow::Borrowed(_))), "at={at}, len={len}");
    }
    for patch in [None, Some(0), Some(4095), Some(4096), Some(8192), Some(65536), Some(131072)] {
        let mut image = Image::new(&base);
        let mut model = base.clone();
        if let Some(at) = patch {
            image.write(at, &[17]).unwrap();
            model[at] = 17;
            let page = at / 4096 * 4096;
            assert!(matches!(image.read(page, 1), Some(Cow::Owned(_))));
        }
        for at in [0, 1, 4095, 4096, 4097, 8191, 8192, 65535, 65536, 131072, 131073, 131074, usize::MAX] {
            for len in [0, 1, 2, 17, 4095, 4096, 4097, 8192, 65536, 131073, usize::MAX] {
                compare(&image, &model, at, len);
            }
        }
    }
}

#[test]
fn reads_after_edits_resizes_and_restoration_match_a_byte_vector() {
    let base: Vec<_> = (0..70001usize).map(|i| i.wrapping_mul(53) as u8).collect();
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    for round in 0..64 {
        let mut image = Image::new(&base);
        let mut model = base.clone();
        for step in 0..64 {
            match (step + round) % 5 {
                0 => {
                    let size = random() % 100_000;
                    image.resize(size);
                    model.resize(size, 0);
                }
                1 => image.discard_unchanged_pages(),
                2 => {
                    let at = random() % (image.len() + 1);
                    let len = (random() % 9000).min(image.len() - at);
                    let byte = random() as u8;
                    image.fill(at, len, byte).unwrap();
                    model[at..at + len].fill(byte);
                }
                _ => {
                    let at = random() % (image.len() + 1);
                    let len = (random() % 9000).min(image.len() - at);
                    let bytes = vec![random() as u8; len];
                    image.write(at, &bytes).unwrap();
                    model[at..at + len].copy_from_slice(&bytes);
                }
            }
            assert_eq!(image.len(), model.len());
            assert!(image.write(model.len(), &[0]).is_err());
            for _ in 0..16 {
                let at = random() % (image.len() + 2);
                let len = random() % 100_001;
                compare(&image, &model, at, len);
            }
            for at in [0, 1, 4095, 4096, 4097, image.len()] {
                compare(&image, &model, at, 0);
            }
        }
    }
}

#[test]
fn an_empty_base_grows_with_zeros() {
    for size in [0, 1, 4096, 4097, 16384, 16385] {
        let mut image = Image::new(&[]);
        image.resize(size);
        let model = vec![0; size];
        for at in [0, 1, 4095, 4096, 4097, 16384, 16385] {
            for len in [0, 1, 4096, 16384, 16385] {
                compare(&image, &model, at, len);
            }
        }
    }
}
