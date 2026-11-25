use bald_pe_incr_image::image::{Image, chunk_hashes, digest, digest_of};

#[test]
fn digests_bind_the_length_and_every_chunk() {
    let one = [1u128];
    let mut seen = std::collections::BTreeSet::new();
    for len in [0, 1, 1048575, 1048576, 1048577, usize::MAX] {
        for chunks in [&[][..], &one, &[0, 0], &[0, 1], &[1, 0], &[u128::MAX; 3]] {
            assert!(seen.insert(digest_of(len, chunks)), "len={len}, chunks={chunks:?}");
        }
    }
}

#[test]
fn fresh_patched_and_resized_images_digest_their_bytes() {
    for workers in [1, 4] {
        rayon::ThreadPoolBuilder::new().num_threads(workers).build().unwrap().install(|| {
            for len in [0usize, 1, 17, 239, 240, 241, 4095, 4096, 4097, 1048575, 1048576, 1048577, 3145805] {
                let bytes: Vec<_> = (0..len).map(|i| i.wrapping_mul(71) as u8).collect();
                let hashes = chunk_hashes(&bytes);
                assert_eq!(hashes.len(), len.div_ceil(1 << 20));
                assert_eq!(digest(&bytes), digest_of(len, &hashes));
                for change in 0..4 {
                    let mut image = Image::new(&bytes);
                    let mut model = bytes.clone();
                    match change {
                        1 if len != 0 => {
                            image.write(len / 2, &[0xa5]).unwrap();
                            model[len / 2] = 0xa5;
                        }
                        2 => {
                            image.resize(len / 2);
                            model.truncate(len / 2);
                        }
                        3 => {
                            image.resize(len + 33);
                            model.resize(len + 33, 0);
                        }
                        _ => {}
                    }
                    assert_eq!(image.digest(&hashes), digest(&model), "workers={workers}, len={len}, change={change}");
                }
            }
        });
    }
}
