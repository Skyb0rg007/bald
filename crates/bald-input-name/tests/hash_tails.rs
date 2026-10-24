use bald_input_name::{NH_KEY_WORDS, NameHashContext, c_str_hash2, name_bytes_hash, name_confirm};

#[test]
fn confirmation_matches_unchanged_producer_with_carries_nuls_and_unaligned_tails() {
    for seed in [0u64, u64::MAX, 0xd6e8feb86659fd93] {
        let words: [u64; NH_KEY_WORDS] =
            std::array::from_fn(|i| seed.wrapping_add((i as u64).wrapping_mul(0x9e3779b97f4a7c15)));
        let context = NameHashContext::default();
        assert!(context.install(&words));
        let keys = context.keys();
        for padding in 0..16 {
            for len in (0..66).chain([127, 128, 129, 255, 256, 257, 8191, 8192, 8193]) {
                let mut bytes = vec![0xff; padding + len];
                bytes.push(0);
                bytes.extend_from_slice(&[0xab; 16]);
                bytes.push(0);
                for value in 0..=255 {
                    if len != 0 {
                        bytes[padding + len / 2] = value;
                    }
                    let tail = &bytes[padding..];
                    let length = tail.iter().position(|&b| b == 0).unwrap();
                    let (name, route, confirm) = c_str_hash2(keys, &bytes, padding as u32);
                    assert_eq!(name, &tail[..length]);
                    assert_eq!(route, name_bytes_hash(name));
                    assert_eq!(
                        confirm,
                        name_confirm(keys, name),
                        "len={len}, pad={padding}"
                    );
                }
            }
        }
    }
}
