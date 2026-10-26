use bald_input_name::{NH_KEY_WORDS, NameHashContext, c_str_hash2, name_bytes_hash, name_confirm};

#[test]
fn persisted_short_route_hashes_stay_identical() {
    let expected = [
        0,
        0x8417db81f3e58d4a,
        0x9e5a03191aabbdac,
        0xeda033c168d387b7,
        0x58fb980964827abd,
        0x86c3204882db289b,
        0x12e2b0dc34f2168c,
        0x0f7fed30f88dcc83,
    ];
    for (length, hash) in expected.into_iter().enumerate() {
        assert_eq!(name_bytes_hash(&b"abcdefg"[..length]), hash);
    }
}

fn scalar_nh(keys: &[u64], name: &[u8]) -> u64 {
    let mut words: Vec<u64> = name
        .chunks(8)
        .map(|chunk| {
            chunk
                .iter()
                .enumerate()
                .fold(0, |word, (i, &byte)| word | (u64::from(byte) << (i * 8)))
        })
        .collect();
    words.push(name.len() as u64);
    if !words.len().is_multiple_of(2) {
        words.push(0);
    }
    let sum = words
        .as_chunks::<2>()
        .0
        .iter()
        .enumerate()
        .fold(0u128, |sum, (i, pair)| {
            sum.wrapping_add(
                u128::from(pair[0].wrapping_add(keys[i * 2]))
                    .wrapping_mul(u128::from(pair[1].wrapping_add(keys[i * 2 + 1]))),
            )
        });
    sum as u64 ^ (sum >> 64) as u64
}

#[test]
fn short_confirmation_keeps_scalar_nh_bits_for_all_byte_values_and_offsets() {
    for seed in [0u64, u64::MAX, 0xd6e8feb86659fd93] {
        let words: [u64; NH_KEY_WORDS] =
            std::array::from_fn(|i| seed.wrapping_add((i as u64).wrapping_mul(0x9e3779b97f4a7c15)));
        let context = NameHashContext::default();
        assert!(context.install(&words));
        for length in 0..16 {
            for value in 0..=255 {
                let name: Vec<u8> = (0..length)
                    .map(|i| (value as u8).wrapping_add((i * 73) as u8))
                    .collect();
                assert_eq!(
                    name_confirm(context.keys(), &name),
                    scalar_nh(&words, &name)
                );
                for offset in 0..8 {
                    let mut table = vec![0xa5; offset];
                    table.extend_from_slice(&name);
                    table.push(0);
                    let end = name.iter().position(|&byte| byte == 0).unwrap_or(length);
                    let (actual, _, confirm) = c_str_hash2(context.keys(), &table, offset as u32);
                    assert_eq!(actual, &name[..end]);
                    assert_eq!(confirm, scalar_nh(&words, &name[..end]));
                }
            }
        }
    }
}
