use bald_input_cache_check::{blob_check, rewritten_blob_check};

fn expected(blob: &[u8], base: usize, writes: &[(usize, &[u8])]) -> Option<u32> {
    // The pre-existing wire algorithm, including original write order.
    let mut bytes = blob.to_vec();
    for &(offset, replacement) in writes {
        let at = offset.checked_sub(base)?;
        bytes
            .get_mut(at..at.checked_add(replacement.len())?)?
            .copy_from_slice(replacement);
    }
    Some(blob_check(&bytes))
}

#[test]
fn streamed_checks_match_the_wire_hash_across_stripes_and_short_input_cutoffs() {
    for len in [
        0, 1, 8, 16, 17, 31, 32, 64, 127, 128, 129, 239, 240, 241, 255, 256, 257, 511, 512, 1023,
        1024, 1025, 4096, 16384, 65536,
    ] {
        let blob: Vec<_> = (0..len).map(|i| (i * 37) as u8).collect();
        let replacement: Vec<_> = blob.iter().map(|&b| b ^ 165).collect();
        for split in [0, 1, 16, 63, 64, 127, 128, 239, 240, 255, 256, 1023] {
            let split = split.min(len);
            for writes in [
                vec![],
                vec![(73 + split, &replacement[split..])],
                vec![(73, &replacement[..split])],
                vec![
                    (73 + split, &replacement[split..]),
                    (73, &replacement[..split]),
                ],
                vec![(73 + len, &[][..]), (73, &replacement[..])],
            ] {
                assert_eq!(
                    rewritten_blob_check(&blob, 73, writes.iter().copied()),
                    expected(&blob, 73, &writes),
                    "len={len}, split={split}"
                );
            }
        }
    }
}

#[test]
fn arbitrary_write_order_and_overlaps_preserve_last_write_wins() {
    let mut random = 0x91e1_0da5_4389_2567u64;
    for case in 0..500 {
        let len = case * 43 % 20000;
        let blob: Vec<_> = (0..len).map(|i| (i * 29 + case) as u8).collect();
        let mut writes = Vec::new();
        for i in 0..case % 32 {
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
            let at = (random >> 32) as usize % (len + 1);
            let count = (random as usize % 65).min(len - at);
            writes.push((at + 31, vec![i as u8; count]));
        }
        let writes: Vec<_> = writes
            .iter()
            .map(|(at, bytes)| (*at, bytes.as_slice()))
            .collect();
        assert_eq!(
            rewritten_blob_check(&blob, 31, writes.iter().copied()),
            expected(&blob, 31, &writes),
            "case={case}"
        );
    }
    let writes: &[(usize, &[u8])] = &[(107, b"one"), (105, b"second"), (107, b"last")];
    assert_eq!(
        rewritten_blob_check(&[0; 16], 100, writes.iter().copied()),
        expected(&[0; 16], 100, writes)
    );
}

#[test]
fn invalid_and_empty_writes_keep_the_original_bounds_contract() {
    for (base, writes) in [
        (100, vec![(99, &[][..])]),
        (100, vec![(117, &[][..])]),
        (100, vec![(115, &b"xx"[..])]),
        (0, vec![(usize::MAX, &b"x"[..])]),
        (100, vec![(100, &b"ok"[..]), (117, &[][..])]),
        (usize::MAX - 5, vec![(usize::MAX, &b"valid"[..])]),
    ] {
        assert_eq!(
            rewritten_blob_check(&[0; 16], base, writes.iter().copied()),
            expected(&[0; 16], base, &writes)
        );
    }
    let blob: Vec<_> = (0..4096).map(|i| (i * 17) as u8).collect();
    let writes: &[(usize, &[u8])] = &[(127, b"replacement")];
    let check = rewritten_blob_check(&blob, 73, writes.iter().copied()).unwrap();
    let mut damaged = blob.clone();
    damaged[1024] ^= 128;
    assert_ne!(
        rewritten_blob_check(&damaged, 73, writes.iter().copied()),
        Some(check)
    );
}
