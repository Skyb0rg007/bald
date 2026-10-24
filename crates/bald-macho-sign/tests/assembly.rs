mod reference;

use bald_macho_sign::build_with_hashes;

#[test]
fn signature_bytes_match_frozen_assembly_across_header_and_hash_boundaries() {
    let long_ident = "a".repeat(1024);
    for slots in [0, 1, 2, 31, 32, 16384] {
        let hashes: Vec<[u8; 32]> = (0..slots)
            .map(|i| std::array::from_fn(|j| (i * 73 + j * 19) as u8))
            .collect();
        for ident in ["", "a.out", "日本🦀", &long_ident] {
            for tail in [0, 1] {
                let limit = (slots as u64 * 4096).saturating_sub(tail);
                for main in [false, true] {
                    let expected = reference::build_with_hashes(
                        ident,
                        limit as usize + 19,
                        limit,
                        u64::MAX - 4096,
                        u64::MAX,
                        main,
                        &hashes,
                    )
                    .unwrap();
                    let actual = build_with_hashes(
                        ident,
                        limit as usize + 19,
                        limit,
                        u64::MAX - 4096,
                        u64::MAX,
                        main,
                        &hashes,
                    )
                    .unwrap();
                    assert_eq!(actual, expected, "slots={slots} tail={tail} main={main}");
                }
            }
        }
    }
}

#[test]
fn invalid_limits_identifiers_and_hash_counts_keep_error_precedence() {
    let hashes = [[0x5a; 32]; 2];
    for ident in ["a.out", "bad\0name"] {
        for (file_len, limit) in [(0, 0), (0, 1), (4096, 4096), (4097, 4097), (0, u64::MAX)] {
            for count in 0..=hashes.len() {
                assert_eq!(
                    build_with_hashes(ident, file_len, limit, 0, limit, true, &hashes[..count])
                        .map_err(|e| e.to_string()),
                    reference::build_with_hashes(
                        ident,
                        file_len,
                        limit,
                        0,
                        limit,
                        true,
                        &hashes[..count]
                    )
                    .map_err(|e| e.to_string())
                );
            }
        }
    }
}
