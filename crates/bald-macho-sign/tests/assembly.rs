use bald_macho_sign::build_with_hashes;

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn be64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// An ad-hoc linker signature: one SuperBlob holding one version 0x20400
/// CodeDirectory, identifier after the 88-byte header, then page hashes.
#[test]
fn signature_layout_matches_the_code_directory_format() {
    let long_ident = "a".repeat(1024);
    for slots in [0usize, 1, 2, 16384] {
        let hashes: Vec<[u8; 32]> = (0..slots).map(|i| std::array::from_fn(|j| (i * 73 + j * 19) as u8)).collect();
        for ident in ["", "a.out", "日本🦀", &long_ident] {
            for main in [false, true] {
                let limit = (slots as u64 * 4096).saturating_sub(1);
                let blob =
                    build_with_hashes(ident, limit as usize + 19, limit, u64::MAX - 4096, u64::MAX, main, &hashes)
                        .unwrap();
                let cd_len = 88 + ident.len() + 1 + 32 * slots;
                assert_eq!(blob.len(), 20 + cd_len);
                assert_eq!([be32(&blob, 0), be32(&blob, 4), be32(&blob, 8)], [0xfade_0cc0, blob.len() as u32, 1]);
                assert_eq!([be32(&blob, 12), be32(&blob, 16)], [0, 20]);
                let cd = &blob[20..];
                assert_eq!(
                    [be32(cd, 0), be32(cd, 4), be32(cd, 8), be32(cd, 12)],
                    [0xfade_0c02, cd_len as u32, 0x20400, 0x0002_0002]
                );
                let hash_offset = 88 + ident.len() as u32 + 1;
                assert_eq!([be32(cd, 16), be32(cd, 20), be32(cd, 24)], [hash_offset, 88, 0]);
                assert_eq!([be32(cd, 28), be32(cd, 32)], [slots as u32, limit as u32]);
                assert_eq!(&cd[36..40], &[32, 2, 0, 12]);
                assert!(cd[40..64].iter().all(|&b| b == 0));
                assert_eq!([be64(cd, 64), be64(cd, 72), be64(cd, 80)], [u64::MAX - 4096, u64::MAX, u64::from(main)]);
                assert_eq!(&cd[88..88 + ident.len()], ident.as_bytes());
                assert_eq!(cd[88 + ident.len()], 0);
                assert_eq!(&cd[hash_offset as usize..], hashes.concat());
            }
        }
    }
}

#[test]
fn invalid_limits_identifiers_and_hash_counts_are_rejected() {
    let hashes = [[0x5a; 32]; 2];
    for ident in ["a.out", "bad\0name"] {
        for (file_len, limit, slots) in [(0, 0, 0), (0, 1, 1), (4096, 4096, 1), (4097, 4097, 2), (0, u64::MAX, 0)] {
            for count in 0..=hashes.len() {
                let result = build_with_hashes(ident, file_len, limit, 0, limit, true, &hashes[..count]);
                let valid = ident == "a.out" && limit <= file_len as u64 && count == slots;
                assert_eq!(result.is_ok(), valid, "{ident:?} {file_len} {limit} {count}");
            }
        }
    }
    let error = |file_len, limit, count| {
        build_with_hashes("a.out", file_len, limit, 0, limit, true, &hashes[..count]).unwrap_err().to_string()
    };
    assert_eq!(error(0, 1, 1), "Mach-O CodeDirectory code limit 1 exceeds the 0-byte image");
    assert_eq!(error(0, u64::MAX, 0), "Mach-O CodeDirectory code limit exceeds 4 GiB");
    assert_eq!(error(4096, 4096, 0), "Mach-O CodeDirectory has 1 code slots, but 0 page hashes");
}
