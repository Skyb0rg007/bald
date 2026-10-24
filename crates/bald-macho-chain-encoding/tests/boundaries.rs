use bald_macho_chain_encoding::{
    Auth, ImportRecordId, PreparedFixupKind, decode_auth, inline_bind_addend_fits, pack,
    pack_arm64e,
};

#[test]
fn independent_pointer_decode_at_index_addend_and_stride_boundaries() {
    for index in [0, 65535, 65536, 0xfffffe, 0xffffff] {
        for next in [0, 1, 2047] {
            for addend in [-(1 << 18), -1, 0, (1 << 18) - 1] {
                let kind = PreparedFixupKind::Bind {
                    record: ImportRecordId::new(index),
                    addend,
                };
                let word = pack_arm64e(kind, None, next).unwrap();
                assert_eq!(word & 0xffffff, u64::from(index));
                assert_eq!((word >> 51) & 2047, next);
                assert_eq!(((word >> 32) << 45) as i64 >> 45, addend);
                assert_eq!(word >> 62, 1);
            }
        }
        for addend in [0, 1, 255] {
            let word = pack(
                PreparedFixupKind::Bind {
                    record: ImportRecordId::new(index),
                    addend,
                },
                4095,
            )
            .unwrap();
            assert_eq!(word & 0xffffff, u64::from(index));
            assert_eq!((word >> 24) & 255, addend as u64);
            assert_eq!((word >> 51) & 4095, 4095);
        }
    }
    for key in 0..4u64 {
        let (auth, _) = decode_auth(0xbeef << 32 | 1 << 48 | key << 49);
        let word = pack_arm64e(
            PreparedFixupKind::Bind {
                record: ImportRecordId::new(65536),
                addend: 0,
            },
            Some(auth),
            2047,
        )
        .unwrap();
        assert_eq!(word & 0xffffff, 65536);
        assert_eq!((word >> 32) & 65535, 0xbeef);
        assert_eq!((word >> 48) & 1, 1);
        assert_eq!((word >> 49) & 3, key);
        assert_eq!(word >> 62, 3);
    }
    for (arm, auth, lower, upper) in [
        (false, None, 0, 255),
        (true, None, -(1 << 18), (1 << 18) - 1),
        (true, Some(Auth::default()), 0, 0),
    ] {
        assert!(inline_bind_addend_fits(arm, auth, lower));
        assert!(inline_bind_addend_fits(arm, auth, upper));
        assert!(!inline_bind_addend_fits(arm, auth, lower - 1));
        assert!(!inline_bind_addend_fits(arm, auth, upper + 1));
    }
}
