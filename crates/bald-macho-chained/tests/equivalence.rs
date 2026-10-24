mod reference;

use bald_macho_chain_encoding::{Fixup, FixupKind, Import, ImportId, SegmentSpan};
use bald_macho_chained::build;
use bald_macho_ids::DylibOrdinal;

#[test]
fn page_bounds_match_quotients_including_high_addresses_and_errors() {
    let mut state = 0x0078_324a_bc91_u64;
    let imports = [Import {
        name: b"imported".to_vec(),
        lib_ordinal: DylibOrdinal::from_raw(1),
        weak: false,
    }];
    for case in 0..3000usize {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let count = state as usize % 33;
        let base = if case.is_multiple_of(3) {
            u64::MAX - 511
        } else {
            0
        };
        let segments = [SegmentSpan {
            offset: base,
            size: 511,
            file_offset: 0,
        }];
        let mut fixups: Vec<_> = (0..count)
            .map(|i| {
                let jitter = if case.is_multiple_of(5) {
                    (state >> (i % 8)) % 7
                } else {
                    0
                };
                let kind = if i.is_multiple_of(3) {
                    FixupKind::Bind {
                        import: ImportId::new(0),
                        addend: [0, 8, 300, -8, 1 << 40][case % 5],
                    }
                } else {
                    FixupKind::Rebase {
                        target: 0x1000 + i as u64,
                    }
                };
                Fixup {
                    offset: base + i as u64 * 8 + jitter,
                    kind,
                    auth: None,
                }
            })
            .collect();
        if case.is_multiple_of(7) {
            fixups.push(Fixup {
                offset: base + 511,
                kind: FixupKind::Rebase { target: 0 },
                auth: None,
            });
        }
        if !case.is_multiple_of(2) {
            fixups.reverse();
        }
        let mut expected_fixups = fixups.clone();
        let mut image = vec![0xa5; 512];
        let mut expected_image = image.clone();
        let page_size = [1, 3, 7, 31, 32, 255, 4096, 16384, 65535, 0, 65536][case % 11];
        let arm64e = case.is_multiple_of(2);
        let actual = build(
            &mut image,
            &segments,
            &mut fixups,
            &imports,
            page_size,
            arm64e,
        )
        .map_err(|e| format!("{e:?}"));
        let expected = reference::build(
            &mut expected_image,
            &segments,
            &mut expected_fixups,
            &imports,
            page_size,
            arm64e,
        )
        .map_err(|e| format!("{e:?}"));
        assert_eq!(actual, expected, "case={case}");
        assert_eq!(image, expected_image, "partial writes case={case}");
        assert_eq!(fixups, expected_fixups, "sorted fixups case={case}");
    }
}
