use bald_elf_abi::Rela;

use crate::{CompactRela, Relocations};

fn fields(row: Rela) -> (u64, u64, i64) {
    (row.r_offset, row.r_info, row.r_addend)
}

#[test]
fn exact_encoding_boundaries_and_full_width_rejections() {
    for offset in [0, 1, u32::MAX as u64] {
        for symbol in [0, 1, u32::MAX as u64] {
            for kind in [0, 1, u32::MAX as u64] {
                for addend in [i32::MIN as i64, -1, 0, i32::MAX as i64] {
                    let row = Rela {
                        r_offset: offset,
                        r_info: (symbol << 32) | kind,
                        r_addend: addend,
                    };
                    assert_eq!(
                        fields(CompactRela::encode(row).unwrap().decode()),
                        fields(row)
                    );
                }
            }
        }
    }
    let base = Rela {
        r_offset: 0,
        r_info: 0,
        r_addend: 0,
    };
    for row in [
        Rela {
            r_offset: 1 << 32,
            ..base
        },
        Rela {
            r_offset: u64::MAX,
            ..base
        },
        Rela {
            r_addend: i32::MAX as i64 + 1,
            ..base
        },
        Rela {
            r_addend: i32::MIN as i64 - 1,
            ..base
        },
        Rela {
            r_addend: i64::MAX,
            ..base
        },
        Rela {
            r_addend: i64::MIN,
            ..base
        },
    ] {
        assert!(CompactRela::encode(row).is_none());
    }
    assert_eq!(std::mem::size_of::<CompactRela>(), 16);
    assert_eq!(std::mem::align_of::<CompactRela>(), 8);
    assert!(!std::mem::needs_drop::<CompactRela>());
}

#[test]
fn native_borrowing_and_both_iterator_forms_preserve_order_and_bounds() {
    let full: Vec<_> = (0..257)
        .map(|i| Rela {
            r_offset: i * 8,
            r_info: ((i * 13) << 32) | (i % 1024),
            r_addend: (i as i64 - 128) * 19,
        })
        .collect();
    let compact: Vec<_> = full
        .iter()
        .map(|row| CompactRela::encode(*row).unwrap())
        .collect();
    let native = Relocations::Full(&full);
    let Relocations::Full(borrowed) = native.slice(3..19) else {
        panic!("native changed storage")
    };
    assert!(std::ptr::eq(borrowed.as_ptr(), full[3..].as_ptr()));
    for view in [native, Relocations::Compact(&compact)] {
        assert_eq!(view.len(), full.len());
        assert_eq!(
            view.iter().map(fields).collect::<Vec<_>>(),
            full.iter().copied().map(fields).collect::<Vec<_>>()
        );
        assert!(view.get(full.len()).is_none());
        assert_eq!(view.partition_point(|row| row.r_offset < 800), 100);
        assert!(view.slice(8..8).is_empty());
        assert_eq!(
            view.slice(3..19).iter().map(fields).collect::<Vec<_>>(),
            full[3..19].iter().copied().map(fields).collect::<Vec<_>>()
        );
        let mut iter = view.iter();
        assert_eq!(fields(iter.next().unwrap()), fields(full[0]));
        assert_eq!(fields(iter.next_back().unwrap()), fields(full[256]));
        assert_eq!(fields(iter.nth(2).unwrap()), fields(full[3]));
        assert_eq!(fields(iter.nth_back(1).unwrap()), fields(full[254]));
        assert_eq!(iter.len(), 250);
        assert_eq!(iter.clone().count(), 250);
        assert_eq!(fields(iter.clone().last().unwrap()), fields(full[253]));
        assert!(iter.nth(1000).is_none());
        assert!(iter.next().is_none() && iter.next_back().is_none());
        assert!(std::panic::catch_unwind(|| view.slice(0..full.len() + 1)).is_err());
    }
}
