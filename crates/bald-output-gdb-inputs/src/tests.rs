use super::find;
use bald_elf_abi::Rela;
use bald_reloc_records::{CompactRela, Relocations};

fn fields(row: Rela) -> (u64, u64, i64) {
    (row.r_offset, row.r_info, row.r_addend)
}

#[test]
fn lookup_preserves_first_matches_gaps_and_duplicates_in_both_representations() {
    for n in [0, 1, 2, 7, 17, 1024] {
        let mut rows: Vec<_> = (0..n)
            .map(|i| Rela {
                r_offset: i as u64 / 3 * 7,
                r_info: i as u64 + 1,
                r_addend: -(i as i64),
            })
            .collect();
        for reverse in [false, true] {
            if reverse {
                rows.reverse();
            }
            let compact: Vec<_> = rows
                .iter()
                .map(|&row| CompactRela::encode(row).unwrap())
                .collect();
            for relas in [Relocations::Full(&rows), Relocations::Compact(&compact)] {
                let sorted = relas.is_sorted_by_key(|row| row.r_offset);
                let mut first = 0;
                for offset in 0..n as u64 * 7 / 3 + 10 {
                    // Repeated queries must still choose the first duplicate.
                    for _ in 0..2 {
                        let expected = rows.iter().copied().find(|row| row.r_offset == offset);
                        assert_eq!(
                            find(&relas, sorted, &mut first, offset).map(fields),
                            expected.map(fields)
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn full_relocations_keep_wide_offsets_and_addends() {
    let rows = [1, u64::from(u32::MAX) + 7, u64::MAX].map(|offset| Rela {
        r_offset: offset,
        r_info: 0x1_0000_0002,
        r_addend: i64::MIN,
    });
    let relas = Relocations::Full(&rows);
    let mut first = 0;
    for offset in [0, 1, 2, u64::from(u32::MAX) + 7, u64::MAX] {
        let expected = rows.iter().copied().find(|row| row.r_offset == offset);
        assert_eq!(
            find(&relas, true, &mut first, offset).map(fields),
            expected.map(fields)
        );
    }
}
