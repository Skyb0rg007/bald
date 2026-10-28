use bald_elf_abi::Rela;
use bald_reloc_records::{CompactRela, Relocations};

#[test]
fn sorted_tables_stay_borrowed_and_shuffled_tables_keep_tie_order() {
    let record = |offset, kind| Rela {
        r_offset: offset,
        r_info: kind,
        r_addend: 0,
    };
    for compact in [false, true] {
        let ordered = [record(0, 1), record(0, 2), record(4, 3)];
        let packed: Vec<_> = ordered
            .iter()
            .map(|record| CompactRela::encode(*record).unwrap())
            .collect();
        let input = if compact {
            Relocations::Compact(&packed)
        } else {
            Relocations::Full(&ordered)
        };
        let mut scratch = Vec::new();
        assert_eq!(input.in_offset_order(&mut scratch).is_compact(), compact);
        assert!(scratch.is_empty());
        let shuffled = [ordered[2], ordered[0], ordered[1]];
        let packed: Vec<_> = shuffled
            .iter()
            .map(|record| CompactRela::encode(*record).unwrap())
            .collect();
        let input = if compact {
            Relocations::Compact(&packed)
        } else {
            Relocations::Full(&shuffled)
        };
        assert_eq!(
            input
                .in_offset_order(&mut scratch)
                .iter()
                .map(|record| (record.r_offset, record.r_info))
                .collect::<Vec<_>>(),
            [(0, 1), (0, 2), (4, 3)]
        );
    }
}
