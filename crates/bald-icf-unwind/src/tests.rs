use super::FdeIndex;
use bald_icf_types::FdeRef;
use bald_input_types::SectionId;

fn record(ordinal: u32) -> FdeRef {
    FdeRef {
        eh_shndx: SectionId::from_u32(1),
        off: ordinal,
        len: 16,
        cie_off: 0,
        cie_len: 8,
        relocations_sorted: true,
        fde_relas: (ordinal, 0),
        cie_relas: (0, 0),
    }
}

#[test]
fn dense_ranges_preserve_sparse_sections_and_stable_duplicate_record_order() {
    for (count, keys) in [
        (0, vec![]),
        (16, vec![]),
        (1, vec![0, 0, 0]),
        (16, vec![8, 2, 2, 8, 1, 15, 2]),
        (65_537, vec![65_536, 1, 65_536, 0]),
    ] {
        let map = keys
            .iter()
            .enumerate()
            .map(|(i, &s)| (s, record(i as u32)))
            .collect();
        let index = FdeIndex::new(count, map, Vec::new()).unwrap();
        let mut prefix = 0;
        for section in 0..count + 3 {
            let expected: Vec<_> = keys
                .iter()
                .enumerate()
                .filter_map(|(i, &key)| (key as usize == section).then_some(i as u32))
                .collect();
            let span = index.span(SectionId::from_usize_unchecked(section));
            assert_eq!(span, prefix..prefix + expected.len() as u32);
            let actual: Vec<_> = index.records(&span).iter().map(|fde| fde.off).collect();
            assert_eq!(actual, expected);
            prefix = span.end;
        }
        assert_eq!(prefix as usize, keys.len());
    }
}

#[test]
fn out_of_domain_dense_keys_are_rejected_without_narrowing_them() {
    assert!(FdeIndex::new(16, vec![(u32::MAX, record(0))], Vec::new()).is_none());
}
