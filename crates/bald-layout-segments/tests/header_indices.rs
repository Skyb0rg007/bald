use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_types::{SHF_ALLOC, SHT_PROGBITS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_segments::header_indices;

mod header_reference;

fn section(i: usize, kind: usize, geometry: usize, len: usize) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: format!(".s{i}").into_bytes().into_boxed_slice(),
        flags: if kind & 1 == 0 { SHF_ALLOC } else { 0 },
        size: if kind & 2 == 0 { 16 } else { 0 },
        addr: match geometry {
            0 => i * 32,
            1 => (len - i) * 32,
            2 => i % 2 * 16,
            _ => i * 4,
        } as u64,
        sh_type: SHT_PROGBITS,
        align: 8,
        lma: Lma::new(0),
        offset: FileOffset::new(0),
        script_command: None,
        entsize: 0,
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

#[test]
fn lazy_address_index_matches_collected_for_omissions_ties_and_repeated_ids() {
    for len in 0..=4 {
        for pattern in 0usize..4usize.pow(len) {
            for geometry in 0..4 {
                let mut code = pattern;
                let sections: Vec<_> = (0..len as usize)
                    .map(|i| {
                        let kind = code % 4;
                        code /= 4;
                        section(i, kind, geometry, len as usize)
                    })
                    .collect();
                for mask in 0..1usize << len {
                    let mut order: Vec<_> = (0..len as usize)
                        .filter(|i| mask & (1 << i) != 0)
                        .map(OutputSectionId::from_usize_unchecked)
                        .collect();
                    for _ in 0..2 {
                        for repeated in [false, true] {
                            let mut input = order.clone();
                            if repeated && let Some(&id) = order.first() {
                                input.push(id);
                            }
                            assert_eq!(
                                header_indices(&sections, &input),
                                header_reference::header_indices(&sections, &input),
                                "len={len} pattern={pattern} geometry={geometry} order={input:?}"
                            );
                        }
                        order.reverse();
                    }
                }
            }
        }
    }
}

#[test]
fn omitted_allocated_sections_keep_containment_and_neighbour_precedence() {
    let mut sections: Vec<_> = (0..4).map(|i| section(i, 0, 0, 4)).collect();
    sections[0].addr = 100;
    sections[0].size = 80;
    sections[1].addr = 140;
    sections[1].size = 0;
    sections[2].addr = 150;
    sections[3].flags = 0;
    let order = [
        OutputSectionId::from_usize_unchecked(0),
        OutputSectionId::from_usize_unchecked(1),
    ];
    assert_eq!(header_indices(&sections, &order), [1, 2, 1, 0]);
    sections[2].addr = 200;
    assert_eq!(header_indices(&sections, &order), [1, 2, 2, 0]);
    sections[2].addr = 50;
    assert_eq!(header_indices(&sections, &order), [1, 2, 1, 0]);
    assert_eq!(header_indices(&sections, &[]), [0, 0, 0, 0]);
}

#[test]
fn a_single_omission_preserves_checked_overflow_visit_order() {
    let mut sections: Vec<_> = (0..4).map(|i| section(i, 0, 0, 4)).collect();
    let order = [
        OutputSectionId::from_usize_unchecked(0),
        OutputSectionId::from_usize_unchecked(1),
        OutputSectionId::from_usize_unchecked(2),
    ];
    for (overflow, query) in [(0, u64::MAX - 4), (1, u64::MAX - 4), (2, u64::MAX)] {
        for s in &mut sections {
            s.addr = u64::MAX - 16;
            s.size = 16;
        }
        sections[overflow].size = 32;
        sections[3].addr = query;
        let actual = std::panic::catch_unwind(|| header_indices(&sections, &order));
        let expected =
            std::panic::catch_unwind(|| header_reference::header_indices(&sections, &order));
        match (actual, expected) {
            (Ok(a), Ok(b)) => assert_eq!(a, b),
            (Err(_), Err(_)) => {}
            _ => panic!("overflow behavior changed"),
        }
    }
    sections[0].addr = u64::MAX - 32;
    sections[0].size = 64;
    sections[1].addr = u64::MAX - 8;
    sections[1].size = 4;
    sections[2].flags = 0;
    sections[3].addr = u64::MAX - 6;
    assert_eq!(header_indices(&sections, &order), [1, 2, 3, 2]);
}
