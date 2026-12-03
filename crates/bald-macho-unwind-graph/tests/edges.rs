use bald_macho_ids::{AtomId, InputSectionId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{CPU_TYPE_ARM64, CPU_TYPE_X86_64, N_EXT, N_SECT, Nlist64, RelocationInfo};
use bald_macho_unwind_graph::add_lsda_edges;
use bald_ragged_table::RaggedTable;

fn object(cpu: i32) -> MachoObject<'static> {
    let mut object = MachoObject::empty(cpu);
    object.sections = (0..17)
        .map(|index| MachoSection {
            segname: bald_macho_section_name::SectionName::literal("__TEXT"),
            sectname: bald_macho_section_name::SectionName::literal(match index {
                0 => "__eh_frame",
                1 => "__compact_unwind",
                8 | 10 | 12 | 14 | 16 => "__gcc_except_tab",
                _ => "__text",
            }),
            addr: 0,
            size: 0,
            offset: 0,
            align_pow2: 2,
            alignment_offset: 0,
            flags: 0,
            input_section: InputSectionId::from_usize_unchecked(index),
            relocs: Vec::new(),
            rewritten: None,
        })
        .collect();
    object.symbols = (0..8)
        .map(|index| Nlist64 {
            n_strx: 0,
            n_type: if index == 7 { N_EXT } else { N_SECT | ((index % 2) * N_EXT) },
            n_sect: index + 2,
            n_desc: 0,
            n_value: 0,
        })
        .collect();
    object.sym_sect = (2..10).map(InputSectionId::from_u32).collect();
    object
}

/// Compact-unwind records point their function at the LSDA, then at a
/// personality routine unless that is an external symbol.
#[test]
fn compact_unwind_records_add_lsda_and_local_personality_edges() {
    let mut object = object(CPU_TYPE_ARM64);
    let unwind = &mut object.sections[1];
    unwind.size = 64;
    let external = 1 << 27;
    unwind.relocs = [(56, 2 | external), (0, 3), (24, 9), (16, 5), (32, 4), (48, 1 | external)]
        .map(|(r_address, r_info)| RelocationInfo { r_address, r_info })
        .to_vec();
    let mut edges = RaggedTable::from_fn([17], |_, section| vec![AtomId::from_indices_unchecked(0, section)]);
    add_lsda_edges(&[object], &mut edges);
    let atom = |section| AtomId::from_indices_unchecked(0, section);
    assert_eq!(edges[0][2], [atom(2), atom(8), atom(4)]);
    assert_eq!(edges[0][3], [atom(3), atom(4)]);
    assert!(edges[0].iter().enumerate().all(|(i, row)| i == 2 || i == 3 || row == &[atom(i)]));
}

#[test]
fn duplicate_addresses_sort_targets_and_preserve_duplicate_edges() {
    let mut object = object(CPU_TYPE_ARM64);
    let bytes = [28u32.to_le_bytes().as_slice(), 4u32.to_le_bytes().as_slice(), &[0; 24]].concat();
    let frame = &mut object.sections[0];
    frame.size = bytes.len() as u64;
    frame.rewritten = Some(bytes);
    // The function is the first (address, target) pair; other pairs at the
    // same address still participate in LSDA edge selection.
    frame.relocs = [(16, 11), (8, 9), (16, 9), (8, 3), (16, 11)]
        .map(|(r_address, target)| RelocationInfo { r_address, r_info: target })
        .to_vec();
    let mut edges = RaggedTable::from_fn([17], |_, _| Vec::new());
    add_lsda_edges(&[object], &mut edges);
    assert_eq!(edges[0][2], [8, 8, 10, 10].map(|section| AtomId::from_indices_unchecked(0, section)));
    assert!(edges[0].iter().enumerate().all(|(i, row)| i == 2 || row.is_empty()));
}

#[test]
fn empty_and_malformed_sections_add_no_edges() {
    for bytes in [vec![], vec![0; 4], vec![1, 0, 0, 0], vec![255; 12]] {
        let mut object = object(CPU_TYPE_X86_64);
        object.sections[0].size = bytes.len() as u64;
        object.sections[0].rewritten = Some(bytes);
        object.sections[0].relocs = vec![RelocationInfo { r_address: 8, r_info: 3 }];
        let mut edges = RaggedTable::from_fn([17], |_, _| Vec::new());
        add_lsda_edges(&[object], &mut edges);
        assert!(edges[0].iter().all(Vec::is_empty));
    }
}
