use bald_macho_ids::{AtomId, InputSectionId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{
    ARM64_RELOC_SUBTRACTOR, CPU_TYPE_ARM64, CPU_TYPE_X86_64, N_EXT, N_SECT, Nlist64,
    RelocationInfo, X86_64_RELOC_SUBTRACTOR,
};
use bald_macho_unwind_graph::add_lsda_edges;
use bald_ragged_table::RaggedTable;

mod reference;

struct Random(u64);
impl Random {
    fn next(&mut self, limit: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (self.0 >> 32) as usize % limit
    }
}

fn object(cpu: i32) -> MachoObject<'static> {
    let mut object = MachoObject::empty(cpu);
    object.sections = (0..17)
        .map(|index| MachoSection {
            segname: "__TEXT".into(),
            sectname: match index {
                0 => "__eh_frame",
                1 => "__compact_unwind",
                8 | 10 | 12 | 14 | 16 => "__gcc_except_tab",
                _ => "__text",
            }
            .into(),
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
            n_type: if index == 7 {
                N_EXT
            } else {
                N_SECT | ((index % 2) * N_EXT)
            },
            n_sect: index + 2,
            n_desc: 0,
            n_value: 0,
        })
        .collect();
    object.sym_sect = (2..10).map(InputSectionId::from_u32).collect();
    object
}

fn generated(random: &mut Random, cpu: i32) -> MachoObject<'static> {
    let mut object = object(cpu);
    let subtractor = if cpu == CPU_TYPE_ARM64 {
        ARM64_RELOC_SUBTRACTOR
    } else {
        X86_64_RELOC_SUBTRACTOR
    };
    let mut bytes = Vec::new();
    for i in 0..1 + random.next(64) {
        let start = bytes.len();
        let size = [8, 16, 32][random.next(3)];
        bytes.extend_from_slice(&((size - 4) as u32).to_le_bytes());
        let id = if i == 0 || random.next(5) == 0 {
            0
        } else {
            start as u32 + 4
        };
        bytes.extend_from_slice(&id.to_le_bytes());
        bytes.resize(start + size, 0);
        for _ in 0..random.next(12) {
            let target = random.next(18) as u32;
            let kind = if random.next(3) == 0 { subtractor } else { 0 };
            let external = u32::from(random.next(4) == 0);
            object.sections[0].relocs.push(RelocationInfo {
                r_address: (start + random.next(size)) as i32,
                r_info: target | (external << 27) | (u32::from(kind) << 28),
            });
        }
    }
    let tail = bytes.len();
    bytes.extend_from_slice(&[0; 12]);
    object.sections[0].size = bytes.len() as u64;
    object.sections[0].rewritten = Some(bytes);
    object.sections[0].relocs.extend([
        RelocationInfo {
            r_address: tail as i32,
            r_info: 9,
        },
        RelocationInfo {
            r_address: -1,
            r_info: 9,
        },
    ]);
    // Unchanged compact-unwind handling must append edges in its original
    // order before the DWARF edges, including duplicate target addresses.
    object.sections[1].size = 4 * 32;
    for record in 0..4 {
        for field in [0, 16, 24, 24] {
            object.sections[1].relocs.push(RelocationInfo {
                r_address: record * 32 + field,
                r_info: 1 + random.next(17) as u32,
            });
        }
    }
    for section in &mut object.sections[..2] {
        for i in (1..section.relocs.len()).rev() {
            section.relocs.swap(i, random.next(i + 1));
        }
    }
    object
}

#[test]
fn arbitrary_records_and_relocations_match_frozen_graph() {
    let pools: Vec<_> = [1, 4]
        .into_iter()
        .map(|threads| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap()
        })
        .collect();
    let mut random = Random(19);
    for case in 0..300 {
        let cpu = if case % 2 == 0 {
            CPU_TYPE_ARM64
        } else {
            CPU_TYPE_X86_64
        };
        let objects: Vec<_> = (0..3).map(|_| generated(&mut random, cpu)).collect();
        for pool in &pools {
            pool.install(|| {
                let mut actual =
                    RaggedTable::from_fn(objects.iter().map(|o| o.sections.len()), |i, j| {
                        // Existing graph edges must be preserved, too.
                        vec![AtomId::from_indices_unchecked(i, j)]
                    });
                let mut expected = actual.clone();
                add_lsda_edges(&objects, &mut actual);
                reference::add_lsda_edges(&objects, &mut expected);
                assert_eq!(actual, expected, "case {case}");
            });
        }
    }
}

#[test]
fn duplicate_addresses_sort_targets_and_preserve_duplicate_edges() {
    let mut object = object(CPU_TYPE_ARM64);
    let bytes = [
        28u32.to_le_bytes().as_slice(),
        4u32.to_le_bytes().as_slice(),
        &[0; 24],
    ]
    .concat();
    let frame = &mut object.sections[0];
    frame.size = bytes.len() as u64;
    frame.rewritten = Some(bytes);
    // The function is the first (address, target) pair; other pairs at the
    // same address still participate in LSDA edge selection.
    frame.relocs = [(16, 11), (8, 9), (16, 9), (8, 3), (16, 11)]
        .map(|(r_address, target)| RelocationInfo {
            r_address,
            r_info: target,
        })
        .to_vec();
    let mut edges = RaggedTable::from_fn([17], |_, _| Vec::new());
    add_lsda_edges(&[object], &mut edges);
    assert_eq!(
        edges[0][2],
        [8, 8, 10, 10].map(|section| AtomId::from_indices_unchecked(0, section))
    );
    assert!(
        edges[0]
            .iter()
            .enumerate()
            .all(|(i, row)| i == 2 || row.is_empty())
    );
}

#[test]
fn empty_and_malformed_sections_match() {
    for bytes in [vec![], vec![0; 4], vec![1, 0, 0, 0], vec![255; 12]] {
        let mut object = object(CPU_TYPE_X86_64);
        object.sections[0].size = bytes.len() as u64;
        object.sections[0].rewritten = Some(bytes);
        let mut actual = RaggedTable::from_fn([17], |_, _| Vec::new());
        let mut expected = actual.clone();
        add_lsda_edges(std::slice::from_ref(&object), &mut actual);
        reference::add_lsda_edges(&[object], &mut expected);
        assert_eq!(actual, expected);
    }
}
