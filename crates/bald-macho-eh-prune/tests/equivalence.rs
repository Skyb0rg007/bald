use bald_macho_eh_prune::prune_eh_frame;
use bald_macho_ids::InputSectionId;
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{
    ARM64_RELOC_SUBTRACTOR, CPU_TYPE_ARM64, CPU_TYPE_X86_64, RelocationInfo,
    X86_64_RELOC_SUBTRACTOR,
};

mod reference;

fn object(
    bytes: Vec<u8>,
    relocs: Vec<RelocationInfo>,
    cpu: i32,
    align: u32,
) -> MachoObject<'static> {
    let mut obj = MachoObject::empty(cpu);
    obj.sections.clear();
    obj.sections.push(MachoSection {
        segname: "__TEXT".into(),
        sectname: "__eh_frame".into(),
        addr: 0,
        size: bytes.len() as u64,
        offset: 0,
        align_pow2: align,
        alignment_offset: 0,
        flags: 0,
        input_section: InputSectionId::from_u32(0),
        relocs,
        rewritten: Some(bytes),
    });
    obj
}

fn compare(bytes: &[u8], relocs: &[RelocationInfo], cpu: i32, align: u32, live: &[bool]) {
    let mut actual = [object(bytes.to_vec(), relocs.to_vec(), cpu, align)];
    let mut expected = [object(bytes.to_vec(), relocs.to_vec(), cpu, align)];
    let is_live = |atom: bald_macho_ids::AtomId| live[atom.section().index() % live.len()];
    prune_eh_frame(&mut actual, is_live);
    reference::prune_eh_frame(&mut expected, is_live);
    let actual = &actual[0].sections[0];
    let expected = &expected[0].sections[0];
    assert_eq!(actual.size, expected.size);
    assert_eq!(actual.rewritten, expected.rewritten);
    let coordinates = |relocs: &[RelocationInfo]| {
        relocs
            .iter()
            .map(|r| (r.r_address, r.r_info))
            .collect::<Vec<_>>()
    };
    assert_eq!(coordinates(&actual.relocs), coordinates(&expected.relocs));
}

#[test]
fn generated_records_match_frozen_pruner() {
    let mut seed = 77u64;
    let mut next = |limit| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 32) as usize % limit
    };
    for case in 0..600 {
        let cpu = if case % 2 == 0 {
            CPU_TYPE_ARM64
        } else {
            CPU_TYPE_X86_64
        };
        let subtractor = if cpu == CPU_TYPE_ARM64 {
            ARM64_RELOC_SUBTRACTOR
        } else {
            X86_64_RELOC_SUBTRACTOR
        };
        let mut bytes = Vec::new();
        let mut relocs = Vec::new();
        let mut cies = Vec::new();
        let mut starts = Vec::new();
        for i in 0..1 + next(100) {
            let start = bytes.len();
            starts.push(start);
            let is_cie = i == 0 || next(5) == 0;
            let pointer = if is_cie {
                cies.push(start);
                0
            } else {
                (start + 4 - cies[next(cies.len())]) as u32
            };
            bytes.extend_from_slice(&28u32.to_le_bytes());
            bytes.extend_from_slice(&pointer.to_le_bytes());
            bytes.extend_from_slice(&(-(start as i64 + 8)).to_le_bytes());
            bytes.extend_from_slice(&(-123i64).to_le_bytes());
            bytes.extend_from_slice(&[0; 8]);
            if !is_cie && next(8) != 0 {
                let symbol = 1 + next(100) as u32;
                let width = if next(2) == 0 { 2 } else { 3 };
                for kind in [subtractor, 0] {
                    relocs.push(RelocationInfo {
                        r_address: (start + 8) as i32,
                        r_info: symbol | (width << 25) | (u32::from(kind) << 28),
                    });
                }
                // A second field's adjustment must follow source order within
                // an entry, including when the declared widths overlap.
                if next(3) == 0 {
                    relocs.push(RelocationInfo {
                        r_address: (start + 12) as i32,
                        r_info: 1 | (2 << 25) | (u32::from(subtractor) << 28),
                    });
                }
            }
        }
        // Keep every CIE referenced in this legacy-equivalence matrix.
        // F768 intentionally changes orphan-CIE retention; its independent
        // wire witnesses below and native reference tests cover that policy.
        for cie in cies {
            let start = bytes.len();
            bytes.extend_from_slice(&28u32.to_le_bytes());
            bytes.extend_from_slice(&((start + 4 - cie) as u32).to_le_bytes());
            bytes.extend_from_slice(&[0; 24]); // no relocation: conservatively live
        }
        let tail = bytes.len();
        bytes.extend_from_slice(&[0; 12]);
        relocs.push(RelocationInfo {
            r_address: tail as i32,
            r_info: 0,
        });
        relocs.push(RelocationInfo {
            r_address: -1,
            r_info: 0,
        });
        // Pruning accepts arbitrary relocation order; the input order must
        // survive even when entries move and field writes overlap.
        for i in (1..relocs.len()).rev() {
            relocs.swap(i, next(i + 1));
        }
        let live: Vec<bool> = (0..100).map(|_| next(3) == 0).collect();
        compare(&bytes, &relocs, cpu, (case % 6) as u32, &live);
        if case % 20 == 0 {
            compare(&bytes, &relocs, cpu, 3, &[true]);
            compare(&bytes, &relocs, cpu, 3, &[false]);
        }
    }
}

#[test]
fn unexpected_framing_and_short_records_match() {
    for bytes in [
        vec![],
        vec![0; 4],
        vec![1, 0, 0, 0],
        [u32::MAX.to_le_bytes(), [0; 4]].concat(),
    ] {
        let relocs = [
            RelocationInfo {
                r_address: 8,
                r_info: 2,
            },
            RelocationInfo {
                r_address: 16,
                r_info: 1,
            },
        ];
        compare(&bytes, &relocs, CPU_TYPE_ARM64, 4, &[false, true]);
    }
}

#[test]
fn repairs_offsets_and_back_pointers() {
    let mut bytes = [12u32.to_le_bytes().as_slice(), &[0; 12]].concat();
    for pointer in [20u32, 52] {
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&pointer.to_le_bytes());
        bytes.extend_from_slice(&(-72i64).to_le_bytes());
        bytes.extend_from_slice(&[0; 16]);
    }
    let relocs = vec![
        RelocationInfo {
            r_address: 24,
            r_info: 1 | (3 << 25),
        },
        RelocationInfo {
            r_address: 56,
            r_info: 1 | (3 << 25) | (u32::from(X86_64_RELOC_SUBTRACTOR) << 28),
        },
        RelocationInfo {
            r_address: 56,
            r_info: 2 | (3 << 25),
        },
    ];
    let mut objects = [object(bytes, relocs, CPU_TYPE_X86_64, 3)];
    prune_eh_frame(&mut objects, |atom| atom.section().index() == 1);
    let section = &objects[0].sections[0];
    let bytes = objects[0].section_bytes(section);
    assert_eq!(bytes.len(), 48);
    assert_eq!(&bytes[20..24], &20u32.to_le_bytes());
    assert_eq!(&bytes[24..32], &(-40i64).to_le_bytes());
    assert_eq!(section.relocs.len(), 2);
    assert!(section.relocs.iter().all(|r| r.r_address == 24));
}

#[test]
fn orphan_cie_and_personality_relocation_are_removed() {
    let bytes = [12u32.to_le_bytes().as_slice(), &[0; 12], &[0; 4]].concat();
    let mut objects = [object(
        bytes,
        vec![RelocationInfo {
            r_address: 8,
            r_info: 0,
        }],
        CPU_TYPE_ARM64,
        2,
    )];
    prune_eh_frame(&mut objects, |_| false);
    let section = &objects[0].sections[0];
    assert_eq!(objects[0].section_bytes(section), &[0; 4]);
    assert!(section.relocs.is_empty());
}

#[test]
fn malformed_surviving_cie_pointer_preserves_input_for_validation() {
    let mut bytes = [12u32.to_le_bytes().as_slice(), &[0; 12]].concat();
    bytes.extend_from_slice(&12u32.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&[0; 8]);
    let mut objects = [object(bytes.clone(), Vec::new(), CPU_TYPE_ARM64, 2)];
    prune_eh_frame(&mut objects, |_| true);
    assert_eq!(objects[0].section_bytes(&objects[0].sections[0]), bytes);
}
