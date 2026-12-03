use bald_macho_eh_prune::prune_eh_frame;
use bald_macho_ids::InputSectionId;
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{CPU_TYPE_ARM64, CPU_TYPE_X86_64, RelocationInfo, X86_64_RELOC_SUBTRACTOR};

fn object(bytes: Vec<u8>, relocs: Vec<RelocationInfo>, cpu: i32, align: u32) -> MachoObject<'static> {
    let mut obj = MachoObject::empty(cpu);
    obj.sections.clear();
    obj.sections.push(MachoSection {
        segname: bald_macho_section_name::SectionName::literal("__TEXT"),
        sectname: bald_macho_section_name::SectionName::literal("__eh_frame"),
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

/// Inputs without recognizable framing are left for later validation.
#[test]
fn unexpected_framing_and_short_records_are_left_unchanged() {
    for bytes in [vec![], vec![0; 4], vec![1, 0, 0, 0], [u32::MAX.to_le_bytes(), [0; 4]].concat()] {
        let relocs = vec![RelocationInfo { r_address: 8, r_info: 2 }, RelocationInfo { r_address: 16, r_info: 1 }];
        let mut objects = [object(bytes.clone(), relocs, CPU_TYPE_ARM64, 4)];
        prune_eh_frame(&mut objects, |atom| atom.section().index() % 2 == 1);
        let section = &objects[0].sections[0];
        assert_eq!(objects[0].section_bytes(section), bytes);
        let coordinates: Vec<_> = section.relocs.iter().map(|r| (r.r_address, r.r_info)).collect();
        assert_eq!(coordinates, [(8, 2), (16, 1)]);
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
        RelocationInfo { r_address: 24, r_info: 1 | (3 << 25) },
        RelocationInfo { r_address: 56, r_info: 1 | (3 << 25) | (u32::from(X86_64_RELOC_SUBTRACTOR) << 28) },
        RelocationInfo { r_address: 56, r_info: 2 | (3 << 25) },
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
    let mut objects = [object(bytes, vec![RelocationInfo { r_address: 8, r_info: 0 }], CPU_TYPE_ARM64, 2)];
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
