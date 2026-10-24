use bald_macho_eh_prune::implicit::explicit_frame_pointers;
use bald_macho_ids::InputSectionId;
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{CPU_TYPE_ARM64, CPU_TYPE_X86_64};

fn section(name: &str, addr: u64, bytes: Vec<u8>) -> MachoSection {
    MachoSection {
        segname: "__TEXT".into(),
        sectname: name.into(),
        addr,
        size: bytes.len() as u64,
        offset: 0,
        align_pow2: 0,
        alignment_offset: 0,
        flags: 0,
        input_section: InputSectionId::from_u32(0),
        relocs: Vec::new(),
        rewritten: Some(bytes),
    }
}

#[test]
fn unsigned_pcrel_fde_offsets_above_i32_max_recover_the_forward_target() {
    for cpu in [CPU_TYPE_X86_64, CPU_TYPE_ARM64] {
        for (encoding, delta) in [(0x13, 0x8000_0000u32), (0x1b, 0x1000)] {
            let mut cie = vec![1, b'z', b'R', 0, 1, 0x78, 16, 1, encoding];
            let mut bytes = ((4 + cie.len()) as u32).to_le_bytes().to_vec();
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.append(&mut cie);
            let fde = bytes.len();
            bytes.extend_from_slice(&13u32.to_le_bytes());
            bytes.extend_from_slice(&((fde + 4) as u32).to_le_bytes());
            bytes.extend_from_slice(&delta.to_le_bytes());
            bytes.extend_from_slice(&1u32.to_le_bytes());
            bytes.push(0);
            let target = fde as u64 + 8 + u64::from(delta);
            let mut object = MachoObject::empty(cpu);
            object.sections = vec![
                section("__eh_frame", 0, bytes),
                section("__text", target, vec![0xc3]),
            ];
            explicit_frame_pointers(std::slice::from_mut(&mut object));
            let relocs = &object.sections[0].relocs;
            assert_eq!(relocs.len(), 2, "encoding {encoding:#x}");
            assert_eq!(relocs[0].r_address as usize, fde + 8);
            assert_eq!(relocs[1].r_info & 0xffffff, 2);
            // Reprocessing an already-normalized input must not duplicate pairs.
            explicit_frame_pointers(std::slice::from_mut(&mut object));
            assert_eq!(object.sections[0].relocs.len(), 2);
        }
    }
}
