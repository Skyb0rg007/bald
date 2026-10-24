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

#[test]
fn a_truncated_fde_cannot_borrow_its_pointer_from_the_next_record() {
    let mut bytes = 13u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&[1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x10]);
    let fde = bytes.len();
    bytes.extend_from_slice(&4u32.to_le_bytes()); // only the CIE reference
    bytes.extend_from_slice(&((fde + 4) as u32).to_le_bytes());
    // The next (also malformed) record used to supply the missing pc_begin.
    bytes.extend_from_slice(&4096u64.to_le_bytes());
    let target = (fde + 8 + 4096) as u64;
    let mut object = MachoObject::empty(CPU_TYPE_X86_64);
    object.sections = vec![
        section("__eh_frame", 0, bytes),
        section("__text", target, vec![0xc3]),
    ];
    explicit_frame_pointers(std::slice::from_mut(&mut object));
    assert!(object.sections[0].relocs.is_empty());
}

#[test]
fn multiple_cies_recover_function_and_lsda_pairs_exactly_once() {
    for cpu in [CPU_TYPE_X86_64, CPU_TYPE_ARM64] {
        for encoding in [0x10, 0x13, 0x14, 0x1b, 0x1c] {
            let width = if matches!(encoding, 0x13 | 0x1b) {
                4
            } else {
                8
            };
            let mut bytes = Vec::new();
            let mut fields = Vec::new();
            for i in 0..3 {
                let cie = bytes.len();
                let body = [1, b'z', b'L', b'R', 0, 1, 0x78, 16, 2, encoding, encoding];
                bytes.extend_from_slice(&((body.len() + 4) as u32).to_le_bytes());
                bytes.extend_from_slice(&0u32.to_le_bytes());
                bytes.extend_from_slice(&body);
                let fde = bytes.len();
                bytes.extend_from_slice(&((4 + width * 3 + 1) as u32).to_le_bytes());
                bytes.extend_from_slice(&((fde + 4 - cie) as u32).to_le_bytes());
                let pc = bytes.len();
                bytes.extend_from_slice(&(0x10000u64 + i * 16 - pc as u64).to_le_bytes()[..width]);
                bytes.extend_from_slice(&1u64.to_le_bytes()[..width]);
                bytes.push(width as u8);
                let lsda = bytes.len();
                bytes
                    .extend_from_slice(&(0x20000u64 + i * 16 - lsda as u64).to_le_bytes()[..width]);
                fields.extend([pc, lsda]);
            }
            let mut object = MachoObject::empty(cpu);
            object.sections = vec![
                section("__eh_frame", 0, bytes),
                section("__text", 0x10000, vec![0xc3; 64]),
                section("__gcc_except_tab", 0x20000, vec![42; 64]),
            ];
            explicit_frame_pointers(std::slice::from_mut(&mut object));
            let explicit = object.sections[0].relocs.clone();
            assert_eq!(explicit.len(), 12);
            for (i, pair) in explicit.as_chunks::<2>().0.iter().enumerate() {
                assert_eq!(pair[0].r_address as usize, fields[i]);
                assert_eq!(pair[1].r_info & 0xffffff, if i % 2 == 0 { 2 } else { 3 });
            }
            // An explicit equivalent must remain unchanged by recovery.
            explicit_frame_pointers(std::slice::from_mut(&mut object));
            assert_eq!(
                object.sections[0]
                    .relocs
                    .iter()
                    .map(|r| (r.r_address, r.r_info))
                    .collect::<Vec<_>>(),
                explicit
                    .iter()
                    .map(|r| (r.r_address, r.r_info))
                    .collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn lsda_recovery_stays_inside_the_declared_augmentation() {
    let mut bytes = 15u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&[1, b'z', b'L', b'R', 0, 1, 0x78, 16, 2, 0x10, 0x10]);
    let fde = bytes.len();
    bytes.extend_from_slice(&29u32.to_le_bytes());
    bytes.extend_from_slice(&((fde + 4) as u32).to_le_bytes());
    let pc = bytes.len();
    bytes.extend_from_slice(&(0x10000 - pc as u64).to_le_bytes());
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes.push(1); // too short for the LSDA's encoded 8-byte pointer
    let lsda = bytes.len();
    bytes.extend_from_slice(&(0x20000 - lsda as u64).to_le_bytes());
    let mut object = MachoObject::empty(CPU_TYPE_X86_64);
    object.sections = vec![
        section("__eh_frame", 0, bytes),
        section("__text", 0x10000, vec![0xc3]),
        section("__gcc_except_tab", 0x20000, vec![42]),
    ];
    explicit_frame_pointers(std::slice::from_mut(&mut object));
    assert_eq!(object.sections[0].relocs.len(), 2);
    assert_eq!(object.sections[0].relocs[0].r_address as usize, pc);
}

#[test]
fn unsupported_pointer_forms_do_not_invent_relocation_edges() {
    for encoding in [0x11, 0x12, 0x1a, 0x23, 0x33, 0x43] {
        let mut bytes = 13u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&[1, b'z', b'R', 0, 1, 0x78, 16, 1, encoding]);
        let fde = bytes.len();
        bytes.extend_from_slice(&21u32.to_le_bytes());
        bytes.extend_from_slice(&((fde + 4) as u32).to_le_bytes());
        let pc = bytes.len();
        bytes.extend_from_slice(&(0x10000 - pc as u64).to_le_bytes());
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.push(0);
        let mut object = MachoObject::empty(CPU_TYPE_X86_64);
        object.sections = vec![
            section("__eh_frame", 0, bytes),
            section("__text", 0x10000, vec![0xc3]),
        ];
        explicit_frame_pointers(std::slice::from_mut(&mut object));
        assert!(
            object.sections[0].relocs.is_empty(),
            "encoding {encoding:#x}"
        );
    }
}

#[test]
fn native_width_pcrel_offsets_use_address_width_wrapping() {
    // udata8/native pointers may carry the high bit. Native address arithmetic
    // must not mistake their bit pattern for a checked signed underflow.
    for encoding in [0x10, 0x14, 0x1c] {
        let mut bytes = 13u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&[1, b'z', b'R', 0, 1, 0x78, 16, 1, encoding]);
        let fde = bytes.len();
        bytes.extend_from_slice(&21u32.to_le_bytes());
        bytes.extend_from_slice(&((fde + 4) as u32).to_le_bytes());
        let pc = bytes.len();
        let delta = 1u64 << 63;
        bytes.extend_from_slice(&delta.to_le_bytes());
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.push(0);
        let mut object = MachoObject::empty(CPU_TYPE_X86_64);
        object.sections = vec![
            section("__eh_frame", 0, bytes),
            section("__text", delta + pc as u64, vec![0xc3]),
        ];
        explicit_frame_pointers(std::slice::from_mut(&mut object));
        assert_eq!(object.sections[0].relocs.len(), 2, "encoding {encoding:#x}");
        assert_eq!(object.sections[0].relocs[1].r_info & 0xffffff, 2);
    }
}
