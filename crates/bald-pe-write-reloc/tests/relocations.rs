use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_AMD64_ADDR32NB,
    IMAGE_REL_AMD64_ADDR64, IMAGE_REL_AMD64_REL32, IMAGE_REL_AMD64_REL32_5, IMAGE_REL_ARM64_ADDR64,
    IMAGE_REL_ARM64_REL21,
};
use bald_pe_write_plan::IMAGE_REL_BASED_DIR64;
use bald_pe_write_reloc::{RelocInput, apply_reloc, build_reloc};

fn input(machine: u16, rtype: u16, target_rva: u64, site_rva: u64) -> RelocInput {
    RelocInput {
        target_absolute: false,
        machine,
        field: 0,
        rtype,
        target_rva,
        target_section_offset: None,
        target_section_number: None,
        site_rva,
        image_base: 0,
    }
}

#[test]
fn absolute_values_do_not_rebase_on_either_machine() {
    for (machine, rtype) in [
        (0x8664, IMAGE_REL_AMD64_ADDR64),
        (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR64),
    ] {
        let mut bytes = [0; 8];
        let mut relocations = Vec::new();
        let mut input = input(machine, rtype, 42, 0x1000);
        input.target_absolute = true;
        input.image_base = 0x140000000;
        apply_reloc(&mut bytes, input, &mut relocations).unwrap();
        assert_eq!(u64::from_le_bytes(bytes), 42);
        assert!(relocations.is_empty());
    }
}

#[test]
fn addr32nb_preserves_signed_addends_and_checks_the_result() {
    let mut field = (-4i32).to_le_bytes();
    apply_reloc(
        &mut field,
        input(0, IMAGE_REL_AMD64_ADDR32NB, 0x1000, 0),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(u32::from_le_bytes(field), 0xffc);

    let mut field = 1i32.to_le_bytes();
    let error = apply_reloc(
        &mut field,
        input(0, IMAGE_REL_AMD64_ADDR32NB, u64::from(u32::MAX), 0),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("exceeds 32 bits"), "{error}");
}

#[test]
fn amd64_relative_fields_wrap_like_lld_and_validate_storage() {
    // GNU's overflow refusal is a frontend policy; this shared field writer
    // retains LLD's modulo-32-bit displacement for every REL32_N encoding.
    for kind in IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5 {
        for (target, site, addend, expected) in [
            (u64::from(u32::MAX), 0, 0i32, 0xffff_fffbu32),
            (0, u64::from(u32::MAX), 0, 0xffff_fffd),
            (0x8000_3000, 0x2000, 0, 0x8000_0ffc),
            (0x1000, 0x2000, -4, 0xffff_eff8),
        ] {
            let mut field = addend.to_le_bytes();
            apply_reloc(
                &mut field,
                input(IMAGE_FILE_MACHINE_AMD64, kind, target, site),
                &mut Vec::new(),
            )
            .unwrap();
            assert_eq!(
                u32::from_le_bytes(field),
                expected.wrapping_sub(u32::from(kind - IMAGE_REL_AMD64_REL32)),
            );
        }
        assert!(
            apply_reloc(
                &mut [0; 3],
                input(IMAGE_FILE_MACHINE_AMD64, kind, 0x1000, 0),
                &mut Vec::new(),
            )
            .is_err()
        );
    }
}

#[test]
fn arm64_adr_relocations_check_their_signed_immediate() {
    let mut field = 0u32.to_le_bytes();
    let error = apply_reloc(
        &mut field,
        input(IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_REL21, 1 << 20, 0),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("is out of range"), "{error}");
}

#[test]
fn base_relocation_encoding_checks_compact_fields() {
    let bytes = build_reloc(&[(0x1234, IMAGE_REL_BASED_DIR64)]).unwrap();
    assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), 0x1000);
    assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 12);
    assert_eq!(
        u16::from_le_bytes(bytes[8..10].try_into().unwrap()),
        (IMAGE_REL_BASED_DIR64 << 12) | 0x234
    );

    assert!(build_reloc(&[(0x1_0000_0000, IMAGE_REL_BASED_DIR64)]).is_err());
    assert!(build_reloc(&[(0x1000, 0x10)]).is_err());
}
#[test]
fn secrel_addends_wrap_at_the_field_width() {
    for (machine, kind) in [(0x8664, 11), (0xaa64, 8), (0x14c, 11)] {
        for (addend, offset, expected) in [
            (u32::MAX, 0, u32::MAX),
            (u32::MAX, 2, 1),
            (0x80000000, 4, 0x80000004),
        ] {
            let mut field = addend.to_le_bytes();
            let mut relocation = input(machine, kind, 0, 0);
            relocation.target_section_offset = Some(offset);
            apply_reloc(&mut field, relocation, &mut Vec::new()).unwrap();
            assert_eq!(u32::from_le_bytes(field), expected);
        }
    }
}

#[test]
fn i386_rel32_wraps_across_the_signed_address_boundary() {
    let mut field = [0; 4];
    apply_reloc(
        &mut field,
        input(0x14c, 20, 0x80003000, 0x2000),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(u32::from_le_bytes(field), 0x80000ffc);
}

#[test]
fn section_of_an_absolute_symbol_uses_the_supplied_sentinel() {
    for (machine, kind) in [(0x8664, 10), (0xaa64, 13), (0x14c, 10)] {
        let mut field = [0; 2];
        let mut relocation = input(machine, kind, 42, 0);
        relocation.target_absolute = true;
        relocation.target_section_number = Some(4);
        apply_reloc(&mut field, relocation, &mut Vec::new()).unwrap();
        assert_eq!(u16::from_le_bytes(field), 4);
    }
}
