use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_AMD64_ADDR32, IMAGE_REL_ARM64_ADDR32,
};
use bald_pe_write_reloc::{RelocInput, apply_reloc};

fn address(machine: u16, rtype: u16, base: u64, target: u64) -> RelocInput {
    RelocInput {
        target_absolute: false,
        machine,
        field: 0,
        rtype,
        target_rva: target,
        target_section_offset: None,
        target_section_number: None,
        site_rva: 0x1000,
        image_base: base,
    }
}

#[test]
fn addr32_rejects_lost_address_bits_without_mutating_output() {
    for (machine, kind) in
        [(IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32), (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32)]
    {
        for (base, target, addend) in
            [(0x140000000, 0x2000, 0i32), (0, 0xffffffff, 1), (u64::MAX, 1, 0), (u64::MAX, 0, -1)]
        {
            let mut bytes = addend.to_le_bytes();
            let mut relocs = Vec::new();
            let error = apply_reloc(&mut bytes, address(machine, kind, base, target), &mut relocs).unwrap_err();
            assert!(error.to_string().contains("exceeds 32 bits"), "{error}");
            assert_eq!(bytes, addend.to_le_bytes());
            assert!(relocs.is_empty());
        }
        // Check the final value, including a signed in-place addend.
        for (base, target, addend, expected) in [
            (0, 0xffffffff, 0i32, 0xffffffffu32),
            (0x400000, 0x2000, -4, 0x401ffc),
            (0x100000000, 0x2000, i32::MIN, 0x80002000),
        ] {
            let mut bytes = addend.to_le_bytes();
            apply_reloc(&mut bytes, address(machine, kind, base, target), &mut Vec::new()).unwrap();
            assert_eq!(u32::from_le_bytes(bytes), expected);
        }
    }
}

#[test]
fn addr32_rebasing_preserves_the_target_on_both_machines() {
    for (machine, kind) in
        [(IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32), (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32)]
    {
        let input = address(machine, kind, 0x400000, 0x2000);
        let mut field = (-4i32).to_le_bytes();
        let mut relocs = Vec::new();
        apply_reloc(&mut field, input, &mut relocs).unwrap();
        assert_eq!(relocs, [(0x1000, bald_pe_write_plan::IMAGE_REL_BASED_HIGHLOW)]);
        let moved = u32::from_le_bytes(field) + 0x230000;
        assert_eq!(u64::from(moved), input.image_base + 0x230000 + input.target_rva - 4);
        let mut absolute = address(machine, kind, 0x400000, 0x1234);
        absolute.target_absolute = true;
        let mut relocs = Vec::new();
        apply_reloc(&mut [0; 4], absolute, &mut relocs).unwrap();
        assert!(relocs.is_empty(), "absolute values do not move with the image");
    }
}
