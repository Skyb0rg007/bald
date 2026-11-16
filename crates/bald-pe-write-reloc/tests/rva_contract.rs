use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386, IMAGE_REL_AMD64_ADDR32NB,
    IMAGE_REL_ARM64_ADDR32NB, IMAGE_REL_I386_DIR32NB,
};
use bald_pe_write_reloc::{RelocInput, apply_reloc, apply_unresolved_rva};

fn input(machine: u16, rtype: u16, base: u64, target: u64) -> RelocInput {
    RelocInput {
        target_absolute: true,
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
fn absolute_rvas_reconstruct_the_target_with_the_signed_addend() {
    let base = 0x140000000;
    for (machine, kind) in
        [(IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB), (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32NB)]
    {
        for (target, addend, expected) in [
            (base + 0x1000, -4i32, 0xffcu32),
            (base - 1, 1, 0),
            (base + u64::from(u32::MAX), 0, u32::MAX),
            (base + (1 << 32), -1, u32::MAX),
        ] {
            let mut bytes = addend.to_le_bytes();
            let mut bases = Vec::new();
            apply_reloc(&mut bytes, input(machine, kind, base, target), &mut bases).unwrap();
            let rva = u32::from_le_bytes(bytes);
            assert_eq!(rva, expected);
            assert_eq!(base + u64::from(rva), target.checked_add_signed(i64::from(addend)).unwrap());
            assert!(bases.is_empty());
        }
        for (base, target, addend) in [
            (base, 0x40001000, 0i32),
            (base, base - 1, 0),
            (base, base + (1 << 32), 0),
            (0, u64::MAX, 1),
            (base, base, -1),
            (u64::MAX, 0, 0),
        ] {
            let mut bytes = addend.to_le_bytes();
            let mut bases = Vec::new();
            assert!(apply_reloc(&mut bytes, input(machine, kind, base, target), &mut bases).is_err());
            assert_eq!(bytes, addend.to_le_bytes());
            assert!(bases.is_empty());
        }
    }
}

#[test]
fn explicit_unresolved_recovery_is_separate_from_strict_relocation() {
    let input = input(IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB, 0x140000000, 0);
    let mut bytes = [0; 4];
    assert!(apply_reloc(&mut bytes, input, &mut Vec::new()).is_err());
    assert!(apply_unresolved_rva(&mut bytes, input).unwrap());
    assert_eq!(u32::from_le_bytes(bytes), 0xc0000000);
    let mut bytes = [0xa5; 4];
    assert!(!apply_unresolved_rva(&mut bytes, RelocInput { target_rva: 1, ..input }).unwrap());
    assert_eq!(bytes, [0xa5; 4]);
}

#[test]
fn i386_reconstructs_addresses_in_its_native_domain() {
    let mut bytes = [0; 4];
    apply_reloc(&mut bytes, input(IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32NB, 0x400000, 0x1234), &mut Vec::new())
        .unwrap();
    assert_eq!(0x400000u32.wrapping_add(u32::from_le_bytes(bytes)), 0x1234);
}
