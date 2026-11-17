use bald_coff_types::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386, IMAGE_REL_AMD64_ADDR32NB,
    IMAGE_REL_AMD64_REL32, IMAGE_REL_AMD64_REL32_5,
};
use bald_pe_write_reloc::{RelocInput, apply_reloc, apply_unresolved_relative};

fn input(kind: u16, base: u64, site: u64) -> RelocInput {
    RelocInput {
        target_absolute: true,
        machine: IMAGE_FILE_MACHINE_AMD64,
        field: 0,
        rtype: kind,
        target_rva: 0,
        target_section_offset: None,
        target_section_number: None,
        site_rva: site,
        image_base: base,
    }
}

#[test]
fn forced_missing_relative_fields_match_each_lld_rel32_bias_and_addend() {
    for kind in IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5 {
        for (base, site) in [(0x140000000u64, 0x1000u64), (u64::MAX - 3, 0x20)] {
            for addend in [i32::MIN, -7, 0, 9, i32::MAX] {
                let input = input(kind, base, site);
                let mut bytes = addend.to_le_bytes();
                assert!(apply_unresolved_relative(&mut bytes, input).unwrap());
                let bias = u32::from(kind - IMAGE_REL_AMD64_REL32) + 4;
                let expected = (addend as u32).wrapping_sub(base as u32).wrapping_sub(site as u32).wrapping_sub(bias);
                assert_eq!(u32::from_le_bytes(bytes), expected);
            }
        }
    }
}

#[test]
fn inspection_helper_does_not_apply_to_other_targets_or_relocations() {
    let original = input(IMAGE_REL_AMD64_REL32, 0x140000000, 0x1000);
    for rejected in [
        RelocInput { target_absolute: false, ..original },
        RelocInput { target_rva: 1, ..original },
        RelocInput { machine: IMAGE_FILE_MACHINE_I386, ..original },
        RelocInput { machine: IMAGE_FILE_MACHINE_ARM64, ..original },
        RelocInput { rtype: IMAGE_REL_AMD64_ADDR32NB, ..original },
    ] {
        let mut bytes = [0xa5; 4];
        assert!(!apply_unresolved_relative(&mut bytes, rejected).unwrap());
        assert_eq!(bytes, [0xa5; 4]);
    }
}

#[test]
fn ordinary_defined_absolute_zero_still_cannot_wrap_to_another_address() {
    for kind in IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5 {
        let mut bytes = [0; 4];
        let error = apply_reloc(&mut bytes, input(kind, 0x140000000, 0x1000), &mut Vec::new()).unwrap_err();
        assert!(error.to_string().contains("exceeds signed 32 bits"));
        assert_eq!(bytes, [0; 4]);
    }
}
