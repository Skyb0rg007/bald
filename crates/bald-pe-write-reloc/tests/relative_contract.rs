use bald_coff_types::{IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_REL32, IMAGE_REL_AMD64_REL32_5};
use bald_pe_write_reloc::{RelocInput, apply_reloc, apply_reloc_with_weak};

fn relative(kind: u16, target: u64, site: u64) -> RelocInput {
    RelocInput {
        target_absolute: false,
        machine: IMAGE_FILE_MACHINE_AMD64,
        field: 0,
        rtype: kind,
        target_rva: target,
        target_section_offset: None,
        target_section_number: None,
        site_rva: site,
        image_base: 0x140000000,
    }
}

#[test]
fn every_rel32_form_preserves_the_target_at_both_signed_boundaries() {
    for kind in IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5 {
        for displacement in [-0x80000001i64, -0x80000000, -1, 0, 0x7fffffff, 0x80000000] {
            for addend in [-7i32, 0, 9] {
                let site = 0x80001000;
                let extra = u64::from(kind - IMAGE_REL_AMD64_REL32);
                let target = (site as i64 + 4 + extra as i64 + displacement - i64::from(addend)) as u64;
                let input = relative(kind, target, site);
                let mut bytes = addend.to_le_bytes();
                let result = apply_reloc_with_weak(&mut bytes, input, &mut Vec::new(), || panic!("ordinary field"));
                if i32::try_from(displacement).is_ok() {
                    result.unwrap();
                    let decoded = i128::from(i32::from_le_bytes(bytes));
                    assert_eq!(i128::from(site + 4 + extra) + decoded - i128::from(addend), i128::from(target));
                } else {
                    assert!(result.unwrap_err().to_string().contains("exceeds signed 32 bits"));
                    assert_eq!(bytes, addend.to_le_bytes());
                }
            }
        }
    }
}

#[test]
fn only_a_proven_plain_undefined_weak_call_may_wrap_to_null() {
    for kind in IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5 {
        let mut input = relative(kind, 0, 0x1000);
        input.target_absolute = true;
        input.field = 1;
        let mut bytes = [0xe8, 0, 0, 0, 0];
        assert!(apply_reloc(&mut bytes, input, &mut Vec::new()).is_err());
        assert!(apply_reloc_with_weak(&mut bytes, input, &mut Vec::new(), || false).is_err());
        let result = apply_reloc_with_weak(&mut bytes, input, &mut Vec::new(), || true);
        if kind == IMAGE_REL_AMD64_REL32 {
            result.unwrap();
            assert_eq!(
                u32::from_le_bytes(bytes[1..].try_into().unwrap()),
                0u32.wrapping_sub((input.image_base + input.site_rva + 4) as u32)
            );
        } else {
            assert!(result.is_err(), "REL32_N is not the guarded weak-call convention");
        }
    }
}

#[test]
fn an_unreachable_weak_address_load_is_not_a_guarded_call() {
    let mut input = relative(IMAGE_REL_AMD64_REL32, 0, 0x1003);
    input.target_absolute = true;
    input.field = 3;
    let mut bytes = [0x48, 0x8d, 0x05, 0, 0, 0, 0];
    assert!(apply_reloc_with_weak(&mut bytes, input, &mut Vec::new(), || panic!("not a call")).is_err());
    assert_eq!(bytes, [0x48, 0x8d, 0x05, 0, 0, 0, 0]);
}
