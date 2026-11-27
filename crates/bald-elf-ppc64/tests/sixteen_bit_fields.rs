use bald_elf_ppc64::{R_PPC64_REL16DX_HA, rtype_name, sixteen_bit_field};

#[test]
fn sixteen_bit_fields_are_the_relocations_named_for_them() {
    for rtype in 0..1024 {
        let named = rtype_name(rtype).is_some_and(|name| name.contains("16")) && rtype != R_PPC64_REL16DX_HA;
        assert_eq!(sixteen_bit_field(rtype), named, "{rtype}: {:?}", rtype_name(rtype));
    }
}
