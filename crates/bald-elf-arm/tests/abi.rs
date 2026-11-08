use bald_elf_arm::{
    EF_ARM_ABI_FLOAT_HARD, EF_ARM_ABI_FLOAT_SOFT, EF_ARM_BE8, EF_ARM_EABI_VER5, R_ARM_CALL, R_ARM_JUMP24, R_ARM_PLT32,
    icf_field, merge_eflags,
};
#[test]
fn icf_compares_the_condition_of_a_plain_branch() {
    // `beq f` and `bne f` differ after relocation; `bl f` and `blx f`
    // do not.
    assert_eq!(icf_field(R_ARM_JUMP24), (4, 0xff00_0000));
    assert_eq!(icf_field(R_ARM_PLT32), (4, 0xff00_0000));
    assert_eq!(icf_field(R_ARM_CALL), (4, 0));
}

#[test]
fn eflags_merge_leaves_float_compatibility_to_attributes() {
    let hard = EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_HARD;
    let soft = EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_SOFT;
    assert_eq!(merge_eflags([("a.o", hard), ("b.o", EF_ARM_EABI_VER5)], false).unwrap(), hard);
    assert_eq!(merge_eflags([("a.o", hard), ("b.o", soft)], false).unwrap(), hard);
    assert_eq!(merge_eflags([("a.o", 0x0400_0000)], false).unwrap(), 0x0400_0000);
    let be8 = EF_ARM_EABI_VER5 | EF_ARM_BE8;
    assert!(merge_eflags([("libc.so", be8)], false).is_err());
    assert_eq!(merge_eflags([("libc.so", be8), ("a.o", hard)], true).unwrap(), EF_ARM_EABI_VER5);
}
