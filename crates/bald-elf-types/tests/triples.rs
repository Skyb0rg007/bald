use bald_elf_types::Arch;

#[test]
fn big_endian_arm_triples_carry_their_version_after_eb() {
    // What clang writes into bitcode for --target=armeb-linux-gnueabihf.
    assert_eq!(
        Arch::from_triple("armebv7-unknown-linux-gnueabihf"),
        Some(Arch::ArmBe)
    );
    assert_eq!(
        Arch::from_triple("thumbebv7-unknown-linux-gnueabi"),
        Some(Arch::ArmBe)
    );
    assert_eq!(
        Arch::from_triple("armv7eb-linux-gnueabi"),
        Some(Arch::ArmBe)
    );
    assert_eq!(
        Arch::from_triple("armv7-unknown-linux-gnueabihf"),
        Some(Arch::Arm)
    );
    assert_eq!(Arch::from_triple("thumbv7em-none-eabi"), Some(Arch::Arm));
}
