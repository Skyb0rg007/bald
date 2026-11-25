use bald_elf_ppc64::field::{branch14, read32, write32};
use bald_elf_ppc64::{V1, V2};

#[test]
fn a34_ppc64_01_branch_hints_leave_branch_always_alone() {
    // bc 20,0,.+0 (branch always), bc 22,0,.+0 (branch always, z bit set),
    // and a CR branch / CTR branch for contrast.
    for (original, taken, want) in [
        (0x4280_0000u32, true, 0x4280_0010u32),
        (0x4280_0000, false, 0x4280_0010),
        (0x42a0_0000, false, 0x42a0_0010),
        // bc 12,2 (beq): taken -> a=1,t=1; not taken -> a=1,t=0.
        (0x4182_0000, true, 0x41e2_0010),
        (0x4182_0000, false, 0x41c2_0010),
        // bdnz (BO 16): taken -> 1a00t with a=1,t=1.
        (0x4200_0000, true, 0x4320_0010),
    ] {
        let mut le = [0u8; 4];
        write32::<V2>(&mut le, 0, original);
        branch14::<V2>(&mut le, 0, 0x10, Some(taken));
        assert_eq!(read32::<V2>(&le, 0), want, "ELFv2 {original:#010x} hint taken={taken}");
        let mut be = [0u8; 4];
        write32::<V1>(&mut be, 0, original);
        branch14::<V1>(&mut be, 0, 0x10, Some(taken));
        assert_eq!(read32::<V1>(&be, 0), want, "ELFv1 {original:#010x} hint taken={taken}");
    }
}
