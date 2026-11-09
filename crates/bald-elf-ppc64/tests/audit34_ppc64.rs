use bald_elf_ppc64::field::{branch14, read32, write32};
use bald_elf_ppc64::{V1, V2};

/// Severity: wrong-output (low; a reserved BO bit set in a branch-always).
///
/// A34-PPC64-01. GNU ld 2.44 (`ppc64_elf_relocate_section`, the
/// `R_PPC64_*14_BRTAKEN/BRNTAKEN` arms) only rewrites the prediction bits
/// of a conditional branch whose BO field tests CR (`001at`/`011at`) or CTR
/// (`1a00t`/`1a01t`); for any other BO (branch always, `1z1zz`) it leaves the
/// instruction as assembled. LLD 23 never touches the BO field. bald sets
/// the `t`/`y` bit (`1 << 21`) unconditionally first, so `bc 20,0,tgt` with
/// `R_PPC64_REL14_BRTAKEN` becomes `0x42a0....` (BO `10101`, a `z` bit set,
/// an invalid form) where both references keep `0x4280....`, and a
/// BRNTAKEN on a branch-always assembled with that bit set clears it.
/// Repro: `bc 20,0,tgt` + `.reloc .-4, R_PPC64_REL14_BRTAKEN, tgt`, link
/// with GNU ld 2.44 and bald and compare `.text`.
/// Offending code: `bald-elf-ppc64/src/field.rs` `branch14`.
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
