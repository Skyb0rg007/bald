//! A34-ARM32-01: what `--fix-v4bx-interworking` leaves for `bx pc`.

use bald_elf_arm::R_ARM_V4BX;
use bald_output_apply_arm::{ApplyInput, TlsDesc, apply};

fn applied(word: u32, fix_v4bx: bool, v4bx_interworking: bool) -> u32 {
    let mut dst = word.to_le_bytes();
    let input = ApplyInput {
        static_base: 0,
        offset: 0,
        rtype: R_ARM_V4BX,
        symbol: 0,
        addend: 0,
        place: 0x1_0000,
        thread_pointer: 0,
        tls_block: 0,
        got: 0,
        got_slot: None,
        tls_desc: TlsDesc::Local,
        undef_weak: false,
        thumb_target: false,
        plt_entry: false,
        thunk: None,
        symbolic: false,
        fix_v4bx,
        v4bx_interworking,
        cpu_arch: 2,
        no_blx: true,
        lld: false,
    };
    apply::<false>(&mut dst, input, &|msg| anyhow::anyhow!("{msg}")).unwrap();
    u32::from_le_bytes(dst)
}

/// Severity: wrong-output (runtime crash on ARMv4: `bx` is undefined there).
/// Reference: GNU ld (elf32-arm.c `elf32_arm_final_link_relocate`,
/// `R_ARM_V4BX`) under `--fix-v4bx-interworking` (`fix_v4bx == 2`) sends a
/// marked `bx rN` to its `__bx_rN` glue only when `rN` is not `pc`; `bx pc`
/// is rewritten as under `--fix-v4bx`, condition and Rm kept: `mov pc, pc`
/// (`e1a0f00f`, `bxne pc` → `11a0f00f`). GNU ld 2.44 does so.
/// Repro: `.reloc ., R_ARM_V4BX; bx pc`, `ld --fix-v4bx-interworking`; bald
/// keeps `e12fff1f`, since the glue scan (bald-arm-a8 `is_v4bx_site`) skips
/// `pc` and the writer rewrote only under `--fix-v4bx`.
/// Offender: crates/bald-output-apply-arm/src/lib.rs `apply` (`R_ARM_V4BX`
/// gated on `fix_v4bx` alone). Fixed: `ApplyInput::v4bx_interworking`.
#[test]
fn interworking_rewrites_bx_pc_as_mov_pc_pc() {
    assert_eq!(applied(0xe12f_ff1f, false, true), 0xe1a0_f00f);
    assert_eq!(applied(0x112f_ff1f, false, true), 0x11a0_f00f);
    // Other registers are left to the glue, and nothing changes without a fix.
    assert_eq!(applied(0xe12f_ff13, false, true), 0xe12f_ff13);
    assert_eq!(applied(0xe12f_ff1f, false, false), 0xe12f_ff1f);
    assert_eq!(applied(0xe12f_ff13, true, false), 0xe1a0_f003);
}
