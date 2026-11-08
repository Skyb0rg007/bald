use bald_elf_types::{R_AARCH64_ABS16, R_AARCH64_ABS32};
use bald_output_apply_aarch64::{ApplyInput, apply_with_mode};

fn input(rtype: u32, value: i64) -> ApplyInput {
    ApplyInput {
        offset: 0,
        rtype,
        symbol: value,
        addend: 0,
        place: 0x1000,
        thread_pointer: 0,
        shared: false,
        got_slot: None,
        got_addr: 0,
    }
}

/// Severity: wrong-output (accepts-invalid), low.
///
/// Reference: GNU ld 2.42 (bfd `elfnn-aarch64.c`) checks `R_AARCH64_ABS32` and
/// `R_AARCH64_ABS16` with `complain_overflow_unsigned`: S + A must lie in
/// [0, 2^32) / [0, 2^16). A negative value is "relocation truncated to fit".
/// (LLD 23 accepts the signed-or-unsigned range; ld.lld mode is not affected.)
///
/// Repro: `printf '.globl _start\n.text\n_start:\n.word x - 0x100000001\n.hword
/// x - 0x100000001\n.data\nx: .word 0\n' | llvm-mc -triple aarch64 -filetype=obj
/// -o n.o; aarch64-linux-gnu-ld --section-start=.data=0x100000000
/// -Ttext=0x100100000 n.o` → GNU ld rc 1, "relocation truncated to fit:
/// R_AARCH64_ABS32 against `.data'" (and ABS16); bald as `ld` rc 0 and writes
/// `ffffffff ffff`. Same with `--defsym t=-1` and `.word t`.
///
/// Offending code: `bald-output-apply-aarch64/src/lib.rs` `apply_with_mode`,
/// the `R_AARCH64_ABS32` / `R_AARCH64_ABS16` arms accept [i32::MIN, u32::MAX] /
/// [i16::MIN, u16::MAX] whatever the driver personality.
#[test]
fn gnu_mode_refuses_negative_abs32_and_abs16() {
    let err = |message: &str| anyhow::anyhow!("{message}");
    for (rtype, value) in [(R_AARCH64_ABS32, -1i64), (R_AARCH64_ABS32, i32::MIN as i64), (R_AARCH64_ABS16, -1)] {
        let mut bytes = [0u8; 4];
        assert!(
            apply_with_mode::<false>(&mut bytes, input(rtype, value), false, &err).is_err(),
            "GNU ld refuses R_AARCH64_ABS{} = {value}",
            if rtype == R_AARCH64_ABS32 { 32 } else { 16 }
        );
    }
    // The unsigned range, and LLD's signed-or-unsigned one, still link.
    let mut bytes = [0u8; 4];
    apply_with_mode::<false>(&mut bytes, input(R_AARCH64_ABS32, u32::MAX as i64), false, &err).unwrap();
    apply_with_mode::<false>(&mut bytes, input(R_AARCH64_ABS32, -1), true, &err).unwrap();
}
