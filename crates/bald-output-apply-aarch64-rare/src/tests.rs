//! The words GNU ld 2.42 writes for each form, taken from its links of the
//! same sequences.

use super::{
    R_AARCH64_LD64_GOTOFF_LO15, R_AARCH64_MOVW_GOTOFF_G0_NC, R_AARCH64_MOVW_GOTOFF_G1,
    R_AARCH64_TLSDESC_ADD, R_AARCH64_TLSDESC_ADR_PREL21, R_AARCH64_TLSDESC_LD_PREL19,
    R_AARCH64_TLSDESC_LDR, R_AARCH64_TLSDESC_OFF_G0_NC, R_AARCH64_TLSDESC_OFF_G1, apply,
};
use bald_output_apply_aarch64::ApplyInput;

/// Apply `rtype` to `word` at `place`: S is TP + 0x10.
fn run(rtype: u32, word: u32, place: i64, slot: Option<u64>, shared: bool, got: u64) -> u32 {
    let mut bytes = word.to_le_bytes();
    let input = ApplyInput {
        offset: 0,
        rtype,
        symbol: 0x1_0010,
        addend: 0,
        place,
        thread_pointer: 0x1_0000,
        shared,
        got_slot: slot,
        got_addr: got,
        prel_unsigned: false,
    };
    apply(&mut bytes, input, &|s| anyhow::anyhow!("{s}")).unwrap();
    u32::from_le_bytes(bytes)
}

#[test]
fn tiny_tlsdesc_matches_gnu_ld() {
    let (ldr, adr) = (0x5800_0001, 0x1000_0000);
    // Local-exec, initial-exec (slot 0x1fff0) and kept (slot 0x20010).
    assert_eq!(
        run(R_AARCH64_TLSDESC_LD_PREL19, ldr, 0x7c4, None, false, 0),
        0xd2a0_0000
    );
    assert_eq!(
        run(R_AARCH64_TLSDESC_ADR_PREL21, adr, 0x7c8, None, false, 0),
        0xf280_0200
    );
    let ie = Some(0x1_fff0);
    assert_eq!(
        run(R_AARCH64_TLSDESC_LD_PREL19, ldr, 0x7c4, ie, false, 0),
        0x580f_c160
    );
    assert_eq!(
        run(R_AARCH64_TLSDESC_ADR_PREL21, adr, 0x7c8, ie, false, 0),
        0xd503_201f
    );
    let kept = Some(0x2_0010);
    assert_eq!(
        run(R_AARCH64_TLSDESC_LD_PREL19, ldr, 0x5ac, kept, true, 0),
        0x580f_d321
    );
    assert_eq!(
        run(R_AARCH64_TLSDESC_ADR_PREL21, adr, 0x5b0, kept, true, 0),
        0x100f_d300
    );
}

#[test]
fn large_tlsdesc_matches_gnu_ld() {
    let words = [0xd2a0_0000, 0xf280_0000, 0xf860_6841, 0x8b00_0040];
    let types = [
        R_AARCH64_TLSDESC_OFF_G1,
        R_AARCH64_TLSDESC_OFF_G0_NC,
        R_AARCH64_TLSDESC_LDR,
        R_AARCH64_TLSDESC_ADD,
    ];
    for (slot, shared, got, expected) in [
        (
            None,
            false,
            0,
            [0xd2c0_0000, 0xf2a0_0000, 0xf280_0200, 0xd503_201f],
        ),
        (
            Some(0x1_fff0),
            false,
            0x1_ffc8,
            [0xd2a0_0000, 0xf280_0500, 0xf860_6840, 0xd503_201f],
        ),
        (
            Some(0x2_0010),
            true,
            0x1_ffb8,
            [0xd2a0_0000, 0xf280_0b00, 0xf860_6841, 0x8b00_0040],
        ),
    ] {
        for i in 0..4 {
            let out = run(types[i], words[i], 0, slot, shared, got);
            assert_eq!(out, expected[i], "{slot:?} {i}");
        }
    }
}

#[test]
fn gotoff_forms_match_gnu_ld_and_check_their_ranges() {
    let slot = Some(0x41_0008);
    let got = 0x41_0000;
    assert_eq!(
        run(
            R_AARCH64_MOVW_GOTOFF_G0_NC,
            0xf280_0000,
            0,
            slot,
            false,
            got
        ),
        0xf280_0100
    );
    assert_eq!(
        run(R_AARCH64_MOVW_GOTOFF_G1, 0xd2a0_0000, 0, slot, false, got),
        0xd2a0_0000
    );
    assert_eq!(
        run(R_AARCH64_LD64_GOTOFF_LO15, 0xf940_0020, 0, slot, false, got),
        0xf940_0420
    );
    let mut bytes = 0xf940_0020u32.to_le_bytes();
    let far = ApplyInput {
        offset: 0,
        rtype: R_AARCH64_LD64_GOTOFF_LO15,
        symbol: 0,
        addend: 0,
        place: 0,
        thread_pointer: 0,
        shared: false,
        got_slot: Some(got + (1 << 15)),
        got_addr: got,
        prel_unsigned: false,
    };
    assert!(apply(&mut bytes, far, &|s| anyhow::anyhow!("{s}")).is_err());
    // A field past the section's end is refused, not written.
    assert!(apply(&mut bytes[..2], far, &|s| anyhow::anyhow!("{s}")).is_err());
}

#[test]
fn initial_exec_tlsdesc_refuses_an_addend() {
    let mut bytes = 0x1000_0000u32.to_le_bytes();
    let input = ApplyInput {
        offset: 0,
        rtype: R_AARCH64_TLSDESC_ADR_PREL21,
        symbol: 0,
        addend: 8,
        place: 0,
        thread_pointer: 0,
        shared: false,
        got_slot: Some(0x1000),
        got_addr: 0,
        prel_unsigned: false,
    };
    assert!(apply(&mut bytes, input, &|s| anyhow::anyhow!("{s}")).is_err());
}
