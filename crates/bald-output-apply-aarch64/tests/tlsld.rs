//! Local-dynamic sequences, kept and relaxed, against the words GNU ld 2.42
//! writes for them, and the signed MOVW forms.

use bald_elf_types::{
    R_AARCH64_MOVW_PREL_G0, R_AARCH64_MOVW_PREL_G1, R_AARCH64_MOVW_SABS_G0,
    R_AARCH64_TLSLD_ADD_LO12_NC, R_AARCH64_TLSLD_ADR_PAGE21, R_AARCH64_TLSLD_ADR_PREL21,
};
use bald_output_apply_aarch64::{ApplyInput, apply, tlsld};

fn input(offset: usize, rtype: u32, symbol: i64, slot: Option<u64>) -> ApplyInput {
    ApplyInput {
        offset,
        rtype,
        symbol,
        addend: 0,
        place: 0x1_0000 + offset as i64,
        thread_pointer: 0x2_fff0,
        shared: slot.is_some(),
        got_slot: slot,
        got_addr: 0x2_0000,
        prel_unsigned: false,
    }
}

fn words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks(4)
        .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()))
        .collect()
}

/// `adrp x0, :tlsldm:v; add x0, x0, :tlsldm_lo12_nc:v; bl __tls_get_addr`
/// at 0x10000 (or `adr x0, :tlsldm:v; bl __tls_get_addr`), with the TLS
/// block at 0x30000, 16 bytes past TP, and the module's pair at 0x20ff0.
fn sequence(tiny: bool, slot: Option<u64>) -> (Vec<u32>, bool) {
    let code: &[u32] = if tiny {
        &[0x1000_0000, 0x9400_0000]
    } else {
        &[0x9000_0000, 0x9100_0000, 0x9400_0000]
    };
    let mut bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    let err = |message: &str| anyhow::anyhow!("{message}");
    let relocations: &[(usize, u32)] = if tiny {
        &[(0, R_AARCH64_TLSLD_ADR_PREL21)]
    } else {
        &[
            (0, R_AARCH64_TLSLD_ADR_PAGE21),
            (4, R_AARCH64_TLSLD_ADD_LO12_NC),
        ]
    };
    let mut consumed = false;
    for &(offset, rtype) in relocations {
        consumed = tlsld::apply(&mut bytes, input(offset, rtype, 0x3_0000, slot), &err).unwrap();
    }
    (words(&bytes), consumed)
}

#[test]
fn sequences_kept_and_relaxed() {
    // Kept: adrp x0, 0x20000; add x0, x0, #0xff0; the call stays.
    assert_eq!(
        sequence(false, Some(0x2_0ff0)),
        (vec![0x9000_0080, 0x913f_c000, 0x9400_0000], false)
    );
    assert_eq!(
        sequence(true, Some(0x1_0ff0)),
        (vec![0x1000_7f80, 0x9400_0000], false)
    );
    // Relaxed: mrs x0, tpidr_el0; add x0, x0, #0x10; nop (small), and the
    // add in the call's place (tiny).
    assert_eq!(
        sequence(false, None),
        (vec![0xd53b_d040, 0x9100_4000, 0xd503_201f], true)
    );
    assert_eq!(sequence(true, None), (vec![0xd53b_d040, 0x9100_4000], true));
}

#[test]
fn signed_movw_takes_movn_for_a_negative_value() {
    let err = |message: &str| anyhow::anyhow!("{message}");
    let movz_x0 = 0xd280_0000u32.to_le_bytes();
    let run = |rtype, symbol| {
        let mut bytes = movz_x0;
        let mut at = input(0, rtype, symbol, None);
        at.place = 0x1_0000;
        apply::<false>(&mut bytes, at, &err).map(|()| u32::from_le_bytes(bytes))
    };
    // movn x0, #4 (-5), movz x0, #5; P-relative: movn x0, #3 (-4).
    assert_eq!(run(R_AARCH64_MOVW_SABS_G0, -5).unwrap(), 0x9280_0080);
    assert_eq!(run(R_AARCH64_MOVW_SABS_G0, 5).unwrap(), 0xd280_00a0);
    assert_eq!(run(R_AARCH64_MOVW_PREL_G0, 0xfffc).unwrap(), 0x9280_0060);
    // movz x0, #0x1, lsl #16 keeps its shift.
    let mut g1 = 0xd2a0_0000u32.to_le_bytes();
    let mut at = input(0, R_AARCH64_MOVW_PREL_G1, 0x3_0000, None);
    at.place = 0x1_0000;
    apply::<false>(&mut g1, at, &err).unwrap();
    assert_eq!(u32::from_le_bytes(g1), 0xd2a0_0040);
    // Out of the checked range.
    assert!(run(R_AARCH64_MOVW_SABS_G0, 1 << 16).is_err());
    assert!(run(R_AARCH64_MOVW_SABS_G0, -(1 << 16) - 1).is_err());
}
