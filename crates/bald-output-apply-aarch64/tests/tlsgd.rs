//! The traditional general-dynamic sequence, kept and relaxed, against the
//! words GNU ld 2.42 writes for it.

use bald_elf_types::{R_AARCH64_CALL26, R_AARCH64_TLSGD_ADD_LO12_NC, R_AARCH64_TLSGD_ADR_PAGE21};
use bald_output_apply_aarch64::{ApplyInput, apply, tlsgd};

/// `adrp x0, :tlsgd:v; add x0, x0, :tlsgd_lo12:v; bl __tls_get_addr; nop`
/// at 0x10000, with v at TP offset 0x12345, its slot at 0x20ff0 and
/// `__tls_get_addr` at 0x10108; the relocations in order, the call's
/// through the generic path unless the sequence's rewrite consumed it.
fn small(shared: bool, slot: Option<u64>) -> [u32; 4] {
    let mut words = [0x9000_0000u32, 0x9100_0000, 0x9400_0000, 0xd503_201f];
    let mut bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let err = |message: &str| anyhow::anyhow!("{message}");
    let mut consumed = false;
    for (offset, rtype, symbol) in [
        (0, R_AARCH64_TLSGD_ADR_PAGE21, 0x2_2345),
        (4, R_AARCH64_TLSGD_ADD_LO12_NC, 0x2_2345),
        (8, R_AARCH64_CALL26, 0x1_0108),
    ] {
        let input = ApplyInput {
            offset,
            rtype,
            symbol,
            addend: 0,
            place: 0x1_0000 + offset as i64,
            thread_pointer: 0x1_0000,
            shared,
            got_slot: slot,
            got_addr: 0x2_0000,
            prel_unsigned: false,
        };
        if rtype != R_AARCH64_CALL26 {
            consumed = tlsgd::apply(&mut bytes, input, &err).unwrap();
        } else if !consumed {
            apply::<false>(&mut bytes, input, &err).unwrap();
        }
    }
    for (word, chunk) in words.iter_mut().zip(bytes.chunks(4)) {
        *word = u32::from_le_bytes(chunk.try_into().unwrap());
    }
    words
}

#[test]
fn small_sequence_kept_and_relaxed() {
    // Kept: adrp x0, 0x20000; add x0, x0, #0xff0; bl 0x10108.
    assert_eq!(
        small(true, Some(0x2_0ff0)),
        [0x9000_0080, 0x913f_c000, 0x9400_0040, 0xd503_201f]
    );
    // Initial-exec: adrp x0, 0x20000; ldr x0, [x0, #0xff0];
    // mrs x1, tpidr_el0; add x0, x1, x0.
    assert_eq!(
        small(false, Some(0x2_0ff0)),
        [0x9000_0080, 0xf947_f800, 0xd53b_d041, 0x8b00_0020]
    );
    // Local-exec: movz x0, #0x1, lsl #16; movk x0, #0x2345; mrs; add.
    assert_eq!(
        small(false, None),
        [0xd2a0_0020, 0xf284_68a0, 0xd53b_d041, 0x8b00_0020]
    );
}

#[test]
fn trailing_movw_requires_extra_instructions_only_for_relaxation() {
    use bald_elf_types::R_AARCH64_TLSGD_MOVW_G1;

    let err = |message: &str| anyhow::anyhow!("{message}");
    for offset in [0, 4] {
        let mut bytes = vec![0xa5; offset + 4];
        bytes[offset..].copy_from_slice(&0xd2b5_79a5u32.to_le_bytes());
        let input = ApplyInput {
            offset,
            rtype: R_AARCH64_TLSGD_MOVW_G1,
            symbol: 0x12345,
            addend: 0,
            place: 0x10000 + offset as i64,
            thread_pointer: 0,
            shared: true,
            got_slot: Some(0x32348),
            got_addr: 0x20000,
            prel_unsigned: false,
        };
        assert!(!tlsgd::apply(&mut bytes, input, &err).unwrap());
        assert_eq!(&bytes[..offset], vec![0xa5; offset]);
        assert_eq!(&bytes[offset..], &0xd2a0_0025u32.to_le_bytes());

        // Both executable rewrites access the third instruction. Reject
        // short sequences before changing any bytes, with or without a slot.
        for slot in [None, input.got_slot] {
            for available in [4, 8, 11] {
                let mut bytes = vec![0xa5; offset + available];
                let original = bytes.clone();
                let relaxed = ApplyInput {
                    shared: false,
                    got_slot: slot,
                    ..input
                };
                let error = tlsgd::apply(&mut bytes, relaxed, &err).unwrap_err();
                assert!(error.to_string().contains("runs off the section"));
                assert_eq!(bytes, original);
            }
        }
    }
}
