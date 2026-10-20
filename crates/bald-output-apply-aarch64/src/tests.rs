use super::{ApplyInput, apply};
use bald_elf_byteorder::{get16, get32, get64};
use bald_elf_types::{
    R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_MOVW_UABS_G0, R_AARCH64_MOVW_UABS_G0_NC,
    R_AARCH64_MOVW_UABS_G1, R_AARCH64_MOVW_UABS_G1_NC, R_AARCH64_MOVW_UABS_G2,
    R_AARCH64_MOVW_UABS_G2_NC, R_AARCH64_PREL16, R_AARCH64_PREL32, R_AARCH64_PREL64,
    R_AARCH64_TLSLE_MOVW_TPREL_G0, R_AARCH64_TLSLE_MOVW_TPREL_G0_NC, R_AARCH64_TLSLE_MOVW_TPREL_G1,
};

fn input(rtype: u32, value: i64) -> ApplyInput {
    ApplyInput {
        offset: 0,
        rtype,
        symbol: value,
        addend: 0,
        place: 0,
        thread_pointer: 0,
        shared: false,
        got_slot: None,
        got_addr: 0,
        prel_unsigned: false,
    }
}

fn check<const BE: bool>() {
    for (rtype, width, bits) in [(R_AARCH64_PREL16, 2, 16), (R_AARCH64_PREL32, 4, 32)] {
        let bound = 1i64 << (bits - 1);
        for value in [-bound - 1, -bound, -1, 0, bound - 1, bound, 2 * bound - 1] {
            let mut bytes = [0x55; 8];
            let result = apply::<BE>(&mut bytes[..width], input(rtype, value), &|s| {
                anyhow::anyhow!(s.to_owned())
            });
            assert_eq!(
                result.is_ok(),
                (-bound..bound).contains(&value),
                "{rtype} {value}"
            );
            if result.is_ok() {
                let decoded = if width == 2 {
                    get16::<BE>(&bytes) as i16 as i64
                } else {
                    get32::<BE>(&bytes) as i32 as i64
                };
                assert_eq!(decoded, value);
                assert_eq!(&bytes[width..], &[0x55; 8][width..]);
            }
        }
    }
    // ABS fields permit signed or unsigned values; PREL fields are signed.
    for (rtype, value) in [(R_AARCH64_ABS16, 65535), (R_AARCH64_ABS32, 4294967295)] {
        apply::<BE>(&mut [0; 8], input(rtype, value), &|s| {
            anyhow::anyhow!(s.to_owned())
        })
        .unwrap();
    }
    for length in 4..=8 {
        let mut bytes = [0x55; 8];
        let result = apply::<BE>(&mut bytes[..length], input(R_AARCH64_PREL64, -123), &|s| {
            anyhow::anyhow!(s.to_owned())
        });
        if length < 8 {
            assert!(result.unwrap_err().to_string().contains("out-of-bounds"));
            assert_eq!(bytes, [0x55; 8]);
        } else {
            result.unwrap();
            assert_eq!(get64::<BE>(&bytes) as i64, -123);
        }
    }
}

#[test]
fn little_endian_relative_fields_use_signed_ranges_and_complete_storage() {
    check::<false>();
}

#[test]
fn big_endian_relative_fields_use_signed_ranges_and_complete_storage() {
    check::<true>();
}

#[test]
fn checked_movw_uabs_forms_reject_values_beyond_their_group() {
    let groups = [
        (R_AARCH64_MOVW_UABS_G0, R_AARCH64_MOVW_UABS_G0_NC, 16),
        (R_AARCH64_MOVW_UABS_G1, R_AARCH64_MOVW_UABS_G1_NC, 32),
        (R_AARCH64_MOVW_UABS_G2, R_AARCH64_MOVW_UABS_G2_NC, 48),
    ];
    for (checked, unchecked, bits) in groups {
        let limit = 1i64 << bits;
        for value in [0, limit - 1, limit, -1] {
            let run = |rtype| {
                // movz x0, #0
                let mut bytes = 0xd280_0000u32.to_le_bytes();
                apply::<false>(&mut bytes, input(rtype, value), &|s| {
                    anyhow::anyhow!(s.to_owned())
                })
                .map(|()| u32::from_le_bytes(bytes))
            };
            let in_range = (0..limit).contains(&value);
            assert_eq!(run(checked).is_ok(), in_range, "{checked} {value}");
            let insn = run(unchecked).unwrap();
            let slice = (value >> (bits - 16)) as u32 & 0xffff;
            assert_eq!(insn, 0xd280_0000 | slice << 5);
            if in_range {
                assert_eq!(run(checked).unwrap(), insn);
            }
        }
    }
}

#[test]
fn checked_tprel_movw_picks_movz_or_movn_by_sign() {
    let err = |s: &str| anyhow::anyhow!(s.to_owned());
    // movn x0, #0 and movk x0, #0: what the assembler writes.
    let (movn, movk) = (0x9280_0000u32, 0xf280_0000u32);
    for (rtype, insn, value, want) in [
        (R_AARCH64_TLSLE_MOVW_TPREL_G0, movn, 0x1234, 0xd282_4680),
        (R_AARCH64_TLSLE_MOVW_TPREL_G0, movn, -0x10, 0x9280_01e0),
        (R_AARCH64_TLSLE_MOVW_TPREL_G1, movn, -0x1_0000, 0x9280_0000),
        (R_AARCH64_TLSLE_MOVW_TPREL_G0_NC, movk, -0x10, 0xf29f_fe00),
    ] {
        let mut bytes = insn.to_le_bytes();
        apply::<false>(&mut bytes, input(rtype, value), &err).unwrap();
        assert_eq!(u32::from_le_bytes(bytes), want, "{rtype} {value:#x}");
    }
    for (rtype, value) in [
        (R_AARCH64_TLSLE_MOVW_TPREL_G0, 0x1_0000),
        (R_AARCH64_TLSLE_MOVW_TPREL_G0, -0x1_0001),
        (R_AARCH64_TLSLE_MOVW_TPREL_G1, 1 << 32),
    ] {
        let mut bytes = movn.to_le_bytes();
        assert!(apply::<false>(&mut bytes, input(rtype, value), &err).is_err());
    }
}
