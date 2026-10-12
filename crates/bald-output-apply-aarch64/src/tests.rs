use super::{ApplyInput, apply};
use bald_elf_byteorder::{get16, get32, get64};
use bald_elf_types::{
    R_AARCH64_ABS16, R_AARCH64_ABS32, R_AARCH64_PREL16, R_AARCH64_PREL32, R_AARCH64_PREL64,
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
